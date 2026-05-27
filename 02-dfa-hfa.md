# 02 - HFA: DFA 构建与最小化算法分析

## 概述

`parser/libapparmor_re/hfa.h` 和 `hfa.cc` 实现了 AppArmor 的 **DFA (Deterministic Finite Automaton)** 核心算法，包括：
1. **DFA 构建** — 从 Expression Tree 直接构造 DFA（Dragon Book §3.9.2 方法）
2. **DFA 最小化** — 基于 partition refinement 的状态等价合并
3. **差分编码** — 减少转换表存储空间的压缩算法
4. **等价类计算** — 字符等价类优化

理论基础：
> Alfred V. Aho, Ravi Sethi, Jeffrey D. Ullman: *Compilers: Principles, Techniques, and Tools* (The "Dragon Book"), Addison-Wesley, 1986.

---

## 核心数据结构

### State — DFA 状态

```cpp
// hfa.h:237
class State {
    int label;              // 唯一标签 (0=nonmatching, 1=start)
    int flags;              // 标志位 (DiffEncodeFlag)
    int idx;                // 权限表索引
    perms_t perms;          // 权限集 (allow/deny/prompt/audit/quiet)
    StateTrans trans;       // 转换表: map<transchar, State*>
    State *otherwise;       // 默认转换（未在 trans 中的字符走这里）

    union {
        Partition *partition;  // DFA 最小化时使用
        ProtoState proto;     // DFA 构建时使用
        DiffDag *diff;        // 差分编码时使用
    };
};
```

**关键设计**: `otherwise` 字段实现了"默认转换"语义——只存储与默认不同的转换，大幅减少内存占用。

### ProtoState — 原型状态

```cpp
// hfa.h:192
class ProtoState {
    NodeVec *nnodes;   // 非接受节点集（普通 ImportantNode）
    NodeVec *anodes;   // 接受节点集（AcceptNode/MatchFlag）
};
```

将 NodeSet 分为 nnodes 和 anodes，是因为只有 nnodes 需要计算 follow（接受节点的 follow 永远为空）。

### DFA — 状态机

```cpp
// hfa.h:352
class DFA {
    Node *root;                    // 表达式树根
    State *nonmatching, *start;    // 两个特殊状态
    Partition states;              // 所有状态列表

    // 构建时临时数据
    NodeVecCache anodes_cache;     // 接受节点去重缓存
    NodeVecCache nnodes_cache;     // 普通节点去重缓存
    NodeMap node_map;              // ProtoState → State 映射
    std::list<State *> work_queue; // BFS 工作队列
};
```

### perms_t — 权限集

```cpp
// hfa.h:53
class perms_t {
    perm32_t allow;    // 允许权限
    perm32_t deny;     // 拒绝权限
    perm32_t prompt;   // 提示权限
    perm32_t audit;    // 审计权限
    perm32_t quiet;    // 静默权限
    perm32_t exact;    // 精确匹配标记
};
```

---

## 核心算法 1: DFA 构建 (Subset Construction)

### 算法概述

不经过 NFA 中间步骤，直接从 syntax tree 构造 DFA。这是 Dragon Book 3.9.2 节的直接实现。

### 构造流程

```
DFA::DFA(Node *root, ...)
│
├── Phase 1: 计算 nullable/firstpos/lastpos/followpos
│   for (depth_first_traversal i(root); i; i++) {
│       (*i)->compute_nullable();
│       (*i)->compute_firstpos();
│       (*i)->compute_lastpos();
│   }
│   for (depth_first_traversal i(root); i; i++) {
│       (*i)->compute_followpos();
│   }
│
├── Phase 2: 初始化起始状态
│   nonmatching = add_new_state(∅)           // 标签 0
│   start = add_new_state(root->firstpos)    // 标签 1
│
└── Phase 3: BFS 处理工作队列
    process_work_queue():
    while (!work_queue.empty()) {
        State *from = work_queue.front();
        work_queue.pop_front();
        update_state_transitions(from);
    }
```

### update_state_transitions — 状态转换计算

```cpp
void DFA::update_state_transitions(State *state) {
    // 1. 收集所有可能的转换
    Cases cases;
    for (每个 ImportantNode n ∈ state->proto.nnodes) {
        n->follow(cases);  // 填充 cases.cases[char] 和 cases.otherwise
    }

    // 2. 处理默认转换
    if (cases.otherwise)
        state->otherwise = add_new_state(cases.otherwise);
    else
        state->otherwise = nonmatching;

    // 3. 处理显式转换
    for (每个 (char, NodeSet) ∈ cases) {
        State *target = add_new_state(NodeSet);
        if (target != state->otherwise)
            state->trans[char] = target;
    }
}
```

### add_new_state — 状态去重与创建

```cpp
State *DFA::add_new_state(NodeSet *nodes, State *other) {
    // 1. 分离接受节点和普通节点
    split_node_types(nodes, &anodes, &nnodes);

    // 2. 通过缓存去重 NodeVec
    NodeVec *nnodev = nnodes_cache.insert(nnodes);
    NodeVec *anodev = anodes_cache.insert(anodes);

    // 3. 构造 ProtoState
    ProtoState proto(nnodev, anodev);

    // 4. 查找是否已有等价状态（node_map 去重）
    auto [iter, inserted] = node_map.insert(proto, new_state);
    if (!inserted) {
        delete new_state;  // 已存在，返回现有
    } else {
        states.push_back(new_state);
        work_queue.push_back(new_state);  // 新状态加入队列
    }
    return iter->second;
}
```

**状态等价判断**: 两个 DFA 状态等价当且仅当它们包含相同的 ImportantNode 集合（通过 NodeVec 排序 + hash 比较）。

---

## 核心算法 2: DFA 最小化

### 算法类型

使用 **Partition Refinement** 算法（类似 Hopcroft 算法的简化版）。

### 伪代码

```
DFA::minimize():
│
├── Phase 1: 初始分区（按权限分组）
│   for (每个 state) {
│       partition = perm_map[state->perms];  // 相同权限的状态在同一分区
│       state->partition = partition;
│   }
│
├── Phase 2: 迭代细化
│   do {
│       new_part_count = 0;
│       for (每个 partition P) {
│           rep = P 的第一个状态（代表）;
│           for (每个其他状态 s ∈ P) {
│               if (!same_mappings(rep, s)) {
│                   // s 与 rep 转换不等价，移到新分区
│                   new_partition.add(s);
│                   new_part_count++;
│               }
│           }
│       }
│   } while (new_part_count > 0);
│
└── Phase 3: 重映射
    for (每个 partition) {
        rep = 代表状态;
        // 更新 rep 的转换，指向各分区的代表
        rep->otherwise = *rep->otherwise->partition->begin();
        for (each trans) {
            trans->second = *trans->partition->begin();
        }
        // 删除非代表状态
    }
```

### same_mappings — 转换等价判断

```cpp
bool DFA::same_mappings(State *s1, State *s2) {
    // 1. 比较默认转换是否在同一分区
    if (s1->otherwise->partition != s2->otherwise->partition)
        return false;

    // 2. 合并遍历两个有序 map
    // 对每个转换字符:
    //   - 两者都有: 比较目标分区
    //   - 只有 s1 有: 比较 s1 的目标与 s2 的 otherwise 分区
    //   - 只有 s2 有: 比较 s2 的目标与 s1 的 otherwise 分区
    return true;  // 所有转换等价
}
```

**关键优化**: 利用 `otherwise` 避免枚举所有 256 个字符，只需比较显式转换。

---

## 核心算法 3: 差分编码 (Differential Encoding)

### 目的

减少 DFA 转换表的存储空间。通过将一个状态的转换表表示为相对于另一个"基准状态"的差异。

### 运行时保证

差分编码需要保证匹配时的性能边界：
- 对于长度为 m 的输入，最多需要 2m 次状态转换查找
- 通过 DAG 深度约束保证这一点

### 算法流程

```
DFA::diff_encode():
│
├── Phase 1: 构建 DAG (有向无环图)
│   从 start 和 nonmatching 开始 BFS
│   记录每个状态的深度和父节点集
│
├── Phase 2: 选择差分基准
│   for (每个状态 S, 按 DAG 序) {
│       在 S 的转换目标的父节点中选择最佳 candidate
│       约束: candidate 深度 < S 深度 (或是深度更浅状态的兄弟)
│       weight = diff_weight(S, candidate)  // 共享转换数 - 需要覆盖数
│       if (weight > 0) S->diff->rel = candidate
│   }
│
└── Phase 3: 执行差分（从后向前）
    for (i = tail-1; i > 1; i--) {
        if (dag[i].rel) {
            state->make_relative(dag[i].rel);
            // 删除与 rel 相同的转换
            // 添加覆盖 rel 中不同的转换
            // otherwise = rel  (查找时递归到 rel)
        }
    }
```

### diff_weight — 压缩效益计算

```
对于状态 S 相对于基准 R:
+1: S 和 R 有相同转换（字符和目标都相同）→ 可以删除
 0: S 和 R 转换不同但都有 → 保留 S 的转换作覆盖
 0: S 有但 R 没有 → 不影响
-1: R 有但 S 没有 → 需要添加覆盖转换
```

### 运行时查找 (State::next)

```cpp
State *State::next(transchar c) {
    State *state = this;
    do {
        auto i = state->trans.find(c);
        if (i != state->trans.end())
            return i->second;
        if (!(state->flags & DiffEncodeFlag))
            return state->otherwise;
        state = state->otherwise;  // 递归到基准状态
    } while (state);
}
```

---

## 核心算法 4: 等价类计算

### 目的

将 256 个输入字符映射到更少的等价类，减少转换表宽度。

### 算法

```
DFA::equivalence_classes():
    classes = {}  // char → class_id
    next_class = 1

    for (每个状态) {
        // 按目标状态分组
        node_sets = group transitions by target state

        for (每组转换到同一状态的字符集) {
            // 检查这些字符是否已有类分配
            // 如果没有 → 分配新类
            // 如果有但与其他字符同类 → 分裂为新类
        }
    }
```

**效果**: 将 256 个字符减少到实际需要区分的等价类数量（通常远少于 256）。

---

## 核心算法 5: 权限计算

### accept_perms — 接受状态权限解析

当一个 DFA 状态包含多个 AcceptNode/MatchFlag 时，需要按优先级合并权限：

```
优先级顺序 (pri = match->priority * 4 + type_offset):
  DenyMatchFlag:   +3 (最高)
  ExactMatchFlag:  +2
  MatchFlag:       +1
  PromptMatchFlag: +0 (最低)

对每个权限位:
  如果新规则优先级 > 已有优先级: 清除旧权限，设置新权限
  如果新规则优先级 == 已有优先级: 累加权限 (OR)
  如果新规则优先级 < 已有优先级: 忽略
```

### 特殊处理

- **ix 隐含 EXEC_MMAP**: 如果允许 inherit exec，自动隐含允许 exec mmap
- **exec 类型冲突检测**: 不允许在同一状态合并不兼容的 exec 类型

---

## 辅助算法

### remove_unreachable — 删除不可达状态

从 start 做 BFS，找到所有可达状态集合，删除不在集合中的状态。

### clear_priorities — 清除优先级

最小化之前将状态中临时优先级信息清除。

### compute_perms_table — 权限表生成

将权限映射为内核可用的 `aa_perms` 结构数组：
- `perms_table[0]` = nonmatching
- `perms_table[1]` = start
- 对 filedfa: 每个状态占 2 个槽位（user perms + other perms）

---

## 性能特征

| 操作 | 时间复杂度 | 空间复杂度 |
|------|-----------|-----------|
| DFA 构建 | O(n × 2^m) 最坏 | O(2^m) 状态 |
| DFA 最小化 | O(n² × k) | O(n) |
| 差分编码 | O(n² × 256) | O(n) |
| 等价类 | O(n × 256) | O(256) |

其中 n = 状态数, m = ImportantNode 数, k = 分区迭代次数

### 内存优化策略

1. **otherwise 默认转换**: 只存储与默认不同的转换，大幅减少 StateTrans 条目
2. **NodeVecCache 去重**: 相同 NodeSet 共享一个 NodeVec 对象
3. **工作队列后立即清理**: DFA 构建完成后清除 firstpos/lastpos/followpos 和 nnodes_cache

---

## 文件统计

| 文件 | 行数 | 内容 |
|------|------|------|
| hfa.h | 424 | State/DFA/ProtoState/perms_t 类定义 |
| hfa.cc | 1657 | DFA 构建/最小化/差分编码/权限计算 |

---

## 参考

- Dragon Book §3.9.2: Subset Construction (直接从 syntax tree 到 DFA)
- Hopcroft's Algorithm: DFA minimization (本实现使用简化版 partition refinement)
- 差分编码: 类似 DAG-based compression，保证 2m 查找上界
