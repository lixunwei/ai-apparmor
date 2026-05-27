# 15. 差分编码算法 (Differential Encoding / DAG Compression)

## 概述

`diff_encode` 是 AppArmor DFA 的第四步压缩技术（在 DFA 最小化和等价类之后），通过将状态的转换表编码为相对于另一个"基准状态"的**差分**（diff），大幅减少需要存储的转换数量。

**核心思想**: 如果两个状态的转换大部分相同，则只存储它们的差异，匹配时通过链式查找恢复完整转换。

### 在编译流水线中的位置

```
DFA 状态最小化 → 等价类(EC) → ★ Diff Encode → CHFA 压缩 → 二进制输出
```

### 关键文件

| 文件 | 函数 | 行数 | 职责 |
|------|------|------|------|
| hfa.cc | `DFA::diff_encode()` | 992-1091 | 主算法：DAG 构建 + 候选选择 + 差分应用 |
| hfa.cc | `State::diff_weight()` | 127-218 | 计算两状态差分压缩权重 |
| hfa.cc | `State::make_relative()` | 227-267 | 将状态转换表改为差分表示 |
| hfa.cc | `State::flatten_relative()` | 274-311 | 逆操作：展平差分恢复完整表 |
| hfa.cc | `add_to_dag()` | 918-935 | DAG 节点创建 |
| hfa.cc | `diff_partition()` | 937-953 | 在候选集中找最佳基准 |

## 数据结构

### DiffDag — DAG 节点

```cpp
// hfa.h:215
struct DiffDag {
    Partition parents;   // 有转换指向此状态的父节点集合
    int depth;           // DAG 中的层级（BFS 深度）
    State *state;        // 指回关联的 DFA State
    State *rel;          // 差分编码的基准状态（NULL = 非差分）
};
```

### State 中的差分字段

```cpp
class State {
    DiffDag *diff;       // 指向 DiffDag 结构（编码期间临时使用）
    int flags;           // DiffEncodeFlag 位标记差分状态
    State *otherwise;    // 差分编码后复用为指向基准状态的指针
    StateTrans trans;    // 差分编码后仅存储差异转换
};
```

## 核心算法

### 算法总览（三阶段）

```
Phase 1: 构建 DAG 排序
  - BFS 从 start 出发，记录每个状态的 depth 和 parents
  
Phase 2: 为每个状态选择最佳基准状态
  - 约束: 基准必须在 DAG 中更浅或为合法兄弟
  - 目标: 最大化共同转换数（最小化差异）
  
Phase 3: 逆序应用差分编码
  - 从 DAG 最深层开始，避免多级链式还原问题
```

### Phase 1: DAG 构建 (BFS 排序)

```cpp
// hfa.cc:1009-1024
void DFA::diff_encode(optflags const &opts) {
    DiffDag *dag = new DiffDag[states.size()];
    
    add_to_dag(&dag[0], nonmatching, NULL);  // depth = 1
    add_to_dag(&dag[1], start, NULL);         // depth = 1
    
    unsigned int tail = 2;
    for (unsigned int i = 1; i < tail; i++) {
        State *state = dag[i].state;
        // BFS: 先处理 otherwise 边
        if (state->otherwise)
            tail += add_to_dag(&dag[tail], state->otherwise, state);
        // 再处理所有显式转换
        for (auto j = state->trans.begin(); j != state->trans.end(); j++)
            tail += add_to_dag(&dag[tail], j->second, state);
    }
    depth = dag[tail - 1].depth;  // 最大深度
}
```

**关键约束**: `add_to_dag()` 只在第一次访问时创建节点（返回 1），后续访问仅追加 parent：

```cpp
// hfa.cc:918-935
static unsigned int add_to_dag(DiffDag *dag, State *state, State *parent) {
    unsigned int rc = 0;
    if (!state->diff) {              // 首次访问
        dag->depth = parent ? parent->diff->depth + 1 : 1;
        dag->state = state;
        state->diff = dag;
        rc = 1;                      // 新节点
    }
    if (parent && parent->diff->depth < state->diff->depth)
        state->diff->parents.push_back(parent);  // 记录父节点
    return rc;
}
```

DAG 的 **parents 集合** 是后续候选选择的核心数据：一个状态的合法基准只能来自其邻居的 parents。

### Phase 2: 候选选择 (Greedy Best-fit)

对每个状态 S（按 BFS 序），在其邻居的 parents 中搜索最佳基准：

```cpp
// hfa.cc:1028-1057 (伪代码)
for (int i = 2; i < tail; i++) {
    State *state = dag[i].state;
    State *candidate = NULL;
    
    // 搜索 otherwise 邻居的 parents
    int weight = diff_partition(state, 
                    state->otherwise->diff->parents, ...);
    
    // 搜索每个显式转换目标的 parents
    for (auto j = state->trans.begin(); ...) {
        int tmp = diff_partition(state, 
                      j->second->diff->parents, ...);
        if (tmp > weight) { weight = tmp; candidate = ...; }
    }
    
    state->diff->rel = candidate;  // 记录选定基准
}
```

#### diff_weight() — 权重计算核心

```cpp
// hfa.cc:127-218 (简化逻辑)
int State::diff_weight(State *rel, ...) {
    // 约束检查：基准必须 depth 更浅（或满足兄弟条件）
    if (rel->diff->depth >= this->diff->depth)
        return 0;
    
    int weight = 0;
    for (每个 rel 的转换 (char→state)) {
        if (this 有相同 char→相同 state)
            weight++;        // 完全匹配 → 省一个转换
        else if (this 没有此 char 且 rel→state == this.otherwise)
            weight += 0;     // 默认覆盖 → 不增不减
        else
            weight--;        // 需要 mask → 多一个转换
    }
    
    // 处理 otherwise 差异
    if (rel->otherwise != this->otherwise)
        weight -= (max_range - rel->trans.size() - this_only_count);
    
    return weight;
}
```

**权重语义**:
- `+1`: rel 的转换在 this 中完全一致 → 可省略
- `0`: 不匹配但无额外开销
- `-1`: rel 有 this 没有的转换 → 需要 mask 覆盖

### Phase 3: 差分应用 (逆序)

```cpp
// hfa.cc:1063-1072
// 从 DAG 最深处开始逆序应用
for (int i = tail - 1; i > 1; i--) {
    if (dag[i].rel) {
        int weight = dag[i].state->make_relative(dag[i].rel, upper_bound);
        diffcount++;
    }
}
```

#### make_relative() — 状态转换改为差分

```cpp
// hfa.cc:227-267
int State::make_relative(State *rel, int upper_bound) {
    int weight = 0;
    flags |= DiffEncodeFlag;
    
    for (int i = first; i < upper_bound; i++) {
        State *next = rel->next(i);  // rel 在字符 i 的目标
        
        auto j = trans.find(i);
        if (j != trans.end()) {
            if (j->second == next)
                trans.erase(j), weight++;  // 相同 → 删除
            // else: 保留转换作为 mask
        } else if (otherwise == next) {
            // do nothing: otherwise 将被替换
        } else {
            trans[i] = otherwise;   // 添加 mask 转换
            weight--;
        }
    }
    
    otherwise = rel;  // ★ 关键: otherwise 改为指向基准状态
    return weight;
}
```

**编码后的状态语义变化**:
- `otherwise` 不再是"所有未列出字符的目标"，而是"基准状态"
- `trans` 不再是"所有显式转换"，而是"与基准不同的转换"
- 匹配时：先查自己的 trans，查不到就跟着 otherwise 链递归查基准

## 运行时约束保证

### 2m 次状态遍历保证

对长度为 m 的输入字符串，diff_encode 保证最多 2m 次状态查找：

```
论证（摘自源码注释 hfa.cc:968-990）：

设当前状态 S 在 DAG 深度 N:
- 查找字符 C 时，沿 otherwise 链向上回溯最多到深度 1
  → 单字符最坏 N 次查找
- 但回溯到深度 D 后找到转换时，下一状态深度最多 D+1
  → 下一字符最坏 D+1 次查找

关键: 向上回溯的深度 = 之前向下前进的累积深度
     → 总查找次数: 前进次数 + 回溯次数 ≤ 2m
```

这通过 DAG ordering + depth 约束保证：
- 基准必须在 DAG 中更浅 → 回溯总是向上
- 匹配成功时 DFA 前进最多一层 → 累积前进不超过 m

## 实测数据

### demo_app.profile (小型策略)

| DFA | 总状态 | Diff 状态 | DAG 深度 | 移除转换 | Diff 率 |
|-----|--------|-----------|----------|----------|---------|
| xmatch | 19 | 0 | 18 | 0 | 0% |
| file | 723 | 206 | 37 | 388 | 28.5% |
| policy #1 | 22 | 0 | 21 | 0 | 0% |
| policy #2 | 56 | 0 | 21 | 0 | 0% |

**观察**: xmatch（trie 结构）和小型 policy DFA 完全无法差分压缩 —— 每个状态的转换都是唯一的。
file DFA 28.5% 状态被差分编码，移除 388 个转换。

### Firefox usr.bin.firefox (复杂策略)

| DFA | 总状态 | Diff 状态 | DAG 深度 | 移除转换 | Diff 率 | 转换/状态 |
|-----|--------|-----------|----------|----------|---------|-----------|
| xmatch | 32 | 3 | 27 | 8 | 9.4% | 2.7 |
| file | 5004 | 3206 | 50 | 8287 | 64.1% | 2.6 |
| sanitized #1 | 3016 | 1050 | 57 | 3861 | 34.8% | 3.7 |
| sanitized #2 | 3024 | 1073 | 63 | 3832 | 35.5% | 3.6 |
| signal/ptrace | 996 | 367 | 70 | 1147 | 36.8% | 3.1 |
| helper | 465 | 343 | 42 | 738 | 73.8% | 2.1 |

**关键发现**:
1. **file DFA 受益最大**: 64.1% 状态差分，8287 转换移除
2. **helper DFA 差分率最高**: 73.8% — 共享通配符结构
3. **DAG 深度 ≤ 70**: 意味着最坏查找链长 ≤ 70

### 差分编码对 CHFA 压缩的影响

差分编码后 CHFA 的 next/check 表更小：

| DFA (Firefox) | 不差分 next/check | 差分后 next/check | 额外节省 |
|---|---|---|---|
| file | ~53K entries | 8980 entries | 83% |
| sanitized #1 | ~15K entries | 5155 entries | 66% |

## 与其他压缩的协同

```
原始 DFA           (full transition table)
  ↓  最小化         移除等价状态 (45-84% 状态减少)
  ↓  等价类(EC)     256 字符 → ~30-50 等价类
  ↓  ★ Diff Encode  30-70% 状态的转换省略 (共享)
  ↓  CHFA (double-array)  稀疏矩阵压缩 (92-97%)
```

**累积压缩率** (Firefox file DFA):
- 原始: 9177 states × 256 chars = 2.3M transitions
- 最小化后: 5004 × 256 = 1.28M (−44%)
- 等价类后: 5004 × ~40 EC = 200K (−84%)
- Diff 后: 5004 states, 但只有 ~50K 有效转换 (−75%)
- CHFA 后: 8980 entries (−82%)
- **总计: 2.3M → 8980, 压缩 99.6%**

## 与内核匹配引擎的关系

差分编码后的 DFA 在内核中通过 `match_char` 宏匹配：

```c
// kernel: security/apparmor/match.c:409-421
#define match_char(state, def, base, next, check, C)    \
do {                                                    \
    u32 b = (base)[(state)];                           \
    unsigned int pos = base_idx(b) + (C);              \
    if ((check)[pos] != (state)) {                     \
        (state) = (def)[(state)];     /* 查 default */  \
        if (b & MATCH_FLAG_DIFF_ENCODE)                \
            continue;     /* ★ 差分状态: 继续循环 */     \
        break;            /* 非差分状态: 找到最终 def */  \
    }                                                   \
    (state) = (next)[pos];            /* 精确匹配 */    \
    break;                                             \
} while (1)
```

**内核执行语义**:
1. 用 `base[state] + char` 在 CHFA 表中查找
2. `check[pos] == state` → 精确匹配，用 `next[pos]`
3. `check[pos] != state` → 查 `def[state]` (default/基准)
4. 如果 `base[state]` 有 `MATCH_FLAG_DIFF_ENCODE` → **继续循环**用新 state 重试
5. 没有标记 → 最终 default，break

**循环退出保证**: DAG 深度约束确保 otherwise 链有限且终止。

## 算法复杂度

| 操作 | 时间 | 空间 |
|------|------|------|
| DAG 构建 (BFS) | O(n + e) | O(n) 其中 n=状态数, e=转换数 |
| 候选选择 | O(n × p × k) | O(1) p=平均 parents 大小, k=平均转换数 |
| diff_weight | O(k) | O(1) k=转换数 |
| make_relative | O(256) ≈ O(1) | O(1) |
| **总计** | O(n × p × k) | O(n) |

**实际性能**: Firefox 5004 状态 diff_encode < 0.1s，因 p 通常很小 (平均 2-5)。

## 算法局限性

### 非最优（Greedy 近似）

源码注释明确指出 (hfa.cc:964-965):
> This function does not try to compute the absolute best encoding (maximal spanning tree)

最优问题是 NP-hard（等价于最大权重生成树），当前使用贪心近似。

### DAG 约束导致的次优

- 只搜索邻居的 parents 作为候选 → 可能错过最佳全局匹配
- 深度约束 (depth) 限制了某些本可差分的状态

### 不适用场景

- **Trie 结构 DFA** (xmatch): 每个状态转换唯一，无法差分
- **小型 DFA** (< 20 states): overhead 超过收益
- **已高度最小化的 DFA**: 最小化已合并相似状态，剩余差异大

## 对比: diff_encode vs DFA 最小化

| 维度 | DFA 最小化 | Diff Encode |
|------|-----------|-------------|
| 目标 | 合并等价状态 | 共享相似转换 |
| 结果 | 减少状态数 | 减少转换数（状态数不变）|
| 方法 | Partition refinement | DAG + greedy diff |
| 保证 | 最优（最少状态） | 近似（非最优）|
| 运行时开销 | 无 | 链式查找（2m 保证）|
| 互补性 | 先执行 | 后执行（基于最小化结果）|

## 总结

diff_encode 是 AppArmor DFA 压缩管线中的关键技术，通过 DAG 有序的差分编码，在保证 O(m) 匹配复杂度的同时大幅减少内存占用。对于规则数量大、路径模式相似的策略（如 Firefox），可额外移除 60-70% 状态的显式转换，结合 CHFA 压缩达到 99.6% 的总体压缩率。

---

*源码版本: AppArmor 5.0.0~alpha1*
*内核版本: Linux 6.x (linux-master)*
