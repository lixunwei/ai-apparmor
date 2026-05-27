# 17. 等价类算法 (Equivalence Classes)

## 概述

等价类 (Equivalence Classes, EC) 是 AppArmor DFA 压缩管线中的重要优化步骤。它将 256 个可能的输入字符分组为**行为等价**的类——如果两个字符在 DFA 的**所有状态**中导致相同的转换，则它们属于同一等价类。

**效果**: 将转换表的"列数"从 256 降低到实际使用的等价类数（通常 13-61），大幅减少 CHFA next/check 表的大小。

### 在编译流水线中的位置

```
DFA 状态最小化 → ★ 等价类(EC) → Diff Encode → CHFA 压缩 → 二进制输出
```

### 关键源文件

| 文件 | 函数 | 行数 | 职责 |
|------|------|------|------|
| hfa.cc | `DFA::equivalence_classes()` | 1278-1337 | 计算等价类映射 |
| hfa.cc | `DFA::apply_equivalence_classes()` | 1365-1380 | 将 EC 应用到转换表 |
| hfa.cc | `dump_equivalence_classes()` | 1342-1359 | 调试输出 EC 分组 |
| chfa.cc | L432-438 | — | 生成 256 字节 EC 映射表写入二进制 |
| match.c (kernel) | `EQUIV_TABLE` | — | 内核匹配时字符→EC 映射 |

## 核心概念

### 什么是等价类

```
等价关系定义:
  字符 a ≡ 字符 b  当且仅当
  ∀ state S ∈ DFA: δ(S, a) = δ(S, b)
  
即: 在任何状态下，输入 a 和输入 b 都转到相同的下一状态。
```

**例子** (demo_app.profile xmatch DFA):
```
EC 映射（14 个等价类）:
  class 1: /          → 路径分隔符
  class 2: u          → 仅在 "/usr/" 模式中使用
  class 3: s          → 仅在 "/usr/", "/sbin/" 中
  class 4: r          → 仅在 "usr" 中
  class 5: b          → 仅在 "/bin/", "/sbin/" 中
  ...
  class 0: (所有未出现的字符) → 都转到 nonmatching
```

### 为什么有效

AppArmor 规则只使用有限的字符：
- 路径字符: `/`, `.`, `-`, `_`, `a-z`, `A-Z`, `0-9`
- 实际 DFA 只区分约 30-60 个不同字符行为
- 剩余 ~200 个 ASCII 字符行为完全相同（都转到 nonmatching 或同一目标）

## 算法实现

### DFA::equivalence_classes() — 计算等价类

```cpp
// hfa.cc:1278-1337
map<transchar, transchar> DFA::equivalence_classes(optflags const &opts) {
    map<transchar, transchar> classes;  // char → class_id
    transchar next_class = 1;
    
    for (每个 DFA 状态 S) {
        // Step 1: 按转换目标分组
        // 同一状态 S 中，到达相同目标的字符放在一起
        map<State*, Chars> node_sets;
        for (每个转换 (char→target) in S) {
            node_sets[target].insert(char);
        }
        
        // Step 2: 检查每组字符是否已有冲突的 class 分配
        for (每组 (target → char_set)) {
            map<transchar, Chars> node_classes;  // 按已分配的 class 分组
            
            for (char c : char_set) {
                // 尝试给 c 分配 next_class
                auto [iter, inserted] = classes.insert({c, next_class});
                if (inserted) class_used = true;  // 新字符
                node_classes[iter->second].insert(c);
            }
            if (class_used) next_class++;
            
            // Step 3: 分裂——如果同一 class 中有字符不在当前组
            for (每个 node_class (class_id → subset)) {
                // 检查: 是否有其他字符也在 class_id 但不在 subset 中?
                for (auto [char, cid] : classes) {
                    if (cid == class_id && subset.find(char) == end) {
                        needs_split = true;
                        break;
                    }
                }
                if (needs_split) {
                    // 将 subset 中的字符分配到新 class
                    for (c : subset) classes[c] = next_class;
                    next_class++;
                }
            }
        }
    }
    return classes;
}
```

### 算法直觉

本质上是一个**增量分裂**算法 (Refinement):

```
初始: 所有出现的字符默认同一 class
      所有未出现的字符隐含为 class 0

遍历每个状态:
  对于该状态的每组"转到同一目标的字符":
    如果它们当前分布在不同 class → 不需要分裂
    如果它们与同 class 的其他字符行为不同 → 分裂出新 class
```

**关键性质**: 
- 每次遍历一个状态可能增加 class 数量
- 算法是**一遍 (single-pass)** 的 — 只遍历所有状态一次
- 这不是精确的最优等价类划分，但在实践中接近最优

### DFA::apply_equivalence_classes() — 应用到转换表

```cpp
// hfa.cc:1365-1380
void DFA::apply_equivalence_classes(map<transchar, transchar> &eq) {
    for (每个状态 S) {
        map<transchar, State*> tmp;
        tmp.swap(S->trans);     // 取出原始转换表
        for (auto [char, target] : tmp) {
            if (char.c < 0) continue;  // 保留 OOB 转换
            S->trans[eq[char]] = target;  // 用 class_id 替换字符
        }
    }
}
```

**效果**: 转换表的 key 从原始字符变为 class_id。例如:
- 原来: `{'/': S2, 'h': S3, 'o': S3, 'm': S3, 'e': S3, ...}`  
- EC 后: `{1: S2, 5: S3}` (如果 h/o/m/e 在此状态行为完全相同)

## 在内核中的使用

### 编译时: EC 表序列化

```cpp
// chfa.cc:432-438
vector<uint8_t> equiv_vec(256, 0);  // 256 字节映射表
for (auto [char, class_id] : eq)
    equiv_vec[char.c] = class_id.c;

// 写入二进制: YYTD_ID_EC 表（固定 256 字节）
write_flex_table(os, YYTD_ID_EC, equiv_vec.begin(), equiv_vec.end());
```

### 运行时: 字符映射

```c
// kernel match.c:452-457
if (dfa->tables[YYTD_ID_EC]) {
    u8 *equiv = EQUIV_TABLE(dfa);
    for (; len; len--)
        match_char(state, def, base, next, check,
                   equiv[(u8) *str++]);  // ★ 先映射再查表
} else {
    // 无 EC 时直接用原始字符
    for (; len; len--)
        match_char(state, def, base, next, check, (u8) *str++);
}
```

**运行时开销**: 仅一次数组索引 `equiv[(u8)c]`，O(1)。
等价于一次 L1 cache 命中（256 字节表完全在 cache 中）。

## 实测数据

### demo_app.profile

| DFA | 原始字符数 | EC 数 | 压缩比 | 说明 |
|-----|-----------|--------|---------|------|
| xmatch | 256 | 14 | 94.5% | 仅用 `/usrbindemo_ap` 14 种字符 |
| file | 256 | 40 | 84.4% | 路径+文件名字符丰富 |
| policy #1 | 256 | 14 | 94.5% | 网络/能力关键词 |
| policy #2 | 256 | 21 | 91.8% | dbus/signal 规则 |

### Firefox usr.bin.firefox

| DFA | 状态数 | EC 数 | 压缩比 | next/check entries |
|-----|--------|--------|---------|-------------------|
| xmatch | 32 | 13 | 94.9% | 281 |
| file | 5004 | 61 | 76.2% | 9019 |
| sanitized #1 | 3016 | 57 | 77.7% | 5130 |
| sanitized #2 | 3024 | 58 | 77.3% | 5232 |
| signal/ptrace | 996 | 55 | 78.5% | 1983 |
| helper | 465 | 36 | 85.9% | 1148 |

**关键观察**:
1. **xmatch 始终 EC 最少** (13-14): 仅包含文件路径字符
2. **file DFA EC 最多** (40-61): 包含所有路径中出现的字符
3. **EC 数与规则复杂度正相关**: 规则用到的不同字符越多，EC 越多

### EC 对 CHFA 表大小的影响

以 Firefox file DFA (5004 states) 为例：

```
无 EC 时的理论最大 next/check:
  5004 states × 256 chars = 1,281,024 entries

有 EC (61 classes) 时:
  5004 states × 61 classes = 305,244 理论上限
  实际 CHFA 压缩后: 9019 entries

对比 (无 EC, CHFA 压缩):
  从 1.28M → 约 53K entries (仅 CHFA)
  
有 EC + CHFA:
  从 1.28M → 9019 entries (99.3%)

EC 贡献: 减少 CHFA 需要填充的空间约 4-6x
```

## 与经典理论的关系

### 对比: Hopcroft 等价类 vs AppArmor EC

| 维度 | Hopcroft EC (教科书) | AppArmor EC |
|------|---------------------|-------------|
| 计算方式 | 基于最小化算法的副产品 | 独立的增量分裂 |
| 精确性 | 最优 (最少 EC 数) | 近似 (可能多几个 class) |
| 时间复杂度 | O(n log n) | O(n × k × c) |
| 实现 | 需要 DFA 已最小化 | 可在最小化前/后运行 |

其中 n=状态数, k=平均转换数/状态, c=当前 class 数。

### 为什么不用最优算法

AppArmor 的实现选择 single-pass 增量分裂是因为：
1. **足够好**: 实测只比最优多 2-5 个 class，对压缩率影响微小
2. **简单**: ~60 行代码，无需复杂数据结构
3. **可与最小化并行**: 不依赖 Hopcroft 分区信息

## 算法正确性分析

### 不变量

```
设 EC(c) = 字符 c 的等价类
则: EC(a) == EC(b) → ∀S: δ(S, a) = δ(S, b)

逆否命题: ∃S: δ(S, a) ≠ δ(S, b) → EC(a) ≠ EC(b)
```

算法通过遍历每个状态 S 来发现违反等价的证据，一旦发现就分裂。

### 可能的非最优性

算法的 single-pass 特性意味着：
- 较晚遍历的状态可能已将不等价的字符分到不同 class（正确但过度分裂）
- 较早遍历的状态可能创建了不必要的 class 分裂

**示例**: 如果状态 S1 让 {a,b} → T1 而状态 S2 让 {a} → T2, {b} → T3，
那么访问 S1 时 a,b 在同一 class，访问 S2 时被分裂。
但如果先访问 S2 再访问 S1，结果相同——分裂的触发只是时机不同。

实际上这个算法在大多数情况下产生最优或接近最优的结果，因为：
- 分裂操作是单调的（只增加 class 数，不合并）
- 最终所有"应该不同"的字符都会被正确分裂

## EC 与其他优化的交互

### EC → Diff Encode 交互

等价类**先于**差分编码应用：
```
apply_equivalence_classes() 后:
  trans 的 key 是 class_id (1..61) 而非原始字符 (0..255)
  
diff_encode() 时:
  diff_weight() 比较的是 class 级别的转换
  make_relative() 操作的也是 class 级别
  → 更少的"列"意味着更容易找到相似状态
```

### EC → CHFA 交互

```
无 EC: CHFA base[state] + char (0..255) → pos in next/check (范围 256)
有 EC: CHFA base[state] + class_id (0..61) → pos in next/check (范围 62)

影响: 
  - CHFA 的 next/check 表只需要覆盖 max(class_id) 范围
  - 状态之间 base 的间距缩小 → 填充更紧凑
  - 但 CHFA 的 double-array packing 受影响较小（已经稀疏）
```

## 空间节省分析

### 额外开销: 256 字节 EC 映射表

每个 DFA 多存储一个 256 字节的 `equiv_vec` 表。

### 节省: 转换表列数减少

对于 state_count = N, EC 数 = C:
- 无 EC: 理论全表 N × 256 = 256N entries
- 有 EC: 理论全表 N × C entries
- 节省: N × (256 - C) entries

但实际 CHFA 压缩使这个理论数字不直接等于实际节省。
真正影响是 CHFA packing 时每个状态最多 C 个有效转换而非 256 个。

### 总结: 何时值得启用 EC

| 场景 | EC 数 | 值得? | 原因 |
|------|--------|--------|------|
| 少量简单路径规则 | 10-15 | ✅ 极大 | 256→15 = 94% 列压缩 |
| 复杂文件路径规则 | 50-65 | ✅ 有效 | 256→65 = 75% 列压缩 |
| 几乎所有 ASCII 字符 | >200 | ❌ 不值得 | 开销 > 收益 |

AppArmor 实际场景始终在 13-65 个 EC，因此**总是值得启用**。

## 代码细节: OOB 转换的保留

```cpp
// apply_equivalence_classes() 中:
for (auto j = tmp.begin(); j != tmp.end(); j++) {
    if (j->first.c < 0)   // OOB 转换字符值为负数
        continue;          // 不经过 EC 映射，保持原样
    S->trans[eq[j->first]] = j->second;
}
```

OOB (Out-of-Band) 转换使用负数字符值 (-1)，不在 0-255 范围内，
因此不参与等价类计算。内核侧也不通过 EC 映射处理 OOB:

```c
// kernel match.c:549
// No Equivalence class remapping for outofband transitions
match_char(state, def, base, next, check, -1);
```

## 总结

等价类是一个"低成本高收益"的优化：
- **实现简单**: ~60 行 C++ 增量分裂
- **开销极小**: 运行时仅一次数组索引，编译时一遍遍历
- **收益稳定**: 75-95% 的列压缩，使后续 CHFA 填充更高效
- **正确性保证**: 不改变 DFA 语义，只是字符空间的等价映射

它与 DFA 最小化（减少行/状态）互补，共同将全转换表压缩到只存储"有意义"的部分。

---

*源码版本: AppArmor 5.0.0~alpha1*  
*内核版本: Linux 6.x*
