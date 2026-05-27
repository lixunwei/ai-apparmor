# DFA 最小化算法行为深度分析

## 概述

本文档深入分析 AppArmor DFA 最小化算法（`hfa.cc:731-914 DFA::minimize()`）在大规模真实策略上的行为特征。
通过 Firefox (2174 规则) 和其他系统策略的编译数据，揭示算法的工作模式和性能特性。

---

## 1. 算法实现：简化 Hopcroft 分区细化

### 1.1 源码结构

```
DFA::minimize()                          [hfa.cc:731-914]
├── Phase 1: 初始分区 (按权限集分组)     [731-768]
├── Phase 2: 迭代细分 (do-while 循环)    [783-819]
├── Phase 3: 状态重映射 (合并等价状态)   [841-873]  
├── Phase 4: 更新 start/nonmatching      [882-892]
└── Phase 5: 删除冗余状态               [898-905]
```

### 1.2 初始分区策略

```cpp
// hfa.cc:741-754
map<perms_t, Partition *> perm_map;
for (State *state : states) {
    auto p = perm_map.find(state->perms);
    if (p == perm_map.end()) {
        // 新权限组合 → 创建新分区
        Partition *part = new Partition();
        perm_map.insert(make_pair(state->perms, part));
    }
    // 将状态加入其权限对应的分区
    state->partition = partition;
}
```

**关键设计**: 初始分区数 = 不同权限组合数 (unique `perms_t` values)。

`perms_t` 包含 5 个 32-bit 字段: `allow`, `deny`, `prompt`, `audit`, `quiet`。
比较使用 `operator<` (字典序比较这 5 个字段)。

### 1.3 细分判断：`same_mappings()`

```cpp
// hfa.cc:645-684
bool DFA::same_mappings(State *s1, State *s2) {
    // 1. otherwise 边必须指向同一分区
    if (s1->otherwise->partition != s2->otherwise->partition)
        return false;
    
    // 2. 遍历两个状态的所有显式转移
    //    使用 merge-join 风格的双指针扫描
    for (j1 = s1->trans.begin(), j2 = s2->trans.begin(); ...) {
        if (j1->first < j2->first) {
            // s1 有此转移但 s2 没有 → s2 走 otherwise
            if (j1->second->partition != s2->otherwise->partition)
                return false;  // 不等价
        } else if (j1->first == j2->first) {
            // 都有此转移 → 目标必须在同一分区
            if (j1->second->partition != j2->second->partition)
                return false;
        } else {
            // s2 有但 s1 没有 → s1 走 otherwise
            if (s1->otherwise->partition != j2->second->partition)
                return false;
        }
    }
    return true;
}
```

**核心洞察**: 利用 `otherwise` 边避免比较全部 256 个字符的转移。
只需比较显式转移 (通常 1-5 条)，其余字符由 otherwise 隐式覆盖。

**复杂度**: O(|trans_s1| + |trans_s2|) per comparison ≈ O(1) for sparse DFAs。

### 1.4 迭代过程

```cpp
// hfa.cc:783-819
do {
    new_part_count = 0;
    for (Partition *p : partitions) {
        State *rep = p->front();           // 代表状态
        for (State *s : p) {
            if (!same_mappings(rep, s)) {
                // s 不等价于 rep → 移到新分区
                new_part->push_back(s);
                p->erase(s);
                new_part_count++;
            }
        }
        // 更新新分区成员的 partition 指针
        for (State *m : new_part)
            m->partition = new_part;
    }
} while (new_part_count);  // 直到不再产生新分区
```

**与经典 Hopcroft 的差异**:

| 方面 | 经典 Hopcroft | AppArmor 实现 |
|------|--------------|--------------|
| 时间复杂度 | O(n·k·log n) | O(n²·k) worst case |
| 分裂策略 | 从 work-list 选择最小分区分裂 | 遍历所有分区，逐一检查 |
| otherwise 优化 | 无 | 仅比较显式边 + otherwise |
| 实际性能 | 理论最优 | 对稀疏 DFA 实际更快 |

AppArmor 选择简化实现的原因:
1. DFA 转移极度稀疏 (avg 3.5 edges/state)，`same_mappings` 是 O(1)
2. 大多数分区快速稳定 (初始分区即接近最终结果)
3. 代码简洁可维护

---

## 2. 大规模策略上的行为数据

### 2.1 Firefox Profile 完整数据

| DFA | 状态数 | 初始分区 | 状态/分区 | 最终分区 | 移除% |
|-----|--------|---------|----------|---------|-------|
| firefox/xmatch | 32 | 2 | 16.0x | 32 | 0.0% |
| **firefox/file** | **9177** | **266** | **34.5x** | **5004** | **45.5%** |
| firefox/policy | 5980 | 85 | 70.4x | 4178 | 30.1% |
| browser_java/file | 5536 | 173 | 32.0x | 3016 | 45.5% |
| browser_java/policy | 683 | 16 | 42.7x | 634 | 7.2% |
| browser_openjdk/file | 5456 | 170 | 32.1x | 3024 | 44.6% |
| browser_openjdk/policy | 701 | 16 | 43.8x | 649 | 7.4% |
| **lsb_release/file** | **1977** | **10** | **197.7x** | **996** | **49.6%** |
| lsb_release/policy | 150 | 11 | 13.6x | 120 | 20.0% |
| **sanitized_helper/file** | **2978** | **21** | **141.8x** | **465** | **84.4%** |
| sanitized_helper/policy | 494 | 19 | 26.0x | 319 | 35.4% |

### 2.2 关键指标解读

**初始分区数 (InitParts)** = 该 DFA 中不同的权限组合数。

- firefox/file 有 **266** 种不同权限组合
  - 这包括各种 read/write/exec/mmap 的排列
  - 每个 `#include <abstraction>` 可能带来新的权限组合
- sanitized_helper/file 仅有 **21** 种权限组合
  - 继承的规则大多是相同的 read-only 权限

**状态/分区比 (RatioC/P)** = 平均每个初始分区中的状态数。

- lsb_release/file: **197.7x** (10 个分区容纳 1977 个状态！)
- sanitized_helper/file: **141.8x** (21 个分区容纳 2978 个状态)
- 这意味着绝大多数状态具有相同的权限 → 巨大的合并潜力

### 2.3 "RatioC/P 越高 → 最小化越有效" 规律

```
RatioC/P    最小化减少%     原因
────────────────────────────────────────────
197.7x      49.6%          极少权限种类，大量等价状态
141.8x      84.4%          ← 最高减少率！
70.4x       30.1%          较多权限种类限制了合并空间
34.5x       45.5%          中等
16.0x       0.0%           xmatch: 所有状态有独特转移
```

但注意 **比例不是线性关系**:
- sanitized_helper (141.8x) 减少 84.4%
- lsb_release (197.7x) 只减少 49.6%

原因: lsb_release 虽然权限种类极少，但其状态的**转移目标**更多样化，
细分后很多"同权限"的状态仍不等价（它们的 trans 和 otherwise 指向不同分区）。

---

## 3. 为什么 sanitized_helper 最小化率最高 (84.4%)

### 3.1 原因分析

`sanitized_helper` 是一个通用安全辅助进程 hat，主要继承 `abstractions/base` 和 `abstractions/nameservice` 的规则。

**规则特征**:
```
/lib/x86_64-linux-gnu/ld-*.so mr,
/lib/x86_64-linux-gnu/lib*.so mr,
/lib/x86_64-linux-gnu/lib*.so.* mr,
/usr/lib/x86_64-linux-gnu/lib*.so mr,
/usr/lib/x86_64-linux-gnu/lib*.so.* mr,
/etc/ld.so.cache r,
/etc/ld.so.preload r,
```

**DFA 状态结构**:
```
所有 lib*.so 路径展开后:
  /lib/x86_64-linux-gnu/lib → state A → wildcard states → .so → accept(mr)
  /usr/lib/x86_64-linux-gnu/lib → state B → wildcard states → .so → accept(mr)

wildcard states 后面都是 "match any [^\x0/]" then ".so" 
这些 wildcard states 有相同的:
  - permissions (都是 non-accept intermediate)
  - otherwise → nonmatching
  - '.' → same next partition (开始匹配 ".so")
  
→ 它们是等价的！被最小化合并。
```

### 3.2 数学解释

设有 N 条 `lib*.so` 规则，每条产生:
- 前缀 states: k 个 (前缀长度)
- wildcard states: ~3 个 (`*` = `[^\x0/]*` → loop state + exit)
- suffix states: 3 个 (`.`, `s`, `o`)

总 states ≈ N × (k + 6)。

但最小化后，所有 wildcard 和 suffix states 可以合并:
- 所有 `*` loop states 等价 (同 otherwise, 同 trans)
- 所有 `.s` states 等价, 所有 `so` states 等价
- 仅前缀 states 保持独立

最小化后 ≈ Σ(前缀长度) + 6 个共享 states。

对 sanitized_helper: 2978 → 465 意味着约 2513 个 wildcard/suffix states 被合并。

---

## 4. 为什么 Policy DFA 最小化效果差 (7-35%)

### 4.1 Policy DFA 的规则编码

非文件规则 (dbus, signal, network) 使用 **OOB (Out-Of-Band) 字符** 编码:

```
OOB_class → OOB_type → payload_bytes → accept_state
```

每条规则有**独特的条件组合**:
```
dbus (send) bus=session peer=(name=org.a11y.Bus)    → 独特 OOB 序列 1
dbus (receive) bus=session interface=org.a11y.**    → 独特 OOB 序列 2
network inet stream                                 → 独特 OOB 序列 3
```

### 4.2 为什么不能合并

1. **OOB 序列独特**: 每条规则的 class/type/payload 组合不同
2. **路径短**: OOB 编码通常只有 3-5 个字符，很少共享前缀
3. **权限独特**: dbus send ≠ dbus receive ≠ network → 不同初始分区
4. **几乎无 wildcard**: policy 规则很少使用通配符

结果: 大多数 policy states 有独特的转移模式 → 细分后几乎不可合并。

---

## 5. xmatch DFA 为何永远不需要最小化

xmatch DFA 匹配 profile 名称字符串 (如 `/usr/lib/firefox/firefox{,*[^s][^h]}`)。

**结构**: 纯字典树 (Trie)。
- 每个状态对应名称路径的一个位置
- 不同位置的字符不同 → 不同 otherwise 目标
- 接受状态权限 = path length priority → 每个都独特

这意味着:
- 初始分区就是最终分区 (所有状态要么有不同权限，要么有不同转移)
- 0% 合并率是结构性的，不是偶然

---

## 6. 算法性能特征

### 6.1 时间复杂度分析

**理论**: O(n² · k) per iteration, where n = states, k = avg transitions/state
**实际**: 由于 DFA 稀疏 (k ≈ 3.5) 且快速收敛:

| DFA | States | 估算迭代次数 | 实际时间 |
|-----|--------|------------|---------|
| firefox/file | 9177 | ~15-20 | ~0.2s |
| sanitized_helper/file | 2978 | ~5-8 | <0.05s |
| browser_java/policy | 683 | ~3-5 | <0.01s |

迭代次数取决于 DFA 的**深度** — 需要从叶子向根"传播"等价信息。

### 6.2 为什么不用经典 Hopcroft

经典 Hopcroft O(n·k·log n) 需要:
1. 维护 work-list (分裂候选集)
2. 对每个字符单独检查分裂
3. 总是考虑完整字母表 (256 字符)

AppArmor 的简化版利用 `otherwise` 语义:
- 只检查显式转移 (通常 1-5 条)
- `otherwise` 隐式覆盖剩余 250+ 字符
- 使 `same_mappings` 变成 O(1) 而非 O(256)

**净效果**: 虽然理论复杂度更差，但在稀疏 DFA 上实际更快。

### 6.3 内存使用

```
minimize() 内存开销:
  - Partition 对象: O(n) × sizeof(list node) ≈ 数百 KB for Firefox
  - perm_map (临时): O(unique_perms) × sizeof(perms_t) ≈ 几 KB
  - 总峰值: 主要由 DFA 本身决定 (states + transitions)
  
Firefox/file 峰值估算:
  9177 states × (state struct + avg 3.5 transitions × 16B) ≈ 1-2 MB
```

---

## 7. demo_app vs Firefox 的对比解释

### 7.1 为什么 demo_app 不需要最小化

```
规则:  /opt/demo_app/bin/app ix,
       /opt/demo_app/lib/** r,
       /opt/demo_app/data/** rw,

DFA:   /opt/demo_app/ → bin/app  (exec+read)
                      → lib/**   (read)
                      → data/**  (read+write)
```

每个分支有**不同的权限** → 不同初始分区 → 无法合并。
`**` wildcard 只出现在不同权限的分支中 → 它们的 accept 分区不同 → 不等价。

### 7.2 什么样的策略会产生大量最小化

```
# 大量 include 引入相同权限的路径
#include <abstractions/base>        → 100+ 条 read 规则
#include <abstractions/nameservice> → 30+ 条 read 规则
#include <abstractions/audio>       → 20+ 条 rw 规则

# 这些规则有:
# 1. 不同前缀 (/lib/*, /usr/lib/*, /proc/*, /sys/*)
# 2. 相同后缀模式 (* 或 **)
# 3. 相同权限 (r 或 rw)
# 
# → Subset construction 为每个前缀创建独立分支
# → 但后缀的 wildcard states 是等价的
# → Minimization 合并这些 wildcard states
```

---

## 8. 算法正确性保证

### 8.1 不变量

1. **初始正确**: 不同权限的状态绝对不会在同一分区 (接受状态行为不同)
2. **细化单调**: 分区只会被分裂，不会被合并 (单调递增)
3. **终止保证**: 最坏情况每个状态一个分区 (= 原始 DFA)
4. **等价保证**: 最终同一分区内的状态对任意输入产生相同行为

### 8.2 权限合并 (`perms.add()`)

合并等价状态时，使用 `rep->perms.add(merged->perms)` 累积权限:

```cpp
// hfa.h:85-128
void perms_t::add(perms_t &rhs, bool filedfa) {
    deny |= rhs.deny;
    // 对 exec 类型做一致性检查
    if (filedfa && !is_merged_x_consistent(...))
        throw 1;  // exec 类型冲突 → 编译错误
    allow |= rhs.allow;
    prompt |= rhs.prompt;
    audit |= rhs.audit;
    quiet |= rhs.quiet;
}
```

**安全保证**: 如果两个状态有不同的 exec 转换类型 (ix vs px vs cx)，合并会抛出异常，
防止错误的权限合并。

### 8.3 `otherwise` 边的陷阱

```cpp
// hfa.cc:647-653 注释
/* assumes otherwise is set to best choice, if there are multiple
 * otherwise choices this will fail to fully minimize the dfa
 * if we are not careful. Make sure in cases with multiple
 * equiv otherwise we always choose the same otherwise to avoid */
```

如果两个等价状态选择了不同的 `otherwise` 目标（即使这些目标在同一分区），
`same_mappings` 可能返回 false → **导致次优最小化**。

这是 AppArmor 实现的一个已知限制，但在实践中影响很小。

---

## 9. 系统级性能对比

| Profile | 规则数 | 创建状态 | 最小化后 | 减少% | 二进制 | 编译 |
|---------|--------|---------|---------|-------|--------|------|
| demo_app | 15 | 1,178 | 1,178 | 0% | 28 KB | <0.1s |
| ippusbxd | ~60 | 1,356 | 761 | 44% | 20 KB | 0.1s |
| man | ~100 | 3,705 | 1,334 | 64% | 38 KB | 0.2s |
| tcpdump | ~150 | 4,811 | 2,379 | 51% | 76 KB | 0.3s |
| cups-browsed | ~120 | 2,701 | 1,638 | 39% | 38 KB | 0.2s |
| rsyslogd | ~130 | 2,877 | 1,931 | 33% | 43 KB | 0.2s |
| cupsd | ~250 | 7,764 | 4,536 | 42% | 112 KB | 0.5s |
| dhclient | ~300 | 7,708 | 4,948 | 36% | 120 KB | 0.5s |
| **Firefox** | **2,174** | **33,164** | **18,437** | **44%** | **475 KB** | **2.0s** |
| **Evince** | **~3000+** | **49,513** | **25,660** | **48%** | **983 KB** | **10.1s** |

**趋势**: 规则数 > 100 时，最小化稳定在 35-50% 减少率。
极少数特殊 profile (如 sanitized_helper) 可达 84%。

---

## 10. 总结：最小化的价值

### 对 Firefox 策略:
- 不做最小化: 33,164 states → CHFA 需处理更多状态 → 更大二进制 → 更慢内核匹配
- 做最小化: 18,437 states → 节省 **44%** 后续处理工作

### 对内核运行时的影响:
- 更少状态 → 更小的 next/check 表 → 更好的 cache locality
- Firefox file DFA 从 17700 entries 可能膨胀到 ~30K without minimize
- 每次文件访问都要查 DFA → 缓存命中率直接影响系统性能

### 编译时权衡:
- 最小化耗时: 约 0.2-0.5s for Firefox (总编译 2s 的 10-25%)
- 收益: 二进制缩小 ~44%, 内核查询更快
- **结论: 最小化是值得的 cost/benefit trade-off**
