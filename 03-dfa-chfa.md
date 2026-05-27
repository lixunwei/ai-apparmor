# 03 - CHFA: 压缩状态机与序列化算法分析

## 概述

`parser/libapparmor_re/chfa.h` 和 `chfa.cc` 实现了 **CHFA (Compressed HFA)**——将 DFA 压缩为紧凑的转换表格式，可被内核高效加载和匹配。

这是 DFA 流水线的最后阶段：
```
Expression Tree → DFA (hfa.cc) → 最小化 → 差分编码 → CHFA 压缩 → flex 二进制表 → 内核加载
```

压缩方案基于经典的 **flex/lex 转换表格式**（next/check 双数组），这是编译器词法分析中广泛使用的稀疏矩阵压缩技术。

---

## 核心数据结构

### CHFA 类

```cpp
// chfa.h:38
class CHFA {
    std::vector<uint32_t> accept;          // 接受权限表 (allow)
    std::vector<uint32_t> accept2;         // 接受权限表2 (audit/quiet)
    DefaultBase default_base;              // (默认状态, 基址) 对
    NextCheck next_check;                  // (下一状态, 检查状态) 对
    const State *start;                    // 起始状态
    Renumber_Map num;                      // State* → 序号映射
    std::map<transchar, transchar> eq;     // 等价类映射
    unsigned int chfaflags;                // 标志 (差分编码/OOB)
    transchar max_eq;                      // 最大等价类值
    ssize_t first_free;                    // 空闲列表头
};
```

### 存储布局（4 个核心表）

```
┌─────────────────────────────────────────────────────────┐
│  accept[state_id]     → 权限值 (allow)                  │  per-state
│  accept2[state_id]    → 权限值 (audit/quiet)            │  per-state
│  default_base[state_id].first  → 默认转换目标状态        │  per-state
│  default_base[state_id].second → 基址 (base)            │  per-state
├─────────────────────────────────────────────────────────┤
│  next_check[offset].first  → 下一状态 (next)            │  sparse table
│  next_check[offset].second → 拥有者状态 (check)         │  sparse table
└─────────────────────────────────────────────────────────┘
```

### 运行时匹配逻辑（内核侧）

```
match(state, input_char):
    // 1. 应用等价类
    c = eq[input_char]  (如果有等价类表)

    // 2. 查找转换
    loop:
        base = default_base[state].second & ~BASE32_FLAGS
        offset = base + c
        if (next_check[offset].second == state)  // check 验证
            return next_check[offset].first      // 命中，返回 next
        if (base & DiffEncodeBit32)
            state = default_base[state].first    // 差分编码，递归到基准状态
            goto loop
        return default_base[state].first         // 未命中，返回默认状态
```

---

## 核心算法: Next/Check 双数组压缩

### 原理

DFA 转换表本质是一个 `states × chars` 的稀疏矩阵。大部分条目为"默认转换"，只有少数是有效转换。

**双数组压缩** 将每个状态的有效转换"散布"到一个共享的一维数组中：
- 每个状态有一个 `base` 值，其转换 `trans[c]` 存储在 `next_check[base + c]`
- `check` 字段验证该位置确实属于该状态（避免冲突误判）

```
状态 S 的转换 c → T:
  存储: next_check[base(S) + c] = (T, S)
  查找: if next_check[base(S) + c].check == S → 返回 next_check[base(S) + c].next
```

### 插入算法 (insert_state)

```cpp
void CHFA::insert_state(free_list, State *from, DFA &dfa) {
    // 1. 找到第一个能容纳所有转换的 base 值
    //    使用 free_list 加速查找空闲位置
    base = find_first_fit(free_list, from->trans);

    // 2. 在 next_check 中写入所有转换
    for (每个转换 (char, target) ∈ from->trans) {
        next_check[base + char] = (target, from);
        // 从 free_list 中移除已占用位置
    }

    // 3. 记录 base 和默认状态
    default_base.push_back((from->otherwise, base | flags));
}
```

### fits_in — 冲突检测

```cpp
bool CHFA::fits_in(free_list, size_t pos, StateTrans &trans) {
    ssize_t base = pos - trans.begin()->first.c;
    if (base < 0) return false;

    for (每个转换字符 c) {
        offset = base + c;
        if (offset < next_check.size() && next_check[offset].second != NULL)
            return false;  // 位置已被占用
    }
    return true;
}
```

### 空闲列表 (Free List)

使用双向链表跟踪 next_check 中的空闲位置：
```cpp
vector<pair<size_t, size_t>> free_list;  // [i] = (prev_free, next_free)
ssize_t first_free;                       // 链表头
```

插入状态时从 first_free 开始遍历，找到第一个 fits_in 的位置。

### 排序优化

```cpp
if (opts.control & CONTROL_DFA_TRANS_HIGH) {
    // 按转换数量降序排列：转换多的状态优先插入
    // 这样大块先占位，小块更容易找到间隙
    size_t ord = ((max_range - trans.size()) << ord_range) | (max_range - range);
    order.insert(make_pair(ord, state));
}
```

---

## 序列化格式: Flex Binary Tables

### 文件结构

```
┌────────────────────────────────┐
│ table_set_header               │  12 bytes + version string + pad64
│   th_magic = 0x1B5E783D        │
│   th_flags = chfaflags         │
│   th_hsize, th_ssize           │
├────────────────────────────────┤
│ Table: YYTD_ID_ACCEPT (1)      │  uint32_t[] — 允许权限
├────────────────────────────────┤
│ Table: YYTD_ID_ACCEPT2 (7)     │  uint32_t[] — 审计权限 (可选)
├────────────────────────────────┤
│ Table: YYTD_ID_EC (5)          │  uint8_t[256] — 等价类 (可选)
├────────────────────────────────┤
│ Table: YYTD_ID_BASE (2)        │  uint32_t[] — 基址表
├────────────────────────────────┤
│ Table: YYTD_ID_DEF (4)         │  uint16/32_t[] — 默认状态表
├────────────────────────────────┤
│ Table: YYTD_ID_NXT (8)         │  uint16/32_t[] — next 表
├────────────────────────────────┤
│ Table: YYTD_ID_CHK (3)         │  uint16/32_t[] — check 表
└────────────────────────────────┘
```

### 每个表的格式

```cpp
struct table_header {
    uint16_t td_id;       // 表 ID (YYTD_ID_*)
    uint16_t td_flags;    // 元素大小 (1/2/4 bytes)
    uint32_t td_hilen;    // 高 32 位长度 (未使用)
    uint32_t td_lolen;    // 元素数量
    // 后跟 data[] 和 pad64
};
```

### 标志位

```cpp
#define YYTH_FLAG_DIFF_ENCODE  1   // 使用了差分编码
#define YYTH_FLAG_OOB_TRANS    2   // 存在 OOB 转换

#define DiffEncodeBit32        0x80000000  // base 值中的差分标记
#define MATCH_FLAG_OOB_TRANSITION 0x20000000  // base 值中的 OOB 标记
```

### 状态类型选择

```cpp
void CHFA::flex_table(ostream &os, optflags const &opts) {
    if (states > 65535)
        flex_table_serialize<uint32_t>(os, (1 << 24) - 1);  // 32位状态
    else
        flex_table_serialize<uint16_t>(os, (1 << 16) - 1);  // 16位状态
}
```

---

## base 字段编码

base 字段的高 8 位存储标志，低 24 位存储实际基址：

```
┌────────────────────────────────────────┐
│ bit 31: DiffEncodeBit32 (差分编码)      │
│ bit 29: MATCH_FLAG_OOB_TRANSITION      │
│ bit 0-23: 实际基址值                    │
└────────────────────────────────────────┘

#define base_mask_size(X) ((X) & ~BASE32_FLAGS)  // 提取实际基址
```

---

## 压缩效果

代码中输出的统计信息示例：
```
Compressed trans table:
  states N, next/check M, optimal O
  avg/state = M/N
  compression = size / (512 * N) = X%
```

- `optimal`: 所有转换的总数（不含默认）
- 理想情况下 next_check 接近 optimal（无碎片）
- 压缩比对标全展开 (512 bytes/state for 256-char alphabet)

---

## 与内核的接口

CHFA 产生的二进制表通过 `parser_interface.c` 写入内核的 `/sys/kernel/security/apparmor/.load` 接口。内核侧的匹配引擎（`security/apparmor/match.c`）使用相同的 next/check 逻辑进行策略匹配。

---

## 文件统计

| 文件 | 行数 | 内容 |
|------|------|------|
| chfa.h | 68 | CHFA 类定义 |
| chfa.cc | 517 | 压缩算法与 flex 表序列化 |
| flex-tables.h | 43 | 表头格式定义 |

---

## 参考

- Flex (Fast Lexical Analyzer) 内部表格式
- Aho-Corasick 双数组压缩（类似思想）
- next/check 压缩: Tarjan & Yao "Storing a Sparse Table" (1979)
