# 16. 内核 DFA 匹配引擎 (Kernel-side Match Engine)

## 概述

AppArmor 的内核 DFA 匹配引擎位于 `security/apparmor/match.c`（~793 行），负责在运行时执行策略匹配。它是 LSM (Linux Security Module) 的核心热路径组件，设计目标是**零动态内存分配、O(m) 匹配复杂度**。

### 设计哲学

```
Userspace (编译期)             Kernel (运行时)
━━━━━━━━━━━━━━━━━━━         ━━━━━━━━━━━━━━━━━━━
  复杂算法                      极简查表
  DFA 构建 O(n²)               match_char O(1)/字符
  最小化 O(n²k)                纯数组索引
  CHFA 压缩                    无分支预测惩罚
  diff_encode                  do-while 循环
━━━━━━━━━━━━━━━━━━━         ━━━━━━━━━━━━━━━━━━━
  → 生成 binary blob            ← 加载+验证+匹配
```

## 关键数据结构

### struct aa_dfa — DFA 表集合

```c
// include/match.h
struct aa_dfa {
    struct kref count;        // 引用计数
    u16 flags;                // YYTH_FLAG_DIFF_ENCODE | YYTH_FLAG_OOB_TRANS
    u32 max_oob;              // OOB 转换上限
    struct table_header *tables[YYTD_ID_TSIZE];  // 8 个表
};
```

### 8 个 DFA 表

| 表 ID | 宏 | 类型 | 大小 | 含义 |
|--------|-----|------|------|------|
| YYTD_ID_ACCEPT (0) | `ACCEPT_TABLE` | u32[] | state_count | 接受状态权限 (allow) |
| YYTD_ID_BASE (1) | `BASE_TABLE` | u32[] | state_count | CHFA base 索引 + flags |
| YYTD_ID_CHK (2) | `CHECK_TABLE` | u16[] | trans_count | CHFA 验证表 |
| YYTD_ID_DEF (3) | `DEFAULT_TABLE` | u16[] | state_count | 默认/diff 转换目标 |
| YYTD_ID_EC (4) | `EQUIV_TABLE` | u8[] | 256 | 等价类映射 |
| YYTD_ID_META (5) | — | — | — | 元数据 |
| YYTD_ID_ACCEPT2 (6) | `ACCEPT_TABLE2` | u32[] | state_count | 第二接受表 (audit/other) |
| YYTD_ID_NXT (7) | `NEXT_TABLE` | u16[] | trans_count | CHFA next 表 |

### base 表的 flag 位编码

```c
#define MATCH_FLAG_DIFF_ENCODE    0x80000000  // bit 31: 差分编码状态
#define MARK_DIFF_ENCODE          0x40000000  // bit 30: 验证标记
#define MATCH_FLAG_OOB_TRANSITION 0x20000000  // bit 29: OOB 转换
#define MATCH_FLAGS_MASK          0xff000000  // 高 8 bit 为 flags
// 低 24 bit: base_idx(b) — CHFA 表起始索引
#define base_idx(X) ((X) & 0xffffff)
```

## 核心匹配算法

### match_char 宏 — 单字符匹配

```c
// match.c:409-421
#define match_char(state, def, base, next, check, C)    \
do {                                                    \
    u32 b = (base)[(state)];                           \
    unsigned int pos = base_idx(b) + (C);              \
    if ((check)[pos] != (state)) {                     \
        (state) = (def)[(state)];                      \
        if (b & MATCH_FLAG_DIFF_ENCODE)                \
            continue;                                  \
        break;                                         \
    }                                                   \
    (state) = (next)[pos];                             \
    break;                                             \
} while (1)
```

**执行流程** (每个输入字符):

```
                输入字符 C, 当前状态 S
                         │
                         ▼
            ┌─── base[S] 取 base 值 b ───┐
            │    pos = base_idx(b) + C    │
            └─────────────────────────────┘
                         │
                         ▼
              check[pos] == S ?
              ╱                ╲
           YES                  NO
            │                    │
            ▼                    ▼
     state = next[pos]     state = def[S]
     break (精确匹配)            │
                                 ▼
                     b & DIFF_ENCODE ?
                     ╱              ╲
                  YES                NO
                   │                  │
                   ▼                  ▼
              continue             break
          (用新 state 重试)    (使用 default)
```

### aa_dfa_match — 完整字符串匹配

```c
// match.c:479-506
unsigned int aa_dfa_match(struct aa_dfa *dfa, unsigned int start,
                          const char *str)
{
    u16 *def = DEFAULT_TABLE(dfa);
    u32 *base = BASE_TABLE(dfa);
    u16 *next = NEXT_TABLE(dfa);
    u16 *check = CHECK_TABLE(dfa);
    unsigned int state = start;

    if (state == 0) return 0;  // dead state

    if (dfa->tables[YYTD_ID_EC]) {
        u8 *equiv = EQUIV_TABLE(dfa);
        while (*str)
            match_char(state, def, base, next, check,
                       equiv[(u8) *str++]);
    } else {
        while (*str)
            match_char(state, def, base, next, check, (u8) *str++);
    }
    return state;  // 返回最终状态（用于查 accept 表）
}
```

**性能关键点**:
1. 所有表指针在循环外取出 → 避免重复解引用
2. 等价类分支只判断一次 → 循环内无额外条件
3. `match_char` 内联为 do-while → 差分链查找零额外调用开销

### aa_dfa_match_len — 定长匹配

与 `aa_dfa_match` 相同，但按字节长度而非 NUL 终止：

```c
// 支持匹配含 NUL 字节的路径（如 xattr 值）
for (; len; len--)
    match_char(state, def, base, next, check, (u8) *str++);
```

### aa_dfa_next — 单步转换

```c
// 用于逐字符匹配（如 aa_dfa_null_transition 的基础）
unsigned int aa_dfa_next(struct aa_dfa *dfa, unsigned int state, const char c)
```

## 高级匹配模式

### aa_dfa_match_until — 到达接受态即停

```c
// match.c:567-609
unsigned int aa_dfa_match_until(struct aa_dfa *dfa, unsigned int start,
                                const char *str, const char **retpos)
{
    // ... 标准 CHFA 查找 ...
    while (*str) {
        pos = base_idx(base[state]) + equiv[(u8) *str++];
        if (check[pos] == state)
            state = next[pos];
        else
            state = def[state];
        if (accept[state])    // ★ 一旦到达接受态就停止
            break;
    }
    *retpos = str;  // 返回匹配停止位置
    return state;
}
```

**注意**: 此函数**不支持**差分编码！没有 `MATCH_FLAG_DIFF_ENCODE` 检查。
这是因为 match_until 用于早期匹配终止的场景（如 xmatch），这些 DFA 通常较小且不启用差分编码。

### aa_dfa_leftmatch — 最长左匹配 + 循环检测

```c
// match.c:784-792
unsigned int aa_dfa_leftmatch(struct aa_dfa *dfa, unsigned int start,
                              const char *str, unsigned int *count)
```

**用途**: 在 `domain.c` 中用于 xmatch DFA 优先级计算。

**循环检测机制** (is_loop):

```c
// match.c:680-701
struct match_workbuf {
    unsigned int history[WB_HISTORY_SIZE];  // 环形缓冲 24 entries
    unsigned int pos, len;
};

static bool is_loop(struct match_workbuf *wb, unsigned int state,
                    unsigned int *adjust)
{
    // 检查当前 state 是否出现在最近历史中
    // 如果是 → 检测到循环 → 退出并 aa_dfa_match 跳过剩余
    for (i = 0; i <= wb->len; i++) {
        if (wb->history[pos] == state) {
            *adjust = i;
            return true;
        }
    }
}
```

**作用**: 对于含 `**` 通配符的路径规则，DFA 可能在某些状态间循环。
leftmatch 检测循环后快进到最终状态，避免无限循环，同时返回匹配深度作为优先级。

### aa_dfa_outofband_transition — OOB 转换

```c
// match.c:537-552
unsigned int aa_dfa_outofband_transition(struct aa_dfa *dfa, unsigned int state)
{
    u32 b = base[state];
    if (!(b & MATCH_FLAG_OOB_TRANSITION))
        return DFA_NOMATCH;
    // 使用字符 -1 (0xFF 映射) 做转换
    match_char(state, def, base, next, check, -1);
    return state;
}
```

**用途**: 在 DFA 匹配中插入"分隔符"概念，无需实际输入字符。
用于 xattr 匹配中分隔多个 xattr 值。

## DFA 在内核中的使用场景

### 1. 文件访问控制 (file.c)

```c
// file.c:255-264
unsigned int aa_str_perms(struct aa_dfa *dfa, unsigned int start,
                          const char *name, struct path_cond *cond,
                          struct aa_perms *perms)
{
    state = aa_dfa_match(dfa, start, name);  // 路径名匹配
    *perms = aa_compute_fperms(dfa, state, cond);  // 取权限
    return state;
}
```

**流程**: 文件路径 → DFA match → 到达状态 → 查 ACCEPT 表 → 提取权限位

### 2. 域转换 (domain.c)

```c
// domain.c:104-113 — 跨 profile 名称匹配
state = aa_dfa_match(profile->file.dfa, state, "&");    // 分隔符
state = aa_dfa_match(profile->file.dfa, state, name);   // profile 名

// domain.c:323 — xmatch 优先级计算
state = aa_dfa_outofband_transition(profile->xmatch, state);
state = aa_dfa_match_len(profile->xmatch, state, value, size);
```

**xmatch DFA**: 用于确定哪个 profile 最匹配执行的二进制文件。
- 每个 profile 的 xmatch 对候选路径执行 leftmatch
- 匹配深度越大 → 优先级越高 → 选用该 profile

### 3. 权限提取

```c
// file.c:213-243
struct aa_perms aa_compute_fperms(struct aa_dfa *dfa, unsigned int state,
                                  struct path_cond *cond)
{
    if (uid_eq(current_fsuid(), cond->uid)) {
        perms.allow = map_old_perms(dfa_user_allow(dfa, state));
        perms.audit = map_old_perms(dfa_user_audit(dfa, state));
        perms.quiet = map_old_perms(dfa_user_quiet(dfa, state));
    } else {
        perms.allow = map_old_perms(dfa_other_allow(dfa, state));
        // ...
    }
}
```

ACCEPT 表每个状态 32 bit 编码 owner/other 权限:
```
ACCEPT_TABLE[state]:  bit 31 = change_profile
                      bit 30 = onexec
                      bits 0-15 = permission mask (rwxalm...)
ACCEPT_TABLE2[state]: audit/quiet 权限
```

## 二进制格式与加载

### DFA 二进制头

```
Offset  Size  Field
0       4     magic (0x1B5E783D = YYTH_MAGIC, "notflex")
4       4     header_size
8       4     total_size
12      2     flags (YYTH_FLAG_DIFF_ENCODE | YYTH_FLAG_OOB_TRANS)
14      var   version string (NUL-terminated)
```

### 表序列化格式

```
每个表:
  +0   u16  table_id (YYTD_ID_xxx + 1, 加载时减 1)
  +2   u16  flags (YYTD_DATA8/16/32)
  +4   u32  hilen (高 32 bit 长度, 通常 0)
  +8   u32  lolen (元素个数)
  +12  ...  数据 (big-endian)
```

### 加载与验证 (aa_dfa_unpack)

```c
// match.c:306-407
struct aa_dfa *aa_dfa_unpack(void *blob, size_t size, int flags)
{
    // 1. 验证 magic
    if (ntohl(*(__be32 *) data) != YYTH_MAGIC) goto fail;
    
    // 2. 解析 header
    dfa->flags = ntohs(*(__be16 *) (data + 12));
    
    // 3. 逐表解包 (big-endian → host-endian)
    while (size > 0) {
        table = unpack_table(data, size);
        dfa->tables[table->td_id] = table;
    }
    
    // 4. 验证表头一致性
    verify_table_headers(dfa->tables, flags);
    
    // 5. 验证状态/转换边界 + diff_encode 链无环
    if (flags & DFA_FLAG_VERIFY_STATES)
        verify_dfa(dfa);
    
    return dfa;
}
```

### verify_dfa — 差分编码环检测

```c
// match.c:244-258
// 验证 diff_encode 链不形成环
for (i = 0; i < state_count; i++) {
    for (j = i;
         (BASE_TABLE(dfa)[j] & MATCH_FLAG_DIFF_ENCODE) &&
         !(BASE_TABLE(dfa)[j] & MARK_DIFF_ENCODE);
         j = k) {
        k = DEFAULT_TABLE(dfa)[j];
        if (j == k) goto out;     // 自环 → 错误
        if (k < j) break;         // 向回指 → 已验证
        BASE_TABLE(dfa)[j] |= MARK_DIFF_ENCODE;  // 标记已访问
    }
}
```

## 性能特征

### 匹配复杂度

| 操作 | 时间复杂度 | 空间 | 说明 |
|------|-----------|------|------|
| aa_dfa_match (无 diff) | O(m) | O(1) | m = 字符串长度，每字符一次查表 |
| aa_dfa_match (有 diff) | O(2m) | O(1) | 最坏 2m 次查表（DAG 深度保证）|
| aa_dfa_next | O(1) 或 O(d) | O(1) | d = diff 链深度，通常 ≤ 5 |
| unpack | O(n + t) | O(n + t) | n=状态, t=转换 |
| verify_dfa | O(n × d) | O(1) | d=平均链长 |

### Cache 友好性

- `def/base/next/check` 连续数组 → 顺序访问
- 典型 DFA 8980 next/check entries × 2 bytes = 18KB → 大部分在 L1/L2 cache
- 等价类表固定 256 bytes → 完全在 cache line

### 与 CHFA 的配合

内核 match_char 直接操作 CHFA double-array:
- `base[state]` 给出该状态在 next/check 表中的起始位置
- `check[pos]` 验证转换是否属于当前状态
- `next[pos]` 给出目标状态

这与经典 flex 压缩 DFA 执行方式一致，但增加了 diff_encode 支持。

## 安全性保证

### 1. 边界验证

```c
// verify_dfa(): 确保所有转换目标 < state_count
for (i = 0; i < trans_count; i++) {
    if (NEXT_TABLE(dfa)[i] >= state_count) goto out;
    if (CHECK_TABLE(dfa)[i] >= state_count) goto out;
}
```

### 2. 无动态分配

匹配路径零 kmalloc/kfree → 不会因 OOM 导致策略绕过。

### 3. 终止性

- 非 diff: 每字符恰好一次状态转换 → O(m) 有界
- diff: DAG 深度约束 + 环检测 → 有界循环

### 4. 引用计数

```c
static inline struct aa_dfa *aa_get_dfa(struct aa_dfa *dfa) {
    if (dfa) kref_get(&(dfa->count));
    return dfa;
}
static inline void aa_put_dfa(struct aa_dfa *dfa) {
    if (dfa) kref_put(&dfa->count, aa_dfa_free_kref);
}
```

并发安全: DFA 表加载后不可变 (immutable) → 读路径无锁。

## 与用户态的对应关系

| 用户态 (parser) | 内核 (match.c) | 说明 |
|---|---|---|
| `State::otherwise` | `DEFAULT_TABLE[state]` | 默认/diff 基准 |
| `State::trans` | `NEXT_TABLE + CHECK_TABLE` | CHFA 编码转换 |
| `State::perms.allow` | `ACCEPT_TABLE[state]` | 权限位 |
| `DiffEncodeFlag` | `MATCH_FLAG_DIFF_ENCODE` | base 高位 flag |
| `CHFA::next[]` | `NEXT_TABLE` | 目标状态 |
| `CHFA::check[]` | `CHECK_TABLE` | 所属状态验证 |
| `CHFA::base[]` | `BASE_TABLE` (低 24 bit) | 表偏移 |
| `equiv_classes[]` | `EQUIV_TABLE` | 字符→EC 映射 |

## 图示: 完整匹配流程

```
系统调用 (open "/home/user/doc.txt")
    │
    ▼
LSM hook (security_file_open)
    │
    ▼
AppArmor file_perm()
    │
    ▼
aa_str_perms(profile->file.dfa, DFA_START, "/home/user/doc.txt")
    │
    ▼
aa_dfa_match(): 逐字符查表
    ┌─────────────────────────────────────────┐
    │ state=1, char='/'                        │
    │   base[1]=0, pos=0+47=47               │
    │   check[47]==1 → state=next[47]=2       │
    │ state=2, char='h'                        │
    │   base[2]=256, pos=256+104=360          │
    │   check[360]==2 → state=next[360]=3     │
    │ ...                                      │
    │ state=N (final)                          │
    └─────────────────────────────────────────┘
    │
    ▼
aa_compute_fperms(dfa, state=N, cond)
    │ ACCEPT_TABLE[N] → permission bits
    │ owner/other 分支
    ▼
perms = { allow=0x1C, audit=0, quiet=0 }
    │    (read + write + append)
    ▼
aa_check_perms(): request & ~perms.allow → denied bits
    │
    ▼
返回 0 (允许) 或 -EACCES (拒绝)
```

## 总结

内核 DFA 匹配引擎是 AppArmor 的性能核心。通过编译期将策略压缩为紧凑的查找表，运行时仅需简单的数组索引即可完成复杂的路径模式匹配。`match_char` 宏的 do-while 循环优雅地统一了普通 CHFA 查找和差分编码回溯，使得同一份代码在 15 行内处理了所有匹配场景。

---

*源码版本: Linux 6.x (linux-master/security/apparmor/match.c)*
*对应用户态: AppArmor 5.0.0~alpha1*
