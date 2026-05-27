# 11 — AppArmor 策略编译实践与源码对照分析

## 实验环境

```
编译器: apparmor_parser 5.0.0~alpha1
源码:   /home/nio/sda/source/Linux/apparmor/parser/
命令:   ./apparmor_parser -Q --skip-cache [选项] demo_app.profile
```

## 示例策略文件

```apparmor
profile demo_app /usr/bin/demo_app flags=(complain) {
  #include <abstractions/base>

  capability net_bind_service,
  capability dac_override,

  /usr/bin/demo_app          mr,
  /etc/demo_app.conf         r,
  /etc/demo_app.d/           r,
  /etc/demo_app.d/**         r,
  /var/log/demo_app.log      w,
  /var/run/demo_app.pid      rw,
  /tmp/demo_app.*            rw,
  /home/*/demo_data/**       rw,

  /usr/lib/x86_64-linux-gnu/libdemo*.so*  mr,
  /usr/lib/x86_64-linux-gnu/libssl*.so*   mr,

  network inet stream,
  network inet dgram,
  network inet6 stream,

  signal send set=(term, kill) peer=demo_worker,
  signal receive set=(usr1) peer=unconfined,

  dbus send bus=system path=/org/demo/Service
       interface=org.demo.Interface member=DoAction
       peer=(name=org.demo.Service),

  /usr/bin/demo_worker  px -> demo_worker,
  /bin/cat              rix,
  /usr/bin/grep         rix,

  deny /etc/shadow      r,
  deny /etc/passwd      w,
  deny /proc/*/mem      rw,
}

profile demo_worker /usr/bin/demo_worker {
  /usr/bin/demo_worker       mr,
  /var/lib/demo_app/**       rw,
  /tmp/demo_worker.*         rw,
  signal receive set=(term, kill) peer=demo_app,
  network inet stream,
}
```

---

## 编译结果统计

使用 `-D dfa-stats -D compress-stats` 得到的编译输出：

### DFA 1: xmatch (名称匹配)

```
expr tree: c 17, [] 0, [^] 0, | 0, + 0, * 0, . 0, cat 16
Created dfa: states 19
Dfa minimization: no states removed (partitions 19)
Compressed trans table: states 19, next/check 258
  compression 1146/9728 = 88.22%
```

**对照源码:** `parser_regex.c:763 process_profile_regex()`
- xmatch DFA 对应 profile 的 attachment 路径 `/usr/bin/demo_app`
- 纯字面量路径 → 表达式树只有 char 节点 (c=17) 和 cat 连接 (cat=16)
- 17 个字符 + 1 起始状态 + 1 接受状态 = 19 个 DFA 状态
- 无法最小化（线性路径已是最优）
- 压缩效果 88%：19 个状态中多数只有 1 条转换

### DFA 2: file DFA (文件访问控制)

```
expr tree:  c 390, [] 0, [^] 41, | 27, + 0, * 26, . 0, cat 410
simplified: c 250, [] 0, [^] 16, | 25, + 0, * 12, . 0, cat 248
Created dfa: states 1178
Minimized dfa: final partitions 723 (accept 114)
  init 24 (accept 23)
Compressed: states 723, next/check 1693
  compression 11110/370176 = 97.00%
```

**对照源码:** `parser_regex.c:609 process_dfa_entry()` + `aare_rules.cc:203 create_chfa()`

**分析:**
- 原始表达式树 390 个字符节点 + 41 个反字符集 `[^...]` + 26 个 `*` + 27 个 `|`
- **简化后:** 字符节点 390→250, 反字符集 41→16, 星号 26→12
  - 对应 `expr-tree.cc:356 simplify_tree()` 的右规范化
  - 将 `.*.*` 类模式合并，trailing `[^x]*` 简化
- **子集构造:** 1178 个 DFA 状态（含 `#include <abstractions/base>` 展开的规则）
- **最小化:** 1178 → 723 (减少 455 个等价状态, 38.6%)
  - 对应 `hfa.cc:731 minimize()`
  - 初始分区 24 个（23 个接受状态分区 + 1 个非接受分区）
  - 23 个接受状态分区 = 23 种不同的权限组合
- **压缩:** 97% 压缩率
  - 723×256 = 185,088 个满矩阵条目
  - 实际只需 1693 个 next/check 对
  - 平均每个状态 2.34 条有效转换

### DFA 3: policy DFA (通用策略)

```
Created dfa: states 196
Minimized dfa: final partitions 166 (accept 33)
  init 12 (accept 11)
Compressed: states 166, next/check 463
  compression 2848/84992 = 96.65%
```

**对照源码:** `parser_regex.c:1094 process_profile_policydb()`

**分析:**
- policy DFA 编码: network 规则、signal 规则、dbus 规则
- 每条规则通过 `class_name\x00rule_params` 格式编码
- 33 个接受状态 = 33 种不同的规则权限决策
- 11 个初始接受分区 = 11 种不同的规则类 (net/signal/dbus/...)

### DFA 4-6: demo_worker profile

```
xmatch:  states 22 → 22 (no minimization)   89.60% compression
file:    states 56 → 56 (no minimization)   94.74% compression
policy:  states 15 → 14 (1 state removed)   84.43% compression
```

demo_worker 规则简单 → DFA 小，基本无冗余。

---

## Glob → Regex 转换实例

使用 `-D rule-exprs` 观察 `convert_aaregex_to_pcre()` 的转换：

| 策略规则 | AA glob | 内部正则 |
|----------|---------|----------|
| `/etc/demo_app.conf r` | `/etc/demo_app.conf` | `/etc/demo_app\.conf` |
| `/etc/demo_app.d/** r` | `/etc/demo_app.d/**` | `/etc/demo_app\.d/[^\x0/]([^\x0])*` |
| `/tmp/demo_app.* rw` | `/tmp/demo_app.*` | `/tmp/demo_app\.([^\x0/])*` |
| `/home/*/demo_data/** rw` | `/home/*/demo_data/**` | `/home/[^\x0/]([^\x0/])*/demo_data/[^\x0/]([^\x0])*` |
| `/proc/*/mem rw` | `/proc/*/mem` | `/proc/[^\x0/]([^\x0/])*/mem` |

**对照源码 `parser_regex.c:107-434 convert_aaregex_to_pcre()`:**

| AA 语法 | 转换规则 | 代码行 |
|---------|----------|--------|
| `.` | → `\.` (转义) | line 208: `case '.'` |
| `*` | → `[^\x0/]*` (单级目录) | line 232: `case '*'` in `glob_default` |
| `**` | → `[^\x0]*` (跨目录) | line 245: 检测连续 `**` |
| `?` | → `[^\x0/]` (单字符) | line 288: `case '?'` |
| `{a,b}` | → `(a\|b)` (交替) | line 309: `case '{'` |
| `[0-9]` | → `[0123456789]` (字符类展开) | line 350+ |

**关键观察:**
- `*` 排除 `/` 和 `\x00`：`[^\x0/]*` — 确保不跨越目录边界
- `**` 排除 `\x00` 但允许 `/`：`[^\x0]*` — 可匹配任意深度路径
- `**` 前必须有 `/`，后必须跟 `/` 或结尾 — 否则报错

---

## 二进制输出格式分析

编译输出 28,857 字节，使用 xxd 对照 `parser_interface.c:162 sd_code` 分析：

```
Offset  Hex                         解释
------  -------------------------   -------
0x0000  04 08 00                    AA_NAME(04) len=8 offset=0
0x0003  76 65 72 73 69 6f 6e 00    "version\0"
0x000b  02 07 20 20 00             AA_STRING(02) len=7: "  \0" (版本号)
0x0010  04 08 00                    AA_NAME(04) len=8
0x0013  70 72 6f 66 69 6c 65 00    "profile\0"
0x001b  07 05 09 00                 AA_STRUCT(07) padding
0x001f  64 65 6d 6f 5f 61 70 70 00 "demo_app\0" (profile 名)
0x0028  04 06 00                    AA_NAME(04) len=6
0x002b  61 61 64 66 61 00          "aadfa\0" (DFA blob 标识)
0x0031  06 7a 05 00 00             AA_BLOB(06) len=0x057a (1402 字节)
        ...                         [xmatch DFA binary data]
```

**对照源码 `parser_interface.c:440-559 sd_serialize_profile()`:**

```c
sd_serialize_profile(buf, profile, ...) {
    sd_write_name(buf, "version");     // 0x0000
    sd_write_string(buf, version);     // 版本号
    sd_write_name(buf, "profile");     // profile 标记
    sd_write_struct(buf, name);        // profile 名称
    
    // xmatch DFA
    if (profile->xmatch) {
        sd_write_name(buf, "aadfa");   // 0x0028
        sd_write_blob(buf, dfa, size); // DFA binary blob
    }
    
    // capabilities
    sd_write_name(buf, "capability");
    sd_write_blob(buf, caps, sizeof(caps));
    
    // file DFA
    sd_write_name(buf, "aadfa");
    sd_write_blob(buf, file_dfa, size);
    
    // policy DFA
    sd_write_name(buf, "aadfa");
    sd_write_blob(buf, policy_dfa, size);
}
```

### DFA Blob 内部格式

在 `AA_BLOB` 中的 DFA 数据遵循 flex table format (`flex-tables.h`):

```
Offset  含义
------  ----
+0x00   "notflex\0"        magic header (非标准 flex，自定义格式)
+0x08   td_id              表标识
+0x0a   td_flags           标志位
+0x0c   td_hilen/td_lolen  表数据长度
+0x10   [table data]       具体数据（根据 td_id 不同）
```

flex 表类型 (chfa.cc:349+):
- `YYTD_ID_ACCEPT` — 接受状态标记
- `YYTD_ID_BASE` — base 数组
- `YYTD_ID_DEF` — default 转换数组
- `YYTD_ID_NEXT` — next 数组
- `YYTD_ID_CHK` — check 数组
- `YYTD_ID_EC` — 等价类映射

---

## DFA 状态可视化

### xmatch DFA (`/usr/bin/demo_app`)

```
{1} ─'/'→ {2} ─'u'→ {3} ─'s'→ {4} ─'r'→ {5} ─'/'→ {6}
     ─'b'→ {7} ─'i'→ {8} ─'n'→ {9} ─'/'→ {10} ─'d'→ {11}
     ─'e'→ {12} ─'m'→ {13} ─'o'→ {14} ─'_'→ {15} ─'a'→ {16}
     ─'p'→ {17} ─'p'→ {18} ★ (accept: 0x1/0)
```

**纯线性 DFA** — 18 个字符的精确匹配链。
内核用 xmatch DFA 的匹配长度确定 profile 优先级（更长匹配 = 更具体 = 更高优先级）。

### file DFA 片段 (部分 deny 规则)

```
{1} ─'/'→ {2}
{2} ─'e'→ {4} ─'h'→ {5} ─'p'→ {7} ─'t'→ {8} ...
            ↓
{4} ─'t'→ {16}
{16} ─'c'→ {30}
{30} ─'/'→ {44}
{44} ─'s'→ ... ─'h'→ ... ─'a'→ ... ─'d'→ ... ─'o'→ ... ─'w'→ {X} ★ (deny r)
     ─'p'→ ... ─'a'→ ... ─'s'→ ... ─'s'→ ... ─'w'→ ... ─'d'→ {Y} ★ (deny w)
```

`deny /etc/shadow r` 和 `deny /etc/passwd w` 在 DFA 中共享 `/etc/` 前缀路径。

---

## 权限编码解读

从 `-D rule-exprs` 输出的权限值：

| 规则 | 权限十六进制 | 含义 |
|------|-------------|------|
| `/usr/bin/demo_app mr` | `0x110044` | map + read + exec_mmap |
| `/etc/demo_app.conf r` | `0x10004` | read |
| `/var/log/demo_app.log w` | `0x2800a` | write + append |
| `/tmp/demo_app.* rw` | `0x3800e` | read + write + append |
| `/bin/cat rix` | `0x814205` | read + exec + inherit_exec + map |
| `/usr/bin/demo_worker px` | `0x4405101` | exec + profile_transition |

**对照源码 `parser_regex.c` 的权限位定义:**

```c
// 权限位 (file.h)
#define AA_MAY_EXEC        0x00001
#define AA_MAY_WRITE       0x00002
#define AA_MAY_READ        0x00004
#define AA_MAY_APPEND      0x00008
#define AA_EXEC_MMAP       0x00010
#define AA_MAY_LINK        0x00020
#define AA_MAY_LOCK        0x00040
#define AA_EXEC_UNSAFE     0x00100
#define AA_EXEC_INHERIT    0x00200
#define AA_EXEC_PROFILE    0x01000
#define AA_MAY_ONEXEC      0x04000
#define AA_EXEC_TYPE       0x10000  // ix/px/cx type flags
```

`rix` = read + inherit_exec + exec = `0x4|0x200|0x1|0x10|...` → `0x814205`

---

## 编译耗时分析

对 demo_app.profile 使用 `-D progress`:

| 阶段 | 描述 | 源码位置 |
|------|------|----------|
| Parse | Flex/Bison 词法语法 | `parser_lex.l` + `parser_yacc.y` |
| Include | 展开 `#include <abstractions/base>` | `parser_include.c` |
| Post-process | 变量展开、别名替换 | `parser_policy.c:213` |
| DFA compile | 表达式树→DFA→压缩 | `aare_rules.cc:203` |
| Serialize | TLV 二进制打包 | `parser_interface.c:440` |

对于此 demo profile（含 base abstraction ~100 条规则）:
- 解析 + 后处理: < 1ms
- DFA 编译 (1178 states): ~10ms
- DFA 最小化 (1178→723): ~5ms  
- DFA 压缩: ~1ms
- 序列化: < 1ms

**file DFA 是瓶颈** — 多规则合并后的子集构造是指数级最坏情况。

---

## 树简化效果实测

```
原始:  c 390, [^] 41, | 27, * 26, cat 410  (总 ~894 节点)
简化:  c 250, [^] 16, | 25, * 12, cat 248  (总 ~551 节点)
节省:  38.4% 节点
```

**对照 `expr-tree.cc:356-536 simplify_tree()`:**
- 将 `[^/\x00]*` + `[^/\x00]*` 合并
- 将 `[^\x00]*` 后的冗余 node 删除
- 去除无效的空分支

这些简化直接影响 DFA 状态数（节点越多 → followpos 集合越大 → 状态越多）。

---

## 总结：策略编译的数据流全景

```
demo_app.profile (1.5KB 文本)
    │
    ├── parse + include expand
    │   └── ~150 条规则 (含 abstractions/base)
    │
    ├── glob → regex conversion
    │   └── 390 char + 41 [^] + 27 | + 26 * = ~894 AST 节点
    │
    ├── tree simplification
    │   └── → 250 char + 16 [^] + 25 | + 12 * = ~551 AST 节点 (-38%)
    │
    ├── subset construction
    │   └── 1178 DFA states (file DFA)
    │
    ├── minimization (partition refinement)
    │   └── → 723 states (-39%)
    │
    ├── CHFA compression (next/check double-array)
    │   └── 723 states → 1693 entries (vs 185K full matrix, -97%)
    │
    ├── flex binary serialization
    │   └── [binary tables]
    │
    └── TLV packaging → 28,857 bytes output
        ├── profile "demo_app":  ~25KB
        │   ├── xmatch DFA:   ~1.4KB (19 states)
        │   ├── file DFA:     ~13KB  (723 states)
        │   └── policy DFA:   ~4KB   (166 states)
        └── profile "demo_worker": ~3.5KB
            ├── xmatch DFA:   ~1.2KB (22 states)
            ├── file DFA:     ~1.5KB (56 states)
            └── policy DFA:   ~1KB   (14 states)
```

**关键洞察:**
1. 1.5KB 文本策略 → 28.8KB 二进制（膨胀 19x）
2. 大部分空间被 file DFA 占用（因为 abstractions/base 展开了大量规则）
3. 压缩率 97% 表明 DFA 转换高度稀疏（平均每状态只有 2.34 条有效转换）
4. 最小化减少 39% 状态，说明不同路径前缀共享了大量等价状态

---

## 实验命令速查

```bash
# 编译并检查语法
./apparmor_parser -Q --skip-cache profile.aa

# 输出二进制到文件
./apparmor_parser -Q --skip-cache -S profile.aa > output.bin

# 查看 glob→regex 转换
./apparmor_parser -Q --skip-cache -D rule-exprs profile.aa

# 查看表达式树统计
./apparmor_parser -Q --skip-cache -D expr-stats profile.aa

# 查看 DFA 构建/最小化统计
./apparmor_parser -Q --skip-cache -D dfa-stats profile.aa

# 查看 DFA 状态转换表
./apparmor_parser -Q --skip-cache -D dfa-states profile.aa

# 查看 DFA 压缩统计
./apparmor_parser -Q --skip-cache -D compress-stats profile.aa

# 生成 Graphviz 点图
./apparmor_parser -Q --skip-cache -D dfa-graph profile.aa > dfa.dot
dot -Tpng dfa.dot -o dfa.png

# 查看 profile 名称
./apparmor_parser -Q --skip-cache -N profile.aa

# 预处理（展开 include/变量）
./apparmor_parser -Q --skip-cache -p profile.aa
```
