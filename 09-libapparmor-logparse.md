# 09 — AppArmor 日志解析子系统 (libaalogparse)

## 概述

libaalogparse 是 libapparmor 中的**审计日志解析引擎**，负责将 Linux 内核产生的 AppArmor 审计日志（文本行）解析为结构化的 `aa_log_record`。

### 设计目标
- 解析多种日志来源：`audit`（auditd）、`syslog`（rsyslog/syslog-ng）、`dmesg`（内核环形缓冲区）
- 支持 V2 语法（V1 已在 2011 年移除）
- **可重入** (reentrant) — 线程安全，无全局状态
- 容错设计 — 无法识别的日志返回 `AA_RECORD_INVALID` 而非崩溃

### 架构

```
输入: 审计日志文本行 (const char *str)
        │
        ▼
┌─────────────────────────────────────────┐
│  libaalogparse.c :: parse_record()      │  ← 唯一导出 API
│    1. malloc + _init_log_record         │
│    2. 创建 reentrant scanner            │
│    3. 调用 Bison parser                 │
│    4. 清理 scanner & buffer             │
└──────────────┬──────────────────────────┘
               │
        ┌──────┴───────┐
        ▼              ▼
┌──────────────┐ ┌──────────────┐
│  scanner.l   │ │  grammar.y   │
│  (Flex 词法) │→│  (Bison 语法)│
└──────────────┘ └──────────────┘
               │
               ▼
     aa_log_record (结构化输出)
```

---

## 核心数据结构

### aa_log_record (aalogparse.h)

```c
typedef struct aa_log_record {
    aa_record_syntax_version version;  // V1(遗留)/V2/UNKNOWN
    aa_record_event_type event;        // DENIED/ALLOWED/AUDIT/HINT/STATUS/ERROR/INVALID

    // 进程信息
    unsigned long pid;
    unsigned long peer_pid;
    unsigned long task;
    unsigned long parent;

    // 审计元数据
    long epoch;                  // UNIX 时间戳
    unsigned int audit_sub_id;   // audit(EPOCH.xxx:SUB_ID)
    char *audit_id;              // "1234567890.123:45"

    // 访问控制
    char *operation;             // "open", "exec", "mkdir" etc.
    char *denied_mask;           // "r", "w", "rwx" etc.
    char *requested_mask;
    int bitmask;                 // 数值化的权限位

    // 身份
    unsigned long fsuid;
    unsigned long ouid;
    char *profile;               // 匹配的 profile 名称
    char *peer_profile;          // 对端 profile (IPC)

    // 对象
    char *name;                  // 被访问的资源名
    char *name2;                 // 第二资源 (link/rename)
    char *comm;                  // 触发进程名或 exe 路径

    // 网络
    char *net_family;            // "inet", "inet6", "unix"
    char *net_protocol;
    char *net_sock_type;
    char *net_local_addr;
    unsigned long net_local_port;
    char *net_foreign_addr;
    unsigned long net_foreign_port;
    char *net_addr;              // unix socket addr
    char *peer_addr;

    // D-Bus
    char *dbus_bus;
    char *dbus_path;
    char *dbus_interface;
    char *dbus_member;

    // 其他
    char *signal;
    char *fs_type;               // mount fs type
    char *flags;                 // mount flags
    char *src_name;              // mount source
    char *rule_class;            // rule mediation class
    char *aa_namespace;
    char *attribute;
    char *info;                  // 附加信息
    char *peer_info;
    char *peer;
    char *active_hat;
    int error_code;
    char *execpath;
} aa_log_record;
```

### 事件类型枚举

```c
typedef enum {
    AA_RECORD_INVALID,   // 解析失败或未知格式
    AA_RECORD_ERROR,     // AppArmor 内部错误 (type=1506)
    AA_RECORD_AUDIT,     // 已审计的允许访问 (type=1501)
    AA_RECORD_ALLOWED,   // Complain 模式下的允许 (type=1502)
    AA_RECORD_DENIED,    // 拒绝访问 (type=1503)
    AA_RECORD_HINT,      // 进程追踪信息 (type=1504)
    AA_RECORD_STATUS     // 配置变更通知 (type=1505)
} aa_record_event_type;
```

**内核 audit type 映射:**

| Kernel Type | 值 | 事件 | 含义 |
|-------------|-----|------|------|
| AUDIT_APPARMOR_AUDIT | 1501 | AA_RECORD_AUDIT | 审计模式允许（已审计） |
| AUDIT_APPARMOR_ALLOWED | 1502 | AA_RECORD_ALLOWED | Complain 模式允许 |
| AUDIT_APPARMOR_DENIED | 1503 | AA_RECORD_DENIED | Enforce 模式拒绝 |
| AUDIT_APPARMOR_HINT | 1504 | AA_RECORD_HINT | 进程追踪 |
| AUDIT_APPARMOR_STATUS | 1505 | AA_RECORD_STATUS | Profile 加载/卸载 |
| AUDIT_APPARMOR_ERROR | 1506 | AA_RECORD_ERROR | 内部错误 |

---

## 导出 API

### parse_record()

```c
aa_log_record *parse_record(const char *str);
```

**功能:** 解析一行审计日志文本，返回结构化记录。

**流程:**
```
parse_record(str)
│
├── 1. NULL 检查
├── 2. malloc(sizeof(aa_log_record))
├── 3. _init_log_record(ret_record)
│       └── memset(0) + version=UNKNOWN, event=INVALID, fsuid/ouid=-1
├── 4. string_buf = {NULL, 0, 0}  ← 词法分析器的临时缓冲区
├── 5. aalogparse_lex_init_extra(&string_buf, &scanner)  ← 可重入 scanner
├── 6. aalogparse__scan_string(str, scanner)  ← 将输入字符串绑定到 scanner
├── 7. aalogparse_parse(scanner, ret_record)  ← 执行语法解析
│       └── 返回值被忽略（失败时 event = AA_RECORD_INVALID）
├── 8. aalogparse__delete_buffer(lex_buf, scanner)
├── 9. aalogparse_lex_destroy(scanner)
├── 10. free(string_buf.buf)
└── return ret_record
```

**关键设计:**
- 使用 `%option reentrant` + `bison-bridge` 实现完全线程安全
- `yyextra` 指向 `struct string_buf`，用于在词法分析中累积 quoted string
- 即使解析失败，也返回有效的 `aa_log_record`（event = INVALID），**不返回 NULL**
- 错误处理通过 `aalogparse_error()` 设置 `event = AA_RECORD_INVALID`，不打印消息（库不应向 stderr 输出）

### free_record()

```c
void free_record(aa_log_record *record);
```

逐一释放所有字符串字段（~30 个 `char*`），最后释放结构体本身。

### 辅助函数

```c
// 将 hex-encoded 字符串转为原始字节串
// "48656C6C6F" → "Hello"
char *hex_to_string(char *hexstring);

// IP 协议号 → 协议名
// 6 → "tcp", 17 → "udp"
char *ipproto_to_string(unsigned int proto);
```

---

## 词法分析器 (scanner.l)

### Flex 配置选项

```
%option noyywrap        ← 不需要多文件输入
%option reentrant       ← 可重入（无全局状态）
%option extra-type="struct string_buf*"  ← yyextra 类型
%option prefix="aalogparse_"             ← 所有函数加前缀
%option bison-bridge    ← 与 Bison pure parser 配合
%option stack           ← 支持 yy_push_state/yy_pop_state
```

### 字符类与 Token 定义

| 模式 | 含义 | 示例 |
|------|------|------|
| `ws` | 空白字符 | `[ \t\r\n\x1d]` (含 0x1d 分组分隔符) |
| `hexstring` | 偶数位十六进制 | `4865` |
| `modes` | 权限掩码 | `rwx`, `Px`, `ix`, `::r` |
| `ip_addr` | IP 地址 | `[a-f0-9.:]{3,}` (IPv4 和 IPv6) |
| `syslog_month` | 月份名 | `Jan`, `February`, `Oct` |
| `hhmmss` | 时:分:秒 | `13:18:59` |
| `dmesg_timestamp` | dmesg 时间戳 | `[82789.550826]` |

### 事件类型 Token

| Token 模式 | 日志格式 | 说明 |
|------------|----------|------|
| `APPARMOR_DENIED` | `type=APPARMOR_DENIED` | 新格式 audit type |
| `"DENIED"` | `apparmor="DENIED"` | 带引号的事件类型 |
| `AVC` | `type=AVC` | LSM AVC 格式 |
| `USER_AVC` | `type=USER_AVC` | 用户空间 AVC |
| `UNKNOWN[1507]` | `type=UNKNOWN[1507]` | 未知类型(含数字) |

### 关键字 Token (60+)

词法分析器定义了 **60+ 个关键字 token**，覆盖所有审计日志字段：

```
key_operation → "operation"     key_name → "name"
key_profile   → "profile"      key_pid  → "pid"
key_comm      → "comm"         key_mask → "mask"
key_family    → "family"       key_bus  → "bus"
key_signal    → "signal"       key_class → "class"
...
```

### 排他启动条件 (Exclusive Start Conditions)

Scanner 使用 **10 个排他启动条件** 实现上下文敏感的词法分析：

| 条件 | 用途 | 触发/退出 |
|------|------|-----------|
| `quoted_string` | 解析双引号包裹的字符串 | `"` 进入，`"` 退出 |
| `single_quoted_string` | 单引号字符串 | `'` 进入/退出 |
| `sub_id` | 括号内的子标识符 | `(` 进入，`)` 退出 |
| `audit_id` | 审计 ID 格式 `(EPOCH.xxx:N)` | `audit` 进入 (push) |
| `hostname` | syslog 主机名 | 时间字段后进入 |
| `dmesg_timestamp` | dmesg `[xxx.xxx]` 时间戳 | kernel: 后进入 |
| `safe_string` | 安全字符串(hex 或 quoted) | name/profile 等字段后进入 |
| `audit_types` | 事件类型值 | type=/apparmor= 后进入 |
| `ip_addr` | IP 地址匹配 | laddr/faddr 后进入 (push) |
| `other_audit` | 非 AppArmor audit | 未知 type 后进入 |
| `unknown_message` | 无法识别的消息 | 兜底：吞掉剩余内容 |

### 字符串缓冲区机制

```c
struct string_buf {
    char *buf;
    unsigned int buf_len;
    unsigned int buf_alloc;
};
```

**算法:** 指数扩容 (exponential growth)

```c
void string_buf_append(struct string_buf *cb, unsigned int length, char *text) {
    // 初始分配 128 字节
    if (cb->buf == NULL) string_buf_reset(cb);  // alloc = 128
    
    cb->buf_len += length;
    // 容量不足时翻倍扩容
    while (cb->buf_len >= cb->buf_alloc) {
        cb->buf_alloc *= 2;
        cb->buf = realloc(cb->buf, cb->buf_alloc);
    }
    memcpy(cb->buf + current_length, text, length);
    cb->buf[cb->buf_len] = '\0';
}
```

**用途:** 处理带转义的 quoted string，如 `"hello \"world\""`。
- 遇到 `"` 时 `string_buf_reset()` 清零
- 遇到 `\\(.|\\n)` 时追加转义字符
- 遇到 `[^\\\n\"]+` 时批量追加
- 遇到闭合 `"` 时 `strdup(buf)` 输出

### 安全字符串 (safe_string)

AppArmor 内核可能以两种方式输出字段值：
1. **Quoted:** `name="/home/user/.ssh/"` — 直接引号包裹
2. **Hex-encoded:** `comm=4143504920506F6C6C6572` — 当含不可打印字符时

`safe_string` 条件同时处理这两种：
```flex
<safe_string>{
    \"         { string_buf_reset(yyextra); BEGIN(quoted_string); }
    {hexstring} { yylval->t_str = hex_to_string(yytext); BEGIN(INITIAL); return(TOK_HEXSTRING); }
}
```

---

## 语法分析器 (grammar.y)

### Bison 配置

```yacc
%define api.pure full           ← 纯解析器（可重入）
%lex-param{void *scanner}       ← 将 scanner 传给 yylex
%parse-param{void *scanner}     ← scanner 也传给 yyparse
%parse-param{aa_log_record *ret_record}  ← 输出参数
```

### 顶层产生式 — 4 种日志来源

```
log_message: audit_type       ← type=XX msg=audit(...) ...
           | dmesg_type       ← [timestamp] audit: type=... ...
           | syslog_type      ← Month DD HH:MM:SS host kernel: ...
           | audit_dispatch   ← msg=audit(...) ... (auditd 直接分发)
           ;
```

### 日志格式示例

#### 1. audit type 格式 (auditd 原生)

```
type=APPARMOR_DENIED msg=audit(1279948288.415:39): apparmor="DENIED"
  operation="open" profile="/usr/sbin/cupsd" name="/home/user/.ssh/"
  pid=12333 comm="ls" requested_mask="r" denied_mask="r" fsuid=0 ouid=1000
```

解析路径: `audit_type → key_type → new_syntax → TOK_TYPE_AA_REJECT audit_msg key_list`

#### 2. AVC 格式 (LSM 通用)

```
type=AVC msg=audit(1279948288.415:39): apparmor="DENIED"
  operation="open" ...
```

解析路径: `audit_type → TOK_TYPE_LSM_AVC audit_msg key_list`

#### 3. syslog 格式

```
Sep  2 11:53:23 utopic-amd64 kernel: [182243.243324] audit: type=1400
  audit(1409684003.960:273342): apparmor="DENIED" operation="mkdir" ...
```

解析路径: `syslog_type → syslog_date syslog_id TOK_DMESG_STAMP key_type audit_id key_list`

#### 4. dmesg 格式

```
[182243.243324] audit: type=1400 audit(1409684003.960:273342):
  apparmor="DENIED" ...
```

解析路径: `dmesg_type → TOK_DMESG_STAMP TOK_AUDIT TOK_COLON key_type audit_id key_list`

### audit_id 解析

```yacc
audit_id: TOK_AUDIT TOK_OPEN_PAREN TOK_AUDIT_DIGITS TOK_PERIOD
          TOK_AUDIT_DIGITS TOK_COLON TOK_AUDIT_DIGITS TOK_CLOSE_PAREN TOK_COLON
{
    asprintf(&ret_record->audit_id, "%s.%s:%s", $3, $5, $7);
    ret_record->epoch = atol($3);        // UNIX 时间戳
    ret_record->audit_sub_id = atoi($7); // 序列号
}
```

格式: `audit(1279948288.415:39):` → epoch=1279948288, sub_id=39

### key_list — 键值对解析

`key_list` 是解析的核心，处理 `key=value` 对的序列：

```yacc
key_list: key
        | key_list key    ← 左递归，逐个累积
        ;
```

每个 `key` 规则直接将解析结果写入 `ret_record`：

```yacc
key: TOK_KEY_OPERATION TOK_EQUALS TOK_QUOTED_STRING
     { ret_record->operation = $3; }
   | TOK_KEY_NAME TOK_EQUALS safe_string
     { ret_record->name = $3; }
   | TOK_KEY_PROFILE TOK_EQUALS safe_string
     { ret_record->profile = $3; }
   | TOK_KEY_PID TOK_EQUALS TOK_DIGITS
     { ret_record->pid = $3; }
   // ... 40+ 更多字段规则
   ;
```

### 特殊处理

#### 字段别名

```yacc
| TOK_KEY_LABEL TOK_EQUALS safe_string
  { ret_record->profile = $3; }       // label= 映射到 profile
| TOK_KEY_PEER_LABEL TOK_EQUALS safe_string
  { ret_record->peer_profile = $3; }  // peer_label= 映射到 peer_profile
| TOK_KEY_TARGET TOK_EQUALS safe_string
  { ret_record->name2 = $3; }         // target= 映射到 name2
| TOK_KEY_CAPNAME TOK_EQUALS TOK_QUOTED_STRING
  { ret_record->name = $3; }          // capname= 映射到 name
```

#### exe/comm 冲突解决

```yacc
| TOK_KEY_EXE TOK_EQUALS safe_string
  { free(ret_record->comm);
    ret_record->comm = $3; }  // exe= 和 comm= 共享同一字段
| TOK_KEY_COMM TOK_EQUALS safe_string
  { free(ret_record->comm);
    ret_record->comm = $3; }
```

#### 协议号 → 名称转换

```yacc
protocol: TOK_QUOTED_STRING
        | TOK_DIGITS
          { $$ = ipproto_to_string($1); }  // 6 → "tcp"
        ;
```

#### 忽略的字段

某些字段被静默丢弃（保持前向兼容）：
- `FSUID="username"` / `OUID="username"` — 字符串形式的用户名（数字已保存）
- `hostname=` / `terminal=` — USER_AVC 消息中的额外字段
- `capability=N` — 数字能力号（由 capname= 提供名称）
- `offset=N` — 策略加载错误偏移量
- `sauid=` / `ses=` — 审计会话 ID

#### 未知消息兜底

```yacc
key: TOK_MSG_REST
     {
         ret_record->event = AA_RECORD_INVALID;
         ret_record->info = $1;    // 将无法解析的部分保存到 info
     }
```

### apparmor= 事件类型解析

两种格式共存：
1. **type= 字段中的数字:** `type=1503` → `lookup_aa_event(1503)` → `AA_RECORD_DENIED`
2. **apparmor= 字段中的字符串:** `apparmor="DENIED"` → `TOK_TYPE_REJECT` → 直接赋值

```yacc
apparmor_event:
    TOK_TYPE_REJECT   { ret_record->event = AA_RECORD_DENIED; }
  | TOK_TYPE_AUDIT    { ret_record->event = AA_RECORD_AUDIT; }
  | TOK_TYPE_COMPLAIN { ret_record->event = AA_RECORD_ALLOWED; }
  | TOK_TYPE_HINT     { ret_record->event = AA_RECORD_HINT; }
  | TOK_TYPE_STATUS   { ret_record->event = AA_RECORD_STATUS; }
  | TOK_TYPE_ERROR    { ret_record->event = AA_RECORD_ERROR; }
  ;
```

---

## 可重入设计

### 线程安全保证

| 组件 | 机制 |
|------|------|
| Flex scanner | `%option reentrant` → 所有状态在 `yyscan_t` 对象中 |
| Bison parser | `%define api.pure full` → 无全局 `yylval`/`yynerrs` |
| 字符串缓冲区 | `yyextra` (per-scanner instance) |
| 输出记录 | `%parse-param{aa_log_record *ret_record}` |

### 调用链

```
parse_record(str)
  │
  ├── aalogparse_lex_init_extra(&string_buf, &scanner)
  │   └── 分配 scanner 对象，设置 yyextra = &string_buf
  │
  ├── aalogparse__scan_string(str, scanner)
  │   └── 创建 YY_BUFFER_STATE，绑定输入字符串
  │
  ├── aalogparse_parse(scanner, ret_record)
  │   └── Bison 解析循环:
  │       ├── aalogparse_lex(&yylval, scanner)  ← 获取下一个 token
  │       ├── 执行归约动作 → 填充 ret_record
  │       └── 重复直到 EOF 或错误
  │
  ├── aalogparse__delete_buffer(lex_buf, scanner)
  ├── aalogparse_lex_destroy(scanner)
  └── free(string_buf.buf)
```

### 重入测试

`tst_aalogparse_reentrancy.c` 验证线程安全：
- 创建 `NUM_THREADS` 个线程
- 每个线程解析不同日志行
- 比较结果确保互不干扰

---

## 日志格式完整示例

### 文件访问拒绝

```
type=AVC msg=audit(1279948288.415:39): apparmor="DENIED"
  operation="open" parent=12332 profile="/usr/sbin/cupsd"
  name="/home/user/.ssh/" pid=12333 comm="ls"
  requested_mask="r" denied_mask="r" fsuid=0 ouid=1000
```

**解析结果:**
```
event = AA_RECORD_DENIED
operation = "open"
profile = "/usr/sbin/cupsd"
name = "/home/user/.ssh/"
pid = 12333
comm = "ls"
requested_mask = "r"
denied_mask = "r"
fsuid = 0
ouid = 1000
parent = 12332
epoch = 1279948288
audit_sub_id = 39
```

### Syslog 格式 (含 dmesg 时间戳)

```
Sep  2 11:53:23 utopic-amd64 kernel: [182243.243324]
  audit: type=1400 audit(1409684003.960:273342):
  apparmor="DENIED" operation="mkdir"
  profile="/home/ubuntu/bzr/apparmor/tests/regression/apparmor/mkdir"
  name="/tmp/sdtest.7283-14445-r31VAP/tmpdir/"
  pid=7314 comm="mkdir" requested_mask="c" denied_mask="c"
  fsuid=0 ouid=0
```

### Hex-encoded comm 字段

```
comm=4143504920506F6C6C6572
```

→ hex_to_string → `"ACPI Poller"`

### 0x1d 分隔符格式

```
type=AVC msg=audit(...): ... FSUID="otis" OUID="root"
```

字段间使用 `\x1d` (ASCII Group Separator) 分隔。Scanner 的 `ws` 模式包含 `\x1d`。

---

## 错误处理策略

| 场景 | 行为 |
|------|------|
| 输入为 NULL | `parse_record()` 返回 NULL |
| malloc 失败 | 返回 NULL |
| 完全无法识别的格式 | 返回 `event=AA_RECORD_INVALID` |
| 部分解析失败 | 已解析字段保留，event=INVALID |
| 未知 audit type | `lookup_aa_event()` 返回 INVALID |
| Scanner 无法匹配 | `BEGIN(unknown_message)` → 吞掉剩余文本到 info |
| Bison 语法错误 | `aalogparse_error()` 设 event=INVALID，不打印 |

**核心原则:** 永远不崩溃、不向 stderr 输出（作为库的基本要求）。

---

## 内存管理

### 所有权模型

- `parse_record()` 分配 `aa_log_record` 和所有字符串字段
- 调用者拥有返回的记录，必须用 `free_record()` 释放
- 内部字符串（`strdup`/`hex_to_string`/`asprintf` 产生）在 grammar 动作中直接赋值给记录字段
- `string_buf` 是临时缓冲区，在 `parse_record()` 返回前释放
- Bison `%destructor` 确保语法错误时 token 值不泄漏

### free_record 释放顺序

```c
void free_record(aa_log_record *record) {
    // 逐一检查并释放 ~30 个字符串字段
    free(record->operation);
    free(record->requested_mask);
    free(record->denied_mask);
    free(record->profile);
    // ... (省略其余)
    free(record);  // 最后释放结构体
}
```

---

## 性能特征

| 维度 | 分析 |
|------|------|
| 时间复杂度 | O(n) — 单遍扫描，每个字符最多读一次 |
| 空间开销 | O(n) — string_buf 最大 = 最长字段值 |
| 内存分配 | ~30 次 strdup + 1 次 malloc(record) per parse |
| 栈深度 | Bison LALR(1) — O(grammar_depth) ≈ 恒定 |
| 关键瓶颈 | strdup/malloc (可用内存池优化但未实现) |

### 测试覆盖

测试套件包含 **172 个测试用例** (`.in`/`.out`/`.err`/`.profile` 四元组)，覆盖：
- 所有日志来源格式 (audit/syslog/dmesg)
- 所有事件类型 (DENIED/ALLOWED/AUDIT/HINT/STATUS/ERROR)
- 所有字段类型 (文件/网络/DBus/signal/mount/capability)
- hex-encoded 字符串
- 0x1d 分隔符
- USER_AVC 消息
- 未知类型兜底

---

## 与工具链的集成

### aa-logprof / aa-genprof

AppArmor 的策略学习工具通过此库解析内核日志：

```
内核 audit 子系统
    │
    ▼ 写入 audit.log 或 syslog
日志文件/journalctl
    │
    ▼ 逐行读取
parse_record(line)
    │
    ▼
aa_log_record
    │
    ▼ 根据 event/operation/name/profile
aa-logprof: 提示用户是否允许该操作 → 更新 profile
```

### C++ 兼容性

`aalogparse.h` 通过宏解决 C++ 保留字冲突：
```c
#if !defined(SWIG) && !defined(__cplusplus)
#define class rule_class      // C 代码中重命名
#define namespace aa_namespace
#endif
```

SWIG 绑定（Python/Perl）使用 `%rename` 指令处理。

---

## 关键源文件索引

| 文件 | 行数 | 职责 |
|------|------|------|
| `include/aalogparse.h` | 150 | 公共 API: aa_log_record 结构体, parse_record, free_record |
| `src/libaalogparse.c` | 225 | API 实现: parse_record, free_record, hex_to_string, ipproto_to_string |
| `src/scanner.l` | 422 | Flex 词法分析器: 10个排他条件, 60+ token, 可重入 |
| `src/grammar.y` | 477 | Bison 语法: 4种日志源, 40+ key 规则, 纯解析器 |
| `src/parser.h` | 44 | 内部头文件: string_buf, audit type 常量 |
| `src/af_protos.h` | - | IP 协议号→名称映射表 (via #include) |

---

## 设计总结

libaalogparse 是一个典型的 **Flex/Bison 可重入解析器**设计：

1. **分层清晰:** 词法(token化) → 语法(结构化) → 语义(填充记录)
2. **上下文敏感词法:** 通过 start condition stack 解决 key/value 的不同词法需求
3. **容错优先:** 未知格式降级为 INVALID 而非崩溃
4. **零全局状态:** 所有状态通过参数传递 (scanner, ret_record, string_buf)
5. **内存安全:** %destructor 防止 token 泄漏，free_record 统一释放

**局限:**
- 每次解析 ~30 次 malloc（无内存池）
- 不支持流式解析（每次只能处理完整一行）
- V1 语法支持已移除（2011），但枚举值保留以维持 ABI
