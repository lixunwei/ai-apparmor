# 06 - Parser Grammar: 策略文件语法与 AST 构建

## 概述

AppArmor 策略文件通过经典的 **Flex + Bison** (lex/yacc) 工具链解析:
- `parser_lex.l` (835 行): 词法分析器，上下文相关的多状态扫描器
- `parser_yacc.y` (1811 行): 语法解析器，生成 Profile 对象和规则 AST

```
策略文本                     Lexer                    Parser
─────────                   ─────                    ──────
"deny /tmp/* rw,"  →  [TOK_DENY][TOK_ID][TOK_MODE][TOK_END_OF_RULE]
                                                       ↓
                                              cod_entry { name="/tmp/*",
                                                perms=rw, mode=DENY }
                                                       ↓
                                              Profile.entries 链表
```

---

## 1. 词法分析器 (parser_lex.l)

### 1.1 多状态设计

词法器使用 Flex 的 **%x 独占状态 (exclusive start conditions)** + **状态栈 (stack)**:

```
状态总数: 24 个

INITIAL          — 顶层，解析 profile 声明和文件规则
INCLUDE/INCLUDE_EXISTS — 处理 include 指令
ASSIGN_MODE      — 变量赋值 (@{var} = value)
NETWORK_MODE     — 网络规则关键词
MOUNT_MODE       — 挂载规则
DBUS_MODE        — D-Bus 规则
SIGNAL_MODE      — 信号规则
PTRACE_MODE      — ptrace 规则
UNIX_MODE        — Unix socket 规则
CHANGE_PROFILE_MODE — change_profile 规则
RLIMIT_MODE      — 资源限制
EXTCOND_MODE     — 扩展条件 (key=value)
EXTCONDLIST_MODE — 列表条件 (key=(val1,val2))
LIST_VAL_MODE    — 值列表 (val1, val2, val3)
LIST_COND_MODE/VAL/PAREN_VAL — 条件列表嵌套
SUB_ID/SUB_ID_WS — 子 ID 匹配
SUB_VALUE        — 子值匹配
ABI_MODE         — ABI 声明
USERNS_MODE      — user namespace
MQUEUE_MODE      — 消息队列
IOURING_MODE     — io_uring
INTEGER_MODE     — 整数值 (priority=N)
```

### 1.2 状态切换机制

```
PUSH(state)        — yy_push_state: 压栈并切换
POP()              — yy_pop_state: 弹栈恢复
BEGIN_AND_RETURN   — BEGIN直接切换（不压栈）

典型流程:
  INITIAL: 遇到 "dbus" → PUSH(DBUS_MODE), 返回 TOK_DBUS
  DBUS_MODE: 遇到 "send" → 返回 TOK_SEND
  DBUS_MODE: 遇到 "path=" → PUSH(EXTCOND_MODE), 返回 TOK_CONDID
  EXTCOND_MODE: 遇到 "(" → BEGIN(LIST_VAL_MODE), 返回 TOK_OPENPAREN
  LIST_VAL_MODE: 遇到 ")" → POP, 返回 TOK_CLOSEPAREN
  DBUS_MODE: 遇到 "," → POP, 返回 TOK_END_OF_RULE
```

### 1.3 关键词识别

```c
{VARIABLE_NAME}  → get_keyword_token(yytext)
  // 查表匹配关键词，返回对应 token:
  // "deny" → TOK_DENY, "network" → TOK_NETWORK,
  // "dbus" → TOK_DBUS, "signal" → TOK_SIGNAL, ...
  // 未匹配 → 当作 TOK_ID 返回
```

关键词匹配后**同时切换到对应状态**:
```c
case TOK_NETWORK: state = NETWORK_MODE; break;
case TOK_DBUS:    state = DBUS_MODE;    break;
case TOK_MOUNT:   state = MOUNT_MODE;   break;
...
PUSH_AND_RETURN(state, token);
```

### 1.4 include 机制

```
include <tunables/global>    → 搜索路径查找
include "/etc/apparmor.d/x"  → 绝对路径
include if exists <file>     → 不存在不报错

实现: include_filename() → fopen + yypush_buffer_state
      递归地压入新的输入缓冲区，EOF 时 yypop_buffer_state
```

支持**目录 include**: 如果路径是目录，遍历其中所有常规文件。

### 1.5 文件权限模式 (MODE_CHARS)

```flex
MODE_CHARS  ([RrWwaLlMmkXx])|(([Pp]|[Cc])[Xx])|(([Pp]|[Cc])?([IiUu])[Xx])

解读:
  r/R = read     w/W = write    a = append
  l/L = link     m/M = mmap     k = lock
  x/X = execute  
  Px/Cx = exec with profile/child transition
  Ux/Ix = exec unconfined/inherit
  PUx/CIx = combined transitions
```

---

## 2. 语法解析器 (parser_yacc.y)

### 2.1 顶层结构

```yacc
list → preamble profilelist

preamble → alias* | varassign* | abi_rule*

profilelist → profile*

profile → opt_profile_flag profile_base
profile_base → TOK_ID opt_id opt_cond_list flags '{' rules '}'
```

**策略文件** = 前言 (别名/变量/ABI声明) + Profile 列表

### 2.2 Profile 规则体

```yacc
rules → ε
      | rules abi_rule
      | rules opt_prefix rule           // 文件规则
      | rules opt_prefix network_rule   // 网络规则
      | rules opt_prefix prefix_rule    // mnt/dbus/signal/ptrace/unix/...
      | rules opt_prefix capability     // 能力规则
      | rules opt_prefix change_profile // profile切换
      | rules opt_prefix block          // 规则块 { ... }
      | rules hat                       // 子 hat
      | rules local_profile             // 嵌套 profile
      | rules cond_rule                 // 条件编译 if/else
      | rules rlimit                    // 资源限制
```

### 2.3 规则前缀 (opt_prefix)

```yacc
opt_prefix → opt_priority opt_audit_flag opt_rule_mode opt_owner_flag

opt_priority:   ε | priority=N
opt_audit_flag: ε | audit
opt_rule_mode:  ε | allow | deny | prompt
opt_owner_flag: ε | owner | other
```

前缀可组合:
```
audit deny owner /tmp/* rw,    → priority=0, audit, deny, owner
priority=10 allow /usr/** r,   → priority=10, allow
```

### 2.4 文件规则 (file_rule)

两种语法形式:
```yacc
// 形式1: 路径在前
frule → id_or_var file_perms opt_named_transition ','
  例: /usr/bin/foo rix,

// 形式2: 权限在前
frule → file_perms opt_subset_flag id_or_var opt_named_transition ','
  例: rw /tmp/data,

// 链接规则
link_rule → 'link' opt_subset id_or_var '->' id_or_var ','
  例: link subset /new -> /old,
```

### 2.5 非文件规则 (prefix_rule)

统一模式: `关键词 权限 条件列表 ,`

```yacc
prefix_rule → mnt_rule | dbus_rule | signal_rule | ptrace_rule
            | unix_rule | userns_rule | mqueue_rule | io_uring_rule
            | all_rule

dbus_rule → 'dbus' opt_dbus_perm opt_conds opt_cond_list ','
  例: dbus send bus=session path=/org/freedesktop/** peer=(name=org.freedesktop.*),

signal_rule → 'signal' opt_signal_perm opt_conds ','
  例: signal (send, receive) set=(kill, term) peer=firefox,

mount_rule → 'mount' opt_conds opt_id '->' opt_conds TOK_ID ','
  例: mount options=(rw,bind) /src -> /dst,
```

### 2.6 条件表达式 (cond)

```yacc
cond → CONDID                           // 存在性检查
     | CONDID '=' VALUE                  // 等值匹配
     | CONDID '=' '(' valuelist ')'      // 多值匹配
     | CONDID 'in' '(' valuelist ')'     // 包含检查

opt_cond_list → ε | cond_list
cond_list → CONDLISTID '=' '(' opt_conds ')'  // peer=(name=..., label=...)
```

条件用于 dbus/signal/unix/network 规则的精细化匹配。

### 2.7 条件编译 (cond_rule)

```yacc
cond_rule → 'if' expr block
          | 'if' expr block 'else' block
          | 'if' expr block 'else' cond_rule  // else-if 链

expr → '!' expr | BOOL_VAR | 'defined' SET_VAR
```

**编译时求值**: `$2->eval()` 在解析时直接计算布尔结果，
false 分支的规则直接 delete，不进入 Profile。

---

## 3. 数据结构输出

### 3.1 Profile 对象

```cpp
class Profile {
    char *name, *ns;          // 名称、命名空间
    char *attachment;          // 附加路径表达式
    flagvals flags;            // 模式标志 (complain/enforce/kill)
    struct cod_entry *entries; // 文件规则链表
    RuleList rule_ents;        // 非文件规则列表 (dbus/mount/signal/...)
    struct capabilities caps;  // capability 位图
    struct rlimits rlimits;    // 资源限制
    cond_entry_list xattrs;   // xattr 条件
    Profile *hat_table;        // 子 hat 列表
    ...
};
```

### 3.2 文件规则条目

```c
struct cod_entry {
    char *name;           // 路径 glob 字符串
    char *link_name;      // link 目标路径
    char *nt;             // named transition 目标
    perm32_t perms;       // 权限位图
    perm32_t audit;       // 审计标志
    rule_mode_t rule_mode;// ALLOW/DENY/PROMPT
    int priority;         // 优先级
    owner_t owner;        // owner/other
    pattern_t pattern_type;// Basic/TailGlob/Regex
    ...
};
```

### 3.3 规则类层次

```
prefix_rule_t (虚基类)
  ├── mnt_rule
  ├── dbus_rule
  ├── signal_rule
  ├── ptrace_rule
  ├── unix_rule
  ├── userns_rule
  ├── mqueue_rule
  ├── io_uring_rule
  ├── network_rule
  └── all_rule
```

每个规则类实现 `gen_policy_re(Profile&)` 方法，
负责将自身转化为正则字符串并添加到 policydb DFA 规则集。

---

## 4. 变量与别名系统

### 4.1 变量

```
@{HOME} = /home/*          → 集合变量
$use_dbus = true           → 布尔变量

@{HOME} += /root           → 追加值
```

变量在词法器 `processid()` 中展开 — 遇到 `@{var}` 时查 symtab 替换。

### 4.2 别名

```
alias /usr/ -> /Media/usr/    # 路径重写
```

别名在 profile 附加路径解析时应用。

---

## 5. 设计亮点

1. **上下文相关词法** — 24 个独占状态使得同一关键词在不同上下文中有不同含义
   (如 `send` 在 DBUS_MODE 返回 TOK_SEND，在 INITIAL 中是 TOK_ID)

2. **状态栈而非硬编码** — `yy_push_state/yy_pop_state` 允许任意嵌套，
   如 `dbus send path=(value1, value2)` 中的多层状态切换

3. **编译时条件求值** — `if/else` 在解析阶段直接决定，不产生运行时开销

4. **统一的前缀机制** — `opt_prefix` 对所有规则类型统一处理 priority/audit/deny/owner

5. **规则类多态** — 每种规则类型独立实现 `gen_policy_re()`，
   YACC 只负责解析，不涉及 DFA 生成细节

6. **include 缓存** — `g_includecache` 防止循环/重复 include

7. **变量展开在词法层** — 避免语法规则的组合爆炸

---

## 6. 完整解析示例

```
# /etc/apparmor.d/usr.bin.firefox
abi <abi/4.0>,

include <tunables/global>

profile firefox /usr/lib/firefox/firefox flags=(attach_disconnected) {
  include <abstractions/base>
  
  # 文件规则
  owner /home/*/.mozilla/** rwk,
  deny /etc/shadow r,
  
  # 网络规则  
  network inet stream,
  
  # D-Bus 规则
  dbus send bus=session path=/org/mozilla/**
       peer=(name=org.freedesktop.Notifications),
  
  # 信号规则
  signal (send) set=(term) peer=pulseaudio,
  
  # 能力
  capability net_bind_service,
  
  # 子 profile
  hat sandbox {
    /tmp/** rw,
  }
}
```

解析流程:
```
1. preamble: abi → 设置 policy_features
2. preamble: include → 展开到缓冲区栈
3. profile "firefox" /usr/lib/.../firefox flags=(...) {
4.   rules:
     - include → 递归展开
     - "owner" "deny" → opt_prefix
     - "/home/.../**" "rwk" → file_rule → cod_entry
     - "network" "inet" "stream" → network_rule
     - "dbus" "send" "bus=session" "path=..." "peer=(...)" → dbus_rule
     - "signal" "(send)" "set=(term)" "peer=..." → signal_rule
     - "capability" "net_bind_service" → caps.allow |= bit
     - "hat" "sandbox" { ... } → 子 Profile
5. } → profile_base 完成，调用 post_parse_profile()
```
