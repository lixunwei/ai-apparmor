# 05 - Parser Regex: File Glob → 正则转换与 DFA 编排

## 概述

`parser_regex.c` (1435 行) 是 AppArmor 策略编译器的**核心连接层**，负责:
1. 将用户编写的 file glob 模式转换为内部正则表达式
2. 将策略规则（文件规则、dbus、mount、signal 等）喂入 `aare_rules` DFA 引擎
3. 编排整个 profile 的 DFA 编译流程

```
用户策略文件                    内部处理
─────────────                  ──────────
/usr/bin/*      ──┐
/etc/foo/**     ──┤ convert_aaregex_to_pcre()     aare_rules
{bin,sbin}/*    ──┤────────────────────────→      .add_rule()
/dev/[a-z]*     ──┘                               .create_dfablob()
                                                      ↓
                                                  Binary DFA blob
```

---

## 1. Glob → 正则转换 (convert_aaregex_to_pcre)

### 1.1 设计思想

AppArmor 的 file glob 语法是 shell glob 的超集，但 DFA 引擎只接受正则。
此函数将 AA glob 翻译为等价的 PCRE-like 正则（注意不是真正的 PCRE，
而是 `parse.y` 定义的简化正则子集）。

### 1.2 转换规则表

| AA Glob | glob_default 模式 | glob_null 模式 | 说明 |
|---------|-------------------|----------------|------|
| `*` | `[^/\x00]*` | `[^/]*` | 单级通配，不跨目录 |
| `**` | `[^\x00]*` | `.*` | 多级通配，跨目录 |
| `?` | `[^/\x00]` | `[^/]` | 单字符，不匹配 `/` |
| `/*` | `/[^/\x00][^/\x00]*` | `/[^/][^/]*` | 目录后单级（至少1字符） |
| `/**` | `/[^/\x00][^\x00]*` | `/[^/].*` | 目录后多级（至少1字符） |
| `[a-z]` | `[a-z]` | `[a-z]` | 字符集直接透传 |
| `{a,b}` | `(a\|b)` | `(a\|b)` | 交替组 → 正则分组 |
| `.` | `\.` | `\.` | 转义 → 字面点号 |
| `\*` | `\*` | `\*` | 转义 → 字面星号 |

### 1.3 两种 glob 模式

- **glob_default** — 文件路径模式，`\x00` 作为 DFA 段分隔符不可匹配
- **glob_null** — xattr 值模式，允许匹配 `\x00`（NULL 只作段分隔，不是值的一部分）

### 1.4 核心算法伪代码

```
function convert_aaregex_to_pcre(aare, anchor, glob, &pcre):
    if anchor: pcre += "^"
    
    while *sptr:
        if bEscape:
            // 处理转义字符
            case '*': pcre += "\\*"       // 字面星号
            case '?': pcre += "?"         // 字面问号
            default: pcre += str_escseq() // \x00, \n 等
            bEscape = false
        else:
            case '\\': bEscape = true; continue
            case '*':
                if 在 "/*" 上下文且后跟 "/" 或 EOF:
                    pcre += "[^/\x00]"  // 防止匹配空路径组件
                if *(sptr+1) == '*':
                    pcre += "[^\x00]*"  // 跨目录通配
                    ptype = TailGlob (如果是尾部)
                else:
                    pcre += "[^/\x00]*" // 单目录通配
                    ptype = Regex
            case '?':  pcre += "[^/\x00]"
            case '[':  incharclass = 1; pcre += "["
            case ']':  incharclass = 0; pcre += "]"
            case '{':  ingrouping++; pcre += "("
            case '}':  ingrouping--; pcre += ")"
            case ',':  if ingrouping: pcre += "|"  // 交替分隔
            case '.'+|()^$: pcre += "\\" + char   // 转义 PCRE 元字符
            default:   pcre += char
    
    if anchor: pcre += "$"
    return ptype
```

### 1.5 Pattern 类型分类

```c
enum pattern_t {
    ePatternBasic,     // 纯字面路径，无通配符 → 可用字符串比较
    ePatternTailGlob,  // 仅尾部 ** → 可用前缀匹配优化
    ePatternRegex,     // 完整正则 → 需要 DFA
    ePatternInvalid,   // 语法错误
};
```

编译器利用 `ptype` 判断是否需要生成 DFA:
- `ePatternBasic`: 无需 DFA，可直接字符串比较
- `ePatternTailGlob`: 可能可以优化为前缀匹配
- `ePatternRegex`: 必须走完整 DFA 流程

### 1.6 "至少一个字符" 规则

当 `*` 或 `**` 紧跟在 `/` 后面、且后面也是 `/` 或字符串结尾时，
转换器额外插入 `[^/\x00]`：

```
/foo/*   → /foo/[^/\x00][^/\x00]*
/foo/**  → /foo/[^/\x00][^\x00]*
```

这确保 `/foo/` 不会被 `/foo/*` 匹配（路径组件必须非空）。

---

## 2. 交替组 (Alternation) 处理

AppArmor 支持类似 Bash 的 `{a,b,c}` 交替语法:

```
/usr/{bin,sbin}/foo → 正则: /usr/(bin|sbin)/foo
```

实现细节:
- `{` → `(` 开分组，`ingrouping++`
- `,` → `|` 在分组内转为交替
- `}` → `)` 关分组，`ingrouping--`
- 嵌套深度限制: `MAX_ALT_DEPTH = 50`
- 分组内必须有逗号分隔的至少2项，否则报错

**字符类内不展开**: `[{a,b}]` 保持字面含义。

---

## 3. 数值范围正则生成 (bignum + regex_range)

用于将数值范围（如 UID/GID 范围、端口范围）转换为匹配该范围的正则:

### 3.1 算法: 区间分解

```
输入: start=15, end=234
目标: 生成一个正则，精确匹配 [15, 234] 范围内的所有十进制数

算法:
1. 向前推进: 从 start 开始，找到能以相同前缀表达的最大上界
   15→19, 20→99, 100→199
2. 向后回退: 从 end 开始，找到能以相同前缀表达的最小下界
   234←200
3. 填充中间: 如果还有间隙，直接用通用模式
```

### 3.2 upper_bound_regex / lower_bound_regex

```cpp
// upper_bound_regex: 将非零最低位以下全部填满为 base-1
// 例: 15 (base=10) → 19, 120 → 199, 1000 → 1999
static bignum upper_bound_regex(bignum val) {
    for (auto& j : val.data) {  // 从最低位开始
        tmp = j; j = base - 1;   // 设为最大值
        if (tmp != 0) break;     // 遇到非零位停止
    }
}

// lower_bound_regex: 将非(base-1)最低位以下全部清零
// 例: 234 → 200, 19 → 10
static bignum lower_bound_regex(bignum val) {
    for (auto& j : val.data) {
        tmp = j; j = 0;
        if (tmp != base - 1) break;
    }
}
```

### 3.3 输出格式

生成的正则用字符类表达每一位的范围:
```
[15, 234] → "1[5-9],2[0-9],[3-9][0-9],1[0-9][0-9],2[0-2][0-9],23[0-4]"
```

这个算法也支持 **16 进制** (用于 IPv6 地址范围匹配等)。

---

## 4. 文件规则 DFA 编译流程

### 4.1 process_profile_regex() — 文件 DFA

```
1. process_profile_name_xmatch(prof)
   ├── convert_aaregex_to_pcre(profile_name)  // profile 名称匹配
   ├── 处理 altnames (别名)
   ├── 处理 xattrs (扩展属性匹配)
   └── rules->create_dfablob()  → prof->xmatch (优先级 DFA)

2. prof->dfa.rules = new aare_rules()
3. post_process_entries(prof)  // 遍历所有文件规则
   └── process_dfa_entry(rules, entry)  // 每条规则转换+添加
4. rules->create_dfablob() → prof->dfa.dfa (文件访问 DFA)
```

### 4.2 process_dfa_entry() — 单条文件规则

```
entry = { name="/usr/bin/*", perms=rw, mode=ALLOW, priority=0 }

1. filter_slashes(entry->name)         // 清理多余斜杠
2. convert_aaregex_to_pcre(name) → tbuf  // glob → regex
3. 根据 rule_mode 分支:
   - DENY: add_rule(regex, priority, DENY, perms & ~LINK)
   - ALLOW: add_rule(regex, priority, ALLOW, perms)
4. 如果有 LINK 权限:
   add_rule_vec(priority, mode, link_perms, 2, [src_regex, dst_regex])
5. 如果是 change_profile:
   add_rule_vec(priority, mode, CHANGE_PROFILE, 1..3, [exec, ns?, name])
```

### 4.3 Link 规则的双段匹配

硬链接规则需要同时匹配**源路径**和**目标路径**:

```
link /new/path → /old/path

DFA 输入: "/new/path" \x00 "/old/path"
            源路径     分隔   目标路径
```

使用 `add_rule_vec(count=2, vec=[src, dst])` 生成双段 DFA。

### 4.4 Change_profile 规则

涉及最多3段匹配:
```
change_profile unsafe /usr/bin/foo → :ns:profile_name

vec[0] = exec 路径正则
vec[1] = namespace (可选)
vec[2] = profile name 正则
```

---

## 5. 策略数据库 DFA 编译 (process_profile_policydb)

非文件类规则 (dbus, mount, signal, ptrace, net 等) 使用独立的 **policydb DFA**:

### 5.1 编译流程

```
1. prof->policy.rules = new aare_rules()
2. post_process_policydb_ents(prof)
   └── 遍历 rule_ents, 调用各类型的 gen_policy_re()
       - dbus.cc → add_rule_vec(priority, mode, perms, vec[type,path,iface,...])
       - mount.cc → add_rule_vec(priority, mode, perms, vec[...])
       - signal.cc, ptrace.cc, mqueue.cc ...
3. 添加 mediates 标记规则 (声明 profile 支持哪些资源类调控)
4. rules->create_dfablob() → prof->policy.dfa
```

### 5.2 Mediates 规则

为每种支持的资源类型插入"标记规则"，让内核知道该 profile 正在调控该类型:

```c
mediates_file   = "\dAA_CLASS_FILE"     // \d = 类前缀
mediates_dbus   = "\dAA_CLASS_DBUS"
mediates_mount  = "\dAA_CLASS_MOUNT"
...
```

这些规则以 `mediates_priority = MAX_INTERNAL_PRIORITY` 添加，
确保不被用户的 deny 规则覆盖（否则会导致内核误判为"未调控"）。

### 5.3 网络规则编码

```c
// 网络规则编码为固定格式字符串:
"\x{CLASS}\x{AF_HI}\x{AF_LO}\x{TYPE_HI}\x{TYPE_LO}"

// 例: AF_INET + SOCK_STREAM:
"\x1a\x00\x02\x00\x01"
//  ^netv8 ^AF=2  ^type=1(STREAM)
```

---

## 6. 辅助函数

### 6.1 filter_slashes()
```
// 清理路径中的冗余斜杠，保留 Linux // namespace 前缀
"///foo//////bar" → "/foo/bar"
"//usr" → "//usr"   (保留双斜杠 namespace)
```

### 6.2 build_list_val_expr()
```
// 将值列表转为交替正则
["foo", "bar", "baz"] → "(foo|bar|baz)"
NULL → default_match_pattern (通配)
```

### 6.3 convert_entry() / clear_and_convert_entry()
```
// 单个条目转换，NULL 输入用 default_match_pattern
entry="foo*" → convert_aaregex_to_pcre → "foo[^/\x00]*"
entry=NULL   → default_match_pattern
```

---

## 7. 两个独立 DFA 的设计

每个 Profile 生成**三个** DFA:

| DFA | 用途 | 文件位置 | filedfa参数 |
|-----|------|----------|-------------|
| xmatch | Profile 名称/attachment 匹配优先级 | prof->xmatch | false |
| file DFA | 文件访问控制 | prof->dfa.dfa | true |
| policy DFA | 非文件资源调控 (dbus/mount/signal...) | prof->policy.dfa | false |

`filedfa=true` 会影响:
- DFA 构建中的权限位处理（文件 DFA 区分 user/other）
- accept_perms 计算方式不同

---

## 8. 工程要点

1. **单遍转换**: `convert_aaregex_to_pcre` 是 O(n) 单遍扫描，
   不需要回溯或预处理

2. **错误检测全面**: 未闭合的 `{}`/`[]`、尾部反斜杠、过深嵌套全部检测

3. **glob_null 支持 xattr**: xattr 值中 NULL 字符有特殊含义（分隔），
   所以通配符不排除它

4. **数值范围优化**: `regex_range_generator` 将数值范围分解为
   最少的正则分支，避免逐个数字枚举

5. **Mediates 优先级系统**: 使用内部最高优先级保护 mediates 标记，
   防止用户 deny 规则误删调控声明

6. **单元测试覆盖**: 文件末尾 `#ifdef UNIT_TEST` 包含 50+ 测试用例，
   覆盖所有转换规则的正确性验证
