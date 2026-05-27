# 04 - AARE Rules: 规则编译与 DFA 生成流水线

## 概述

`aare_rules` 是 AppArmor RE 库的**顶层编排类 (orchestrator)**，将安全策略规则的 string 形式
经过以下阶段转化为可被内核加载的二进制 DFA blob:

```
Policy rules (string)
    ↓ regex_parse() — YACC 语法解析
Expression Tree (Node*)
    ↓ add_to_rules() — 按 perm 分组, Alt-Or 合并
Combined Tree per-perm
    ↓ create_chfa() — 拼接 + 简化 + DFA + Minimize + Compress
CHFA → flex_table() binary blob
```

核心文件:
- `aare_rules.h` (134 行): 类声明、UniquePerm 缓存
- `aare_rules.cc` (384 行): 编译流水线实现
- `parse.y` (199 行): PCRE 子集正则语法定义
- `policy_compat.cc` (213 行): 旧→新权限映射

---

## 1. 正则解析器 (parse.y)

### 1.1 语法定义

使用 Bison (YACC) 定义的正则语法，是 PCRE 的一个**精简子集**:

```yacc
regex → expr | ε
expr  → terms | expr '|' terms0      // 交替 (Alt)
terms → qterm | terms qterm           // 连接 (Cat)
qterm → term | term '*' | term '+'    // 量词 (Kleene star, Plus)
term  → '.' | char | '[' charset ']' | '[' '^' charset ']' | '(' regex ')'
```

**支持的构造:**
| 语法 | 生成节点 | 说明 |
|------|----------|------|
| `abc` | CatNode(CharNode...) | 字面字符连接 |
| `.` | AnyCharNode | 匹配任意字符 |
| `a\|b` | AltNode | 交替选择 |
| `a*` | StarNode | Kleene star |
| `a+` | PlusNode | 至少一次 |
| `[a-z]` | CharSetNode | 字符集 |
| `[^a-z]` | NotCharSetNode | 取反字符集 |
| `(...)` | 透传 | 分组（不产生节点） |

### 1.2 词法分析器 (regex_lex)

手写的单遍扫描器，内联在 `parse.y` 中:

```c
int regex_lex(YYSTYPE *val, const char **pos) {
    // 特殊字符直接返回 token type
    case '*': case '+': case '.': ... return *(*pos - 1);
    // 转义序列
    case '\\': tmp = str_escseq(pos, ...);
    // 普通字符返回 CHAR token
    default: return CHAR;
}
```

关键点:
- **Pure parser** (`%define api.pure`) — 可重入，无全局状态
- **指针推进** — 输入 `const char *text` 通过 `(*pos)++` 消费
- 转义序列处理委托给 `str_escseq()`（支持 `\x00`, `\n` 等）

---

## 2. 核心类: aare_rules

### 2.1 数据结构

```cpp
class aare_rules {
    Node *root;                    // 最终合并后的表达式树
    UniquePermsCache unique_perms; // 去重权限节点缓存
    PermExprMap expr_map;          // map<Node*权限 → Node*表达式> 按权限分组
    int reverse;                   // 是否反转树（用于后缀匹配）
    int rule_count;                // 已添加规则数
};
```

**PermExprMap** (`map<Node*, Node*>`) 是最关键的设计:
- Key = 权限接受节点 (MatchFlag*)
- Value = 该权限对应的所有规则用 AltNode 合并后的表达式树

### 2.2 UniquePerm 缓存

```cpp
class UniquePermsCache {
    map<UniquePerm, Node*> nodes;
    Node *insert(priority, mode, perms, audit, exact_match) {
        // 查找已有相同权限节点,避免重复创建
        // 根据 mode 创建不同子类:
        //   RULE_DENY   → DenyMatchFlag
        //   RULE_PROMPT  → PromptMatchFlag
        //   exact_match  → ExactMatchFlag
        //   default      → MatchFlag
    }
};
```

去重逻辑确保相同 `(priority, mode, perms, audit, exact)` 组合只创建**一个**
AcceptNode。这在多条规则共享相同权限时显著减少树节点数量。

**排序键** (operator<):
```
priority → mode → exact_match → perms → audit
```

---

## 3. 规则添加流程

### 3.1 add_rule_vec() — 核心入口

```
输入: priority, mode, perms, audit, count个regex字符串, opts, oob标志
输出: 规则树挂到 expr_map 中
```

伪代码:
```
1. regex_parse(&tree, rulev[0])                     // 解析第一段正则
2. for i in 1..count-1:
     regex_parse(&subtree, rulev[i])                // 解析后续段
     if oob:
       tree = Cat(Cat(tree, Char(-1)), subtree)     // OOB 分隔符 (负值字符)
     else:
       tree = Cat(Cat(tree, Char(0)), subtree)      // NULL 分隔符
3. 遍历 tree 检测 exact_match                       // 无通配符 → exact
4. if reverse: flip_tree(tree)                      // 反转用于后缀匹配
5. accept = unique_perms.insert(priority, mode, perms, audit, exact_match)
6. add_to_rules(tree, accept)                       // 按权限分组合并
```

### 3.2 多段规则与分隔符

AppArmor 的策略规则不是单一正则 — 一个 file rule 可能同时匹配**路径 + xattr**,
用特殊分隔字符在同一个 DFA 中区分不同的匹配段:

```
规则: /usr/bin/foo  xattr:security.apparmor="value"
DFA输入: "/usr/bin/foo" \x00 "value"
                        ↑ NULL分隔符

规则: dbus send path=/org/freedesktop
DFA输入: "send" \x-1 "/org/freedesktop"
                ↑ OOB分隔符(Out-Of-Band, transchar=-1)
```

**OOB vs NULL:**
- NULL (0x00) — 文件规则中分隔 path/xattr
- OOB (transchar(-1, true)) — 非文件规则（dbus、mount 等）分隔不同匹配维度

### 3.3 add_to_rules() — 分组合并

```cpp
void add_to_rules(Node *tree, Node *perms) {
    if (reverse) flip_tree(tree);    // 反转 CatNode 子树左右
    Node *base = expr_map[perms];
    if (base)
        expr_map[perms] = new AltNode(base, tree);  // OR合并
    else
        expr_map[perms] = tree;
}
```

**设计理念**: 相同权限的多条规则合并为一棵树（通过 AltNode），而不是
每条规则独立构建 DFA 再合并。这使得:
1. 树简化 (simplify_tree) 可以跨规则优化
2. DFA 构建时自然处理规则间的状态共享

### 3.4 exact_match 检测

```cpp
exact_match = 1;
for (depth_first_traversal i(tree); i && exact_match; i++) {
    if ((*i)->is_type(NODE_TYPE_STAR) ||
        (*i)->is_type(NODE_TYPE_PLUS) ||
        (*i)->is_type(NODE_TYPE_ANYCHAR) ||
        (*i)->is_type(NODE_TYPE_NOTCHARSET))
        exact_match = 0;
}
```

含通配符的规则被标记为**非精确匹配**，影响权限合并策略:
- 精确匹配 → ExactMatchFlag (accept_perms 中优先级 +2)
- 通配匹配 → MatchFlag (优先级 +1)
- deny → DenyMatchFlag (优先级 +3，最高)
- prompt → PromptMatchFlag (优先级 +0，最低)

---

## 4. append_rule() — xattr 追加匹配

用于扩展已有规则的匹配范围（主要用于 xattr 属性匹配）:

```cpp
bool append_rule(const char *rule, bool oob, bool with_perm, optflags const &opts) {
    regex_parse(&tree, rule);
    tree = Cat(Char(separator), tree);  // 前置分隔符
    
    for (each entry in expr_map) {
        if (with_perm)
            expr_map[perm] = Cat(old_tree, Alt(perm_node, tree));
        else
            expr_map[perm] = Cat(old_tree, tree);
    }
}
```

**语义**: 在已有路径匹配之后，追加可选的 xattr 值匹配。DFA 在匹配完路径后，
可选地继续匹配 `\x00{value_pattern}` 序列。

---

## 5. create_chfa() — DFA 编译流水线

这是整个模块的**核心编排函数**，调用之前所有文档分析的算法:

```
Phase 1: 树合并与简化
├─ 遍历 expr_map，将所有 per-perm 子树合并为单棵总树
│   root = Alt(Cat(expr₁, perm₁), Cat(expr₂, perm₂), ...)
├─ simplify_tree() (可选) — 因子化、消除冗余
├─ label_nodes(root) — 给每个节点编号
└─ min_match_len = root->min_match_len()

Phase 2: DFA 构建
├─ DFA dfa(root, opts, filedfa) — 子集构造法
├─ dfa.apply_and_clear_deny() — deny 权限过滤
└─ (可选 debug dump)

Phase 3: DFA 优化
├─ dfa.minimize(opts) — 分区细化最小化
├─ dfa.remove_unreachable(opts) — 删除不可达状态
├─ eq = dfa.equivalence_classes(opts) — 等价类计算
├─ dfa.apply_equivalence_classes(eq) — 应用等价类
└─ dfa.diff_encode(opts) — 差分编码

Phase 4: 权限表构建
├─ dfa.compute_perms_table(perms_table) — 扩展权限表
└─ (extended_perms 决定是否使用)

Phase 5: 压缩与序列化
├─ CHFA(dfa, eq, opts, extended_perms) — 双数组压缩
└─ return chfa
```

### 5.1 树合并策略

```cpp
// 第一条规则: root = Cat(expr₁, perm₁)
root = new CatNode(simplify_tree(i->second, opts), i->first);

// 后续规则: root = Alt(root, Cat(exprₙ, permₙ))
for (i++; ...) {
    tmp = simplify_tree(i->second, opts);
    root = new AltNode(root, new CatNode(tmp, i->first));
}
```

**关键设计**: 每条规则是 `Cat(regex, accept_flag)` 的形式，DFA 中走完 regex
后到达 accept 状态。多条规则通过 AltNode 连接为"匹配 regex₁ 或 regex₂ 或..."。

### 5.2 优化控制标志

| 标志 | 含义 | 默认 |
|------|------|------|
| `CONTROL_DFA_TREE_SIMPLE` | 启用树简化 | ON |
| `CONTROL_DFA_MINIMIZE` | DFA 最小化 | ON |
| `CONTROL_DFA_REMOVE_UNREACHABLE` | 删不可达状态 | ON |
| `CONTROL_DFA_EQUIV` | 等价类压缩 | ON |
| `CONTROL_DFA_DIFF_ENCODE` | 差分编码 | ON |
| `CONTROL_DFA_FILTER_DENY` | 清除 deny 信息 | ON |

全部启用时代表完整优化流水线。每个阶段可独立关闭用于调试。

---

## 6. create_dfablob() — 最终序列化

```cpp
void *create_dfablob(size_t *size, ...) {
    CHFA *chfa = create_chfa(min_match_len, perms_table, opts, ...);
    chfa->flex_table(stream, opts);    // 写入 flex 二进制格式
    delete chfa;
    
    // 从 stringstream 提取二进制数据
    buffer = malloc(*size);
    buf->sgetn(buffer, *size);
    return buffer;  // 返回可直接加载到内核的 blob
}
```

输出 blob 格式见 `03-dfa-chfa.md` 中的 flex table 结构。

---

## 7. flip_tree() — 反向匹配

```cpp
void flip_tree(Node *node) {
    for (depth_first_traversal i(node); i; i++) {
        if ((*i)->is_type(NODE_TYPE_CAT))
            swap(cat->child[0], cat->child[1]);
    }
}
```

将 `Cat(a, Cat(b, c))` = "abc" 变为 `Cat(c, Cat(b, a))` = "cba"。
用于构建**后缀匹配 DFA** — 内核从路径尾部向前匹配时使用。

---

## 8. policy_compat — 权限格式转换

处理 AppArmor v1-v9 不同版本内核的权限位映射:

### 8.1 旧格式 (accept1/accept2 内嵌)

```
accept1 [31:0]:
  [6:0]   user allow bits (rwxalm + mmap)
  [13:7]  user x-bits
  [20:14] other allow bits
  [27:21] other x-bits
  [31]    change_profile
  [30]    onexec

accept2 [31:0]:
  [6:0]   user audit
  [13:7]  user quiet
  [20:14] other audit
  [27:21] other quiet
```

### 8.2 新格式 (aa_perms 结构)

```c
struct aa_perms {
    uint32_t allow;   // 允许位
    uint32_t audit;   // 审计位
    uint32_t deny;    // 拒绝位
    uint32_t quiet;   // 静默位
    uint32_t prompt;  // 提示位
    uint32_t xindex;  // 执行索引
};
```

### 8.3 X-Index 映射

```c
static uint32_t dfa_map_xindex(uint16_t mask) {
    // old_index 编码: 1=unconfined, 2=name, 3=name+child, 4+=table
    // 新编码: AA_X_UNSAFE | AA_X_INHERIT | AA_X_UNCONFINED | AA_X_NAME | ...
}
```

X-index 控制 exec 时的 profile 切换策略（unconfined/named/table-lookup）。

---

## 9. 调用链总结

```
Parser层 (parser_regex.c)
  │
  ├── aare_rules::add_rule(rule_string, priority, mode, perms, audit)
  │     └── add_rule_vec() → regex_parse() + add_to_rules()
  │
  ├── aare_rules::append_rule(xattr_pattern)   [xattr追加]
  │
  └── aare_rules::create_dfablob(&size, &min_len, perms_table, opts)
        └── create_chfa()
              ├── simplify_tree()  [01文档]
              ├── label_nodes()    [01文档]
              ├── DFA(root)        [02文档: 子集构造]
              ├── minimize()       [02文档: 分区细化]
              ├── equivalence_classes() [02文档]
              ├── diff_encode()    [02文档]
              └── CHFA(dfa, eq)    [03文档: 双数组压缩]
```

---

## 10. 设计亮点与工程考量

1. **按权限分组 (PermExprMap)** — 相同权限的规则合并为一棵子树再构建 DFA，
   大幅减少 DFA 状态数（因为不同权限的规则互不干扰）

2. **去重缓存 (UniquePermsCache)** — 避免创建大量相同的 AcceptNode，
   既节省内存又简化 DFA 接受状态

3. **多段匹配 (NULL/OOB separator)** — 单个 DFA 同时匹配多个维度
   （路径+xattr、dbus 的 type+path+interface），避免多个独立 DFA 的开销

4. **渐进式规则构建** — 先 add_rule 积累规则，最后一次性 create_chfa，
   允许跨规则的全局优化（树简化、DFA 最小化）

5. **可选反向匹配** — flip_tree 支持从后向前匹配，
   适用于内核快速路径中的后缀判断

6. **完整优化流水线** — 7 个可独立开关的优化阶段，
   支持 debug dump 在任何阶段观察中间状态
