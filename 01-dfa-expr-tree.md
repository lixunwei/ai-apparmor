# 01 - Expression Tree 算法分析

## 概述

`parser/libapparmor_re/expr-tree.h` 和 `expr-tree.cc` 实现了 AppArmor 正则表达式的 **语法树 (Syntax Tree)** 数据结构与优化算法。

这是 AppArmor DFA 构建流水线的第一阶段：
```
策略规则 → [parse.y] → Expression Tree → [simplify] → Optimized Tree → [hfa.cc] → DFA
```

算法理论基础参考 **Dragon Book** (编译原理, Aho/Sethi/Ullman) 第 3.9.2 节 —— 基于 syntax tree 直接构造 DFA（跳过 NFA 中间步骤）。

---

## 核心数据结构

### transchar — 转换字符

```cpp
// expr-tree.h:104
class transchar {
    short c;  // 16-bit 有符号
};
```

设计要点：
- **正值 (0~255)**: 标准字节输入字符
- **负值 (-1 ~ -32768)**: Out-of-Band (OOB) 转换，用于分隔逻辑匹配单元
- OOB 转换不能被输入字节流触发，用于链接多段匹配（如 path + xattr）

### Node 类继承体系

```
Node (abstract base)
├── InnerNode (内部节点)
│   ├── OneChildNode (单子节点)
│   │   ├── StarNode       — R*  (零或多次)
│   │   ├── PlusNode       — R+  (一或多次)
│   │   └── OptionalNode   — R?  (零或一次)
│   └── TwoChildNode (双子节点)
│       ├── CatNode        — R₁R₂ (连接/串联)
│       └── AltNode        — R₁|R₂ (选择/并联)
└── LeafNode (叶节点)
    ├── EpsNode (ε, 空匹配, 全局单例)
    └── ImportantNode (参与 DFA 构建的重要节点)
        ├── CNode (字符匹配节点)
        │   ├── CharNode       — 单字符 /c/
        │   ├── CharSetNode    — 字符集 /[abc]/
        │   ├── NotCharSetNode — 否定字符集 /[^abc]/
        │   └── AnyCharNode    — 任意字符 /./
        └── SharedNode (共享节点, 不通过 release() 删除)
            └── AcceptNode (接受状态)
                └── MatchFlag (权限标记)
                    ├── ExactMatchFlag
                    ├── DenyMatchFlag
                    └── PromptMatchFlag
```

### Node 基类核心字段

```cpp
// expr-tree.h:249
class Node {
    bool nullable;              // 能否匹配空串
    NodeSet firstpos;           // 可以匹配首字符的节点集合
    NodeSet lastpos;            // 可以匹配末字符的节点集合
    NodeSet followpos;          // 紧跟在此节点后可匹配的节点集合
    Node *child[2];             // child[0]=左, child[1]=右
    unsigned type_flags;        // 位图，替代 dynamic_cast 的快速类型判断
    unsigned int label;         // 调试用唯一编号
};
```

### Cases 结构 — 状态转换输出

```cpp
// expr-tree.h:212
typedef struct Cases {
    std::map<transchar, NodeSet *> cases;  // 显式转换: 字符 → 后继节点集
    NodeSet *otherwise;                     // 默认转换 (AnyChar/NotCharSet)
} Cases;
```

`Cases` 是从 expression tree 到 DFA 构建的桥梁。每个 ImportantNode 的 `follow()` 方法填充 Cases。

---

## 核心算法 1: firstpos / lastpos / followpos 计算

这是 Dragon Book 3.9.2 节的经典算法，用于直接从 syntax tree 构造 DFA（无需先构造 NFA）。

### 算法规则

| 节点类型 | nullable | firstpos | lastpos |
|----------|----------|----------|---------|
| EpsNode (ε) | true | ∅ | ∅ |
| CharNode (c) | false | {c} | {c} |
| CatNode (R₁R₂) | n(R₁) ∧ n(R₂) | if n(R₁): fp(R₁) ∪ fp(R₂) else: fp(R₁) | if n(R₂): lp(R₁) ∪ lp(R₂) else: lp(R₂) |
| AltNode (R₁\|R₂) | n(R₁) ∨ n(R₂) | fp(R₁) ∪ fp(R₂) | lp(R₁) ∪ lp(R₂) |
| StarNode (R*) | true | fp(R) | lp(R) |
| PlusNode (R+) | n(R) | fp(R) | lp(R) |
| OptionalNode (R?) | true | fp(R) | lp(R) |

### followpos 计算规则

1. **CatNode (R₁R₂)**: 对 lastpos(R₁) 中每个节点 i，将 firstpos(R₂) 加入 followpos(i)
2. **StarNode (R*)**: 对 lastpos(R) 中每个节点 i，将 firstpos(R) 加入 followpos(i)
3. **PlusNode (R+)**: 同 StarNode

### 代码实现示例

```cpp
// CatNode::compute_followpos() — expr-tree.h:756
void compute_followpos() override {
    NodeSet from = child[0]->lastpos;   // R₁ 的 lastpos
    NodeSet to = child[1]->firstpos;    // R₂ 的 firstpos
    for (auto i = from.begin(); i != from.end(); i++) {
        (*i)->followpos.insert(to.begin(), to.end());
    }
}
```

---

## 核心算法 2: follow() — 状态转换生成

每个 ImportantNode (叶节点) 实现 `follow(Cases &cases)` 方法，定义该节点产生什么转换：

### CharNode::follow()
```cpp
void follow(Cases &cases) {
    NodeSet **x = &cases.cases[c];
    if (!*x) {
        if (cases.otherwise && c.c >= 0)
            *x = new NodeSet(*cases.otherwise);  // 继承 otherwise
        else
            *x = new NodeSet;
    }
    (*x)->insert(followpos.begin(), followpos.end());
}
```
- 为字符 c 创建转换，目标是 followpos 集合
- 如果已有 otherwise（来自 AnyChar），则继承

### AnyCharNode::follow()
```cpp
void follow(Cases &cases) {
    if (!cases.otherwise)
        cases.otherwise = new NodeSet;
    cases.otherwise->insert(followpos.begin(), followpos.end());
    for (auto i = cases.begin(); i != cases.end(); i++)
        if (i->first.c >= 0)  // 不匹配 OOB
            i->second->insert(followpos.begin(), followpos.end());
}
```
- 设置 otherwise（默认转换）
- 同时更新所有已存在的非 OOB 显式转换

### NotCharSetNode::follow()
```cpp
void follow(Cases &cases) {
    if (!cases.otherwise)
        cases.otherwise = new NodeSet;
    // 为排除的字符创建显式条目（从旧 otherwise 复制）
    for (auto j = chars.begin(); j != chars.end(); j++) {
        NodeSet **x = &cases.cases[*j];
        if (!*x)
            *x = new NodeSet(*cases.otherwise);
    }
    // 更新 otherwise 和所有不在排除集中的显式转换
    cases.otherwise->insert(followpos.begin(), followpos.end());
    for (auto i = cases.begin(); i != cases.end(); i++) {
        if (i->first.c >= 0 && chars.find(i->first) == chars.end())
            i->second->insert(followpos.begin(), followpos.end());
    }
}
```

---

## 核心算法 3: 树规范化 (Normalization)

### 目的
将树转换为标准形式，减少后续因式分解需要考虑的情况数量。

### 左规范化规则 (dir == 0)
```
(E | a) → (a | E)        // ε 移到右边
(a | b) | c → a | (b | c) // Alt 右结合
(ab)c → a(bc)            // Cat 右结合
```

### 右规范化规则 (dir == 1)
```
(a | E) → (E | a)        // ε 移到左边
a | (b | c) → (a | b) | c // Alt 左结合
a(bc) → (ab)c            // Cat 左结合
```

### 旋转操作
```cpp
// expr-tree.cc:207
static void rotate_node(Node *t, int dir) {
    Node *left = t->child[dir];
    t->child[dir] = left->child[dir];
    left->child[dir] = left->child[!dir];
    left->child[!dir] = t->child[!dir];
    t->child[!dir] = simplify_eps_pair(left);
}
```

图示：
```
     |              |
    / \    →       / \
   |   T         a    |
  / \                / \
 a   b              b   T
```

---

## 核心算法 4: 树简化 (Simplification / Factoring)

### 简化规则

```
aE → a                       // 消除尾部 ε
(a | a) → a                  // 消除重复
(ab) | (ac) → a(b|c)         // 左因式分解
a | (ab) → a(E|b) → a(b|E)  // 前缀因式分解
ab | (a) → a(b|E)            // 前缀因式分解变体
a | (a | b) → (a | b)        // 吸收律
```

### simplify_tree() 主流程

```cpp
// expr-tree.cc:589
Node *simplify_tree(Node *t, optflags const &opts) {
    for (i = 0; update && i < MAX_PASSES; i++) {
        // 默认先右规范化，减少 * 和 ** 后的尾随节点数
        // (这对控制状态爆炸至关重要)
        int dir = 1;  // 默认右优先
        for (int count = 0; count < 2; count++) {
            do {
                modified = false;
                t->normalize(dir);           // 规范化
                t = simplify_tree_base(t, dir, modified);  // 因式分解
            } while (modified);
            dir--;  // 然后左方向
        }
    }
    return t;
}
```

### 关键优化效果

注释中提到：通过右优先规范化，可以将某些测试用例的 DFA 状态数从 **125 万** 降低到 **7 千**。这是因为右规范化减少了 `*` 或 `**` 后面的尾随节点数量，避免了子集构造(subset construction)中的状态爆炸。

---

## 核心算法 5: NodeSet 哈希与缓存

### 哈希算法 (djb2)
```cpp
// expr-tree.cc:109
unsigned long hash_NodeSet(NodeSet *ns) {
    unsigned long hash = 5381;
    for (auto i = ns->begin(); i != ns->end(); i++) {
        hash = ((hash << 5) + hash) + (unsigned long)*i;
    }
    return hash;
}
```
使用经典的 djb2 哈希（hash * 33 + value），以节点指针地址作为输入。

### NodeVec — 高效节点集表示
```cpp
// expr-tree.h:976
class NodeVec {
    unsigned long hash;           // 预计算哈希
    unsigned long len;            // 节点数量
    ImportantNode **nodes;        // 指针数组（排序，来自 std::set）
};
```

### NodeVecCache — 去重缓存
```cpp
// expr-tree.h:1049
class NodeVecCache: public CacheStats {
    std::set<NodeVec *, deref_less_than> cache;
    NodeVec *insert(NodeSet *nodes);  // 插入并去重
};
```

去重逻辑：将 NodeSet 转为 NodeVec，利用排序数组进行高效比较（先比 hash，再比长度，最后逐元素比较），相同的集合共享同一 NodeVec 对象。这在 DFA subset construction 中节省大量内存。

---

## 辅助机制

### 1. type_flags 位图类型系统
```cpp
#define NODE_TYPE_CHAR     (1 << 7)
#define NODE_TYPE_CHARSET  (1 << 8)
// ... 20+ 类型标志
bool is_type(unsigned type) { return type_flags & type; }
```
替代 `dynamic_cast` 进行快速类型检查，每个节点在构造时设置对应位。

### 2. depth_first_traversal 迭代器
```cpp
// expr-tree.h:924
class depth_first_traversal {
    std::stack<Node *> pos;
    void push_left(Node *node);  // 压入最左路径
    void operator++(int);        // 后序遍历
};
```
非递归深度优先遍历，用于 label_nodes()、dump_syntax_tree()、flip_tree() 等操作。

### 3. EpsNode 单例
```cpp
EpsNode epsnode;  // 全局唯一 ε 节点
void release(void) override { /* 不删除 */ }
```
ε 节点无状态，全局共享避免重复分配。

### 4. SharedNode / AcceptNode
AcceptNode 继承 SharedNode，通过覆盖 `release()` 防止被删除，因为它们被多个规则共享。

---

## 与 DFA 构建的接口

Expression Tree 通过以下方式驱动 DFA 构建 (hfa.cc):

1. **起始状态**: DFA 的起始状态 = root 节点的 `firstpos` 集合
2. **状态转换**: 对一个 DFA 状态(NodeSet)，遍历其中每个 ImportantNode，调用 `follow(Cases)` 收集转换
3. **接受状态**: NodeSet 中包含 AcceptNode/MatchFlag 的状态是接受状态
4. **新状态发现**: Cases 中产生的新 NodeSet 如果不在已知状态集中，则加入工作队列

---

## 文件统计

| 文件 | 行数 | 内容 |
|------|------|------|
| expr-tree.h | 1088 | 类定义、内联方法 |
| expr-tree.cc | 669 | simplify/normalize 算法实现 |

---

## 参考

- Dragon Book §3.9.2: "Construction of a DFA Directly from a Regular Expression"
- 源码注释 (expr-tree.h:274-296): firstpos/lastpos/followpos 的详细解释
