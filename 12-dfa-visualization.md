# AppArmor DFA 可视化分析

## 概述

本文档通过 Graphviz 生成的 DFA 状态图，直观展示 AppArmor 策略编译过程中的关键数据结构。
所有图片生成自 `apparmor_parser -D dfa-graph` 的 DOT 输出，可配合源码 `hfa.cc:1224 dump_dot_graph()` 理解。

## 图片目录

```
darren/graphs/
├── annotated_file_dfa.{png,svg}       ← 带标注的 File DFA 教学图
├── annotated_xmatch_dfa.{png,svg}     ← 带标注的 xmatch DFA 教学图
├── compilation_pipeline.{png,svg}     ← 编译流水线全景图
├── expr_tree_example.{png,svg}        ← Expression Tree 结构示例
├── simple_{xmatch,file,policy}.{png,svg}    ← 最简策略的 3 个 DFA
├── medium_{xmatch,file,policy}.{png,svg}    ← 中等复杂度策略 DFA
├── tiny_file_{minimized,unminimized}.{png,svg}  ← 最小化前后对比
├── demo_dfa_{0,2,3,4,5}.png           ← demo_app.profile 各 DFA
└── demo_file_dfa_full.svg             ← demo_app 完整 File DFA (大图，需缩放查看)
```

---

## 1. 编译流水线全景

![Compilation Pipeline](graphs/compilation_pipeline.svg)

**对应源码流程：**

| 阶段 | 源文件 | 关键函数 |
|------|--------|---------|
| Lex/Parse | parser_lex.l, parser_yacc.y | yylex(), yyparse() |
| Post-process | parser_policy.c | post_process_policy_ents() |
| Glob→Regex | parser_regex.c:107 | convert_aaregex_to_pcre() |
| Expr Tree | expr-tree.h/cc | 构造函数 + normalize_tree() |
| Subset Construction | hfa.cc:468 | DFA::DFA(NodeSet*, optflags) |
| Minimization | hfa.cc:731 | DFA::minimize(optflags) |
| Diff Encoding | hfa.cc:992 | DFA::diff_encode(optflags) |
| CHFA Compress | chfa.cc:61 | CHFA::CHFA(DFA&, ...) |
| TLV Serialize | parser_interface.c:440 | sd_serialize_profile() |

---

## 2. Expression Tree 结构

![Expression Tree](graphs/expr_tree_example.svg)

**示例规则**: `/a[bc]d r`

**树结构说明：**
- `CatNode` (连接): 左右子树按顺序连接
- `AltNode` (选择): 等价于 `b|c`
- `CharNode` (叶子): 具体字符匹配，携带 position 编号
- `AcceptNode` (接受): 匹配成功时返回的权限

**followpos 计算** (Dragon Book §3.9.2):

```
pos1 (/)  → followpos = {2}       // / 后面一定是 a
pos2 (a)  → followpos = {3, 4}    // a 后面可以是 b 或 c
pos3 (b)  → followpos = {5}       // b 后面一定是 d
pos4 (c)  → followpos = {5}       // c 后面一定是 d
pos5 (d)  → followpos = {6}       // d 后面是 accept
pos6 (#)  → followpos = ∅         // 结束
```

**对应源码**: `expr-tree.h:248` Node 基类的 `followpos` 成员

---

## 3. DFA 状态图解读

### 3.1 最简策略: `/t { /a r, /b w, /c a, }`

#### xmatch DFA (Profile 名称匹配)

![Simple xmatch](graphs/simple_xmatch.svg)

- 匹配 profile 路径 `/t`
- 接受状态的值 `(0x 1/0//0/0/0)` 表示 priority = 1 (路径长度)
- **用途**: 内核加载多 profile 时，根据路径最长前缀匹配选择 profile

#### File DFA (文件路径权限)

![Simple File](graphs/simple_file.svg)

状态转移解读:
```
S1 --'/'→ S2 --'a'→ S3(read)
                 --'b'→ S4(write) 
                 --'c'→ S5(append)
```

Accept 状态权限编码:
- `0x10004`: allow = AA_MAY_READ (0x4) + AA_MAY_GETATTR (0x10000)
- `0x2800a`: allow = AA_MAY_WRITE (0x2) + AA_MAY_APPEND (0x8) + flags
- `0x20008`: allow = AA_MAY_APPEND (0x8) + AA_MAY_SETATTR (0x20000)

#### Policy DFA (非文件规则)

![Simple Policy](graphs/simple_policy.svg)

- 编码 capability/network/signal 等非文件类规则
- 使用 OOB (Out-Of-Band) 字符作为规则分隔符

---

### 3.2 带标注的教学图

#### File DFA 标注版

![Annotated File DFA](graphs/annotated_file_dfa.svg)

**规则**: `/t { /abc r, /abd r, /xyz w, /xyw w, }`

**关键观察**:
1. **共享前缀合并**: `/ab` 和 `/xy` 各自共享前缀 → 节省状态数
2. **共享后缀合并**: `c|d` 和 `w|z` 到达同一接受状态 → 这就是 DFA 的威力
3. **权限区分**: read 和 write 规则到达不同接受状态（绿色 vs 蓝色）

这体现了 DFA 的核心优势：O(1) 单字符匹配，无需回溯。

#### xmatch DFA 标注版

![Annotated xmatch](graphs/annotated_xmatch_dfa.svg)

---

## 4. 中等复杂度策略

**规则**:
```
/usr/bin/medium {
  /etc/medium.conf r,
  /var/log/medium.log w,
  /tmp/medium/** rw,
  deny /etc/shadow r,
}
```

### File DFA (159 nodes, 53 edges)

![Medium File DFA](graphs/medium_file.svg)

**观察**:
- `/etc/medium.conf` 和 `/etc/shadow` 共享 `/etc/` 前缀 → 同一状态分支
- `/tmp/medium/**` 展开为 `[^\x00]*` 匹配 → 产生自循环边
- `deny` 规则在 accept 状态中以更高优先级的 deny 位标记

### xmatch DFA (46 nodes)

![Medium xmatch](graphs/medium_xmatch.svg)

### Policy DFA (22 nodes)

![Medium Policy](graphs/medium_policy.svg)

---

## 5. demo_app.profile 完整 DFA

Demo 策略包含 file/network/capability/signal/dbus/deny 规则 + `#include <abstractions/base>`。

### DFA 统计

| DFA | 节点数 | 边数 | 对应 |
|-----|--------|------|------|
| DFA 0 | 52 | 17 | 主 profile xmatch |
| DFA 1 | 3530 | 1404 | 主 profile file DFA |
| DFA 2 | 687 | 261 | 主 profile policy DFA |
| DFA 3 | 61 | 20 | child_hat xmatch |
| DFA 4 | 167 | 56 | child_hat file DFA |
| DFA 5 | 51 | 19 | child_hat policy DFA |

### xmatch DFA (主 profile)

![Demo xmatch](graphs/demo_dfa_0.png)

### Policy DFA (主 profile, 687 nodes)

![Demo policy](graphs/demo_dfa_2.png)

### File DFA (完整, 3530 nodes)

完整 File DFA 太大无法在文档中渲染，请使用 SVG 查看器打开：

```bash
# 使用浏览器查看（可缩放）
xdg-open darren/graphs/demo_file_dfa_full.svg

# 或 Inkscape
inkscape darren/graphs/demo_file_dfa_full.svg
```

**为什么 File DFA 如此庞大？**

`#include <abstractions/base>` 引入了约 100 条文件规则，涵盖：
- glibc 库路径 (`/lib/**, /usr/lib/**`)
- proc 文件系统 (`/proc/sys/kernel/**`)
- sysfs (`/sys/devices/system/cpu/**`)
- 这些路径组合爆炸导致 DFA 状态数膨胀

---

## 6. DFA 图中的权限编码

图中 accept 状态的标签格式为:
```
(0x allow/deny//prompt/audit/quiet)
```

对应 `hfa.h:63` 的 `perms_t::dump()`:
```cpp
os << "(0x " << hex
   << allow << "/" << deny << "//" << prompt << "/" << audit << "/" << quiet
   << ')';
```

### 常见权限值

| 值 | 含义 | 定义位置 |
|----|------|---------|
| 0x0004 | AA_MAY_READ | parser/perm.h |
| 0x0002 | AA_MAY_WRITE | parser/perm.h |
| 0x0008 | AA_MAY_APPEND | parser/perm.h |
| 0x0001 | AA_MAY_EXEC | parser/perm.h |
| 0x10000 | AA_MAY_GETATTR | parser/perm.h |
| 0x20000 | AA_MAY_SETATTR | parser/perm.h |
| 0x28000 | AA_MAY_SETATTR \| AA_MAY_CHMOD \| AA_MAY_LOCK | 组合 |
| 0x10004 | read + getattr | 常见的 `r` 权限组合 |
| 0x2800a | write + append + setattr + ... | 常见的 `w` 权限组合 |

---

## 7. 生成方法

### 使用 apparmor_parser 生成 DOT

```bash
cd parser/

# 生成所有 DFA 的 DOT 图
echo '/t { /a r, /b w, }' | \
  ./apparmor_parser -QT -D dfa-graph --quiet 2> output.dot

# 带 abstractions (需要 -I 指定 include 路径)
./apparmor_parser -QT -D dfa-graph --quiet \
  -I /etc/apparmor.d profile.txt 2> output.dot

# 不做最小化（对比用）
echo '...' | ./apparmor_parser -QT -D dfa-graph -O no-minimize --quiet 2> nomin.dot
```

### 分割多个 DFA

一次编译输出多个 `digraph "dfa" { ... }` 块（每个 profile 3 个 DFA: xmatch, file, policy）。
使用脚本分割:

```python
import re
with open('output.dot') as f:
    content = f.read()
graphs = re.split(r'(?=digraph)', content.strip())
graphs = [g for g in graphs if g.strip()]
# graphs[0]=xmatch, graphs[1]=file, graphs[2]=policy
```

### 转换为图片

```bash
# PNG (适合小图)
dot -Tpng input.dot -o output.png

# SVG (适合大图，可缩放)
dot -Tsvg input.dot -o output.svg

# 横向布局 (适合长链式 DFA)
# 在 .dot 文件首行加: rankdir=LR;
```

---

## 8. 源码中的 DOT 生成逻辑

`hfa.cc:1224-1272` `DFA::dump_dot_graph()`:

```cpp
void DFA::dump_dot_graph(ostream &os) {
    os << "digraph \"dfa\" {\n";
    
    // 1. 输出所有节点
    for (auto *state : states) {
        if (state == nonmatching) continue;
        os << "\t\"" << *state << "\" [\n";
        if (state == start)
            os << "\t\tstyle=bold\n";       // 起始状态加粗
        if (state->perms.is_accept())
            state->perms.dump(os);          // 接受状态标注权限
        os << "\t]\n";
    }
    
    // 2. 输出所有转移边
    for (auto *state : states) {
        Chars excluded;
        for (auto &[ch, target] : state->trans) {
            if (target == nonmatching)
                excluded.insert(ch);        // 到 nonmatching 的不画
            else
                os << "\"" << *state << "\" -> \"" << *target 
                   << "\" [label=\"" << ch << "\"]\n";
        }
        // otherwise 边 (默认转移)
        if (state->otherwise != nonmatching) {
            os << "\"" << *state << "\" -> \"" << *state->otherwise
               << "\" [label=\"[^" << excluded << "]\"]\n";
        }
    }
    os << "}\n";
}
```

**关键设计**:
- `nonmatching` 状态（拒绝）不画出 → 减少图的噪音
- `otherwise` 边用排除字符集 `[^...]` 标注 → 等价于"除这些字符外的所有输入"
- 接受状态以 hex 权限位标注 → 直接对应内核解释的权限掩码

---

## 9. 关键 insights

1. **DFA 确实不需要最小化**：对于 AppArmor 的典型策略，subset construction 直接产出的 DFA 已经是最小的（所有测试均显示 "no states removed"）。这是因为策略规则的路径前缀自然不同。

2. **File DFA 占主导**：在 demo_app 的 6 个 DFA 中，file DFA 占 3530/4548 = 78% 的总节点数。这解释了为什么 CHFA 压缩对最终二进制大小影响如此显著。

3. **xmatch vs file vs policy**：
   - **xmatch**: 只匹配 profile 名称路径，状态极少 (< 60)
   - **file**: 匹配所有文件路径规则，状态最多 (可达数千)
   - **policy**: 编码非文件规则，使用 OOB 字符分隔，中等大小

4. **otherwise 边的威力**：大多数状态只有 1-3 条显式转移边 + 1 条 otherwise 边。这反映了 DFA 中大部分输入字符都转到同一默认状态（通常是 nonmatching），只有关键路径字符才有独立转移。
