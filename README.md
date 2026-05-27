# AppArmor 用户态代码源码分析文档

> 深度源码级分析，覆盖 DFA 构建算法、编译流水线、用户态库 API。

## 文档索引

| # | 文档 | 主题 | 核心算法/内容 |
|---|------|------|-------------|
| 00 | [总览](00-overview.md) | 架构、数据流、设计决策 | 端到端编译流程、模块关系图 |
| 01 | [Expression Tree](01-dfa-expr-tree.md) | 正则表达式 AST | 节点层次结构、type_flags、树遍历 |
| 02 | [HFA/DFA](02-dfa-hfa.md) | DFA 构建与最小化 | subset construction、partition refinement、diff encoding |
| 03 | [CHFA](03-dfa-chfa.md) | DFA 压缩与序列化 | next/check 双数组、flex 二进制格式 |
| 04 | [AARE Rules](04-dfa-aare-rules.md) | 规则编译顶层 | 多规则合并、权限优先级、DFA pipeline |
| 05 | [Parser Regex](05-parser-regex.md) | Glob → 正则转换 | convert_aaregex_to_pcre、数值范围正则 |
| 06 | [Grammar](06-parser-grammar.md) | 词法/语法分析 | 24 个启动条件、策略文件完整语法 |
| 07 | [Pipeline](07-parser-pipeline.md) | 编译流水线 7 阶段 | auto_tune、fork 并行、TLV 序列化 |
| 08 | [Library API](08-libapparmor-api.md) | 用户态库接口 | securityfs 通信、change_hat、features 检测 |
| 09 | [Log Parse](09-libapparmor-logparse.md) | 日志解析引擎 | 可重入 Flex/Bison、4 种日志格式 |
| 10 | [Hash Algorithm](10-hash-algorithm.md) | PMurHash (MurmurHash3) | 渐进式处理、carry 编码、fmix32 雪崩 |
| 11 | [编译实践](11-compile-practice.md) | 策略编译实测 + 源码对照 | glob→regex 实例、DFA 统计、二进制格式 |
| 12 | [DFA 可视化](12-dfa-visualization.md) | Graphviz DFA 图 + 源码对照 | 状态图解读、权限编码、生成方法 |
| 13 | [Firefox DFA 分析](13-firefox-dfa-analysis.md) | 复杂策略深度分析 | 最小化效果、压缩率、性能数据 |
| 14 | [最小化算法行为](14-minimize-algorithm.md) | Partition Refinement 深度分析 | same_mappings、收敛特征、正确性 |
| 15 | [差分编码](15-diff-encode.md) | DAG 差分压缩 | diff_weight、make_relative、2m 保证 |
| 16 | [内核匹配引擎](16-kernel-match-engine.md) | 运行时 DFA 执行 | match_char 宏、CHFA 查表、verify_dfa |
| 17 | [等价类](17-equivalence-classes.md) | 字符等价类压缩 | 增量分裂算法、EC→CHFA 协同、实测数据 |

## 阅读路径

### 路径 A：端到端理解（推荐入门）

```
00-overview → 07-pipeline → 06-grammar → 05-regex → 01-expr-tree → 02-hfa → 03-chfa
```

从宏观流程到微观算法，逐步深入。

### 路径 B：DFA 算法深入

```
01-expr-tree → 02-hfa → 14-minimize → 15-diff-encode → 03-chfa → 16-kernel-match
```

从正则 AST → DFA 构建 → 最小化 → 差分 → 压缩 → 内核匹配，完整数据通路。

### 路径 C：只看 API 和工具

```
08-libapparmor-api → 09-logparse → 10-hash
```

用户态库接口，适合需要与 AppArmor 交互的开发者。

## 分析仓库

- **源码:** https://git.launchpad.net/apparmor
- **本地路径:** `/home/nio/sda/source/Linux/apparmor`
- **分析范围:** `parser/`, `parser/libapparmor_re/`, `libraries/libapparmor/`

## 索引工具

分析过程使用了以下代码导航工具：

| 工具 | 路径 | 用途 |
|------|------|------|
| clangd | `.cache/clangd/index/` | LSP 精确语义分析 |
| zoekt | `.ai-search/zoekt/` | 全文搜索 |
| ctags | `.ai-search/ctags/tags` | 符号索引 (4665 entries) |
| cscope | `.ai-search/cscope/cscope.out` | 调用图分析 |

## 文档规范

- **语言:** 中英混合（主体中文，术语保留英文原文）
- **格式:** Markdown + ASCII 图表
- **每篇包含:** 概述、核心数据结构、算法伪代码、函数级分析、源文件索引
