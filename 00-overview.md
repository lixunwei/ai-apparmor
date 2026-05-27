# 00 — AppArmor 用户态代码架构总览

## 项目概况

| 属性 | 值 |
|------|-----|
| 仓库 | https://git.launchpad.net/apparmor |
| 代码量 | ~48K 行 C/C++ (228 文件) |
| 语言 | C (库/解析器) + C++ (DFA 引擎) |
| 构建系统 | Autotools (libapparmor) + Makefile (parser) |
| 许可证 | LGPL-2.1 (库) / GPL-2 (解析器) |

## 模块架构

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         AppArmor 用户态工具链                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐    │
│  │              apparmor_parser (策略编译器)                              │    │
│  │                                                                     │    │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌───────────────────┐  │    │
│  │  │ Lexer    │→│ Parser   │→│ Post-    │→│ DFA Compile       │  │    │
│  │  │(Flex)    │  │(Bison)   │  │ Process  │  │                   │  │    │
│  │  │parser_   │  │parser_   │  │parser_   │  │ ┌───────────────┐ │  │    │
│  │  │lex.l     │  │yacc.y    │  │policy.c  │  │ │libapparmor_re │ │  │    │
│  │  └──────────┘  └──────────┘  └──────────┘  │ │               │ │  │    │
│  │                                             │ │ expr-tree     │ │  │    │
│  │  ┌──────────┐  ┌───────────────────────┐   │ │ hfa (DFA)     │ │  │    │
│  │  │ Regex    │→│ Serialize + Load      │   │ │ chfa (压缩)   │ │  │    │
│  │  │Converter │  │(TLV → securityfs)     │   │ │ aare_rules    │ │  │    │
│  │  │parser_   │  │parser_interface.c     │   │ └───────────────┘ │  │    │
│  │  │regex.c   │  └───────────────────────┘   └───────────────────┘  │    │
│  │  └──────────┘                                                      │    │
│  └────────────────────────────────────────────────────────────────────┘    │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐    │
│  │              libapparmor (用户态共享库)                                │    │
│  │                                                                     │    │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐              │    │
│  │  │kernel_       │  │kernel.c      │  │features.c    │              │    │
│  │  │interface.c   │  │(进程约束)     │  │(特性检测)     │              │    │
│  │  │(策略加载)     │  │change_hat    │  │walk/hash     │              │    │
│  │  └──────────────┘  └──────────────┘  └──────────────┘              │    │
│  │                                                                     │    │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐              │    │
│  │  │libaalogparse │  │policy_cache  │  │PMurHash.c    │              │    │
│  │  │(日志解析)     │  │(缓存管理)     │  │(哈希算法)     │              │    │
│  │  │scanner.l     │  └──────────────┘  └──────────────┘              │    │
│  │  │grammar.y     │                                                   │    │
│  │  └──────────────┘                                                   │    │
│  └─────────────────────────────────────────────────────────────────────┘    │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                    │                                          │
                    ▼                                          ▼
        ┌─────────────────────┐                   ┌─────────────────────┐
        │   Linux Kernel      │                   │   /proc/pid/attr/   │
        │   securityfs        │                   │   (进程状态查询)      │
        │   /sys/kernel/      │                   └─────────────────────┘
        │   security/apparmor/│
        └─────────────────────┘
```

---

## 数据流：从策略文本到内核执行

```
                    ┌─────────────────┐
                    │ /etc/apparmor.d/ │  ← 策略源文件
                    │ usr.sbin.cupsd   │
                    └────────┬────────┘
                             │ 文本
                             ▼
              ┌──────────────────────────────────┐
              │ Stage 1: 词法分析 (Flex)           │
              │ parser_lex.l                      │
              │ 24 个排他启动条件                   │
              │ 上下文敏感 tokenization             │
              └──────────────┬───────────────────┘
                             │ tokens
                             ▼
              ┌──────────────────────────────────┐
              │ Stage 2: 语法分析 (Bison)          │
              │ parser_yacc.y                     │
              │ Profile / Hat / Rule AST          │
              │ 支持: file, net, dbus, signal,     │
              │       mount, ptrace, unix, etc.   │
              └──────────────┬───────────────────┘
                             │ Profile AST
                             ▼
              ┌──────────────────────────────────┐
              │ Stage 3: 后处理                    │
              │ parser_policy.c::post_process     │
              │ - 变量展开 (@{HOME} → /home/*)    │
              │ - alias 替换                       │
              │ - 规则合并与规范化                   │
              └──────────────┬───────────────────┘
                             │ 规范化 Profile
                             ▼
              ┌──────────────────────────────────┐
              │ Stage 4: 正则转换                   │
              │ parser_regex.c                    │
              │ convert_aaregex_to_pcre()         │
              │ - glob → regex                    │
              │ - {a,b} → (a|b)                   │
              │ - [0-99] → 数值范围正则             │
              └──────────────┬───────────────────┘
                             │ 正则表达式
                             ▼
     ┌───────────────────────────────────────────────────────┐
     │ Stage 5: DFA 编译 (libapparmor_re)                     │
     │                                                       │
     │  ┌──────────────┐   ┌──────────────┐                 │
     │  │ 正则 → 表达式树 │→│ 树规范化/简化  │                 │
     │  │ parse.y       │   │ expr-tree.cc │                 │
     │  └──────────────┘   └──────┬───────┘                 │
     │                             │                         │
     │                             ▼                         │
     │  ┌──────────────────────────────────────────────┐     │
     │  │ DFA 构建 (Dragon Book §3.9.2 直接法)          │     │
     │  │ hfa.cc                                       │     │
     │  │ - firstpos/lastpos/followpos                 │     │
     │  │ - subset construction → DFA states           │     │
     │  │ - 无 NFA 中间步骤!                             │     │
     │  └──────────────────────┬───────────────────────┘     │
     │                         │ raw DFA                     │
     │                         ▼                             │
     │  ┌──────────────────────────────────────────────┐     │
     │  │ DFA 优化                                      │     │
     │  │ - 最小化 (partition refinement / Hopcroft)    │     │
     │  │ - 差分编码 (DAG 压缩)                         │     │
     │  │ - otherwise 默认转换                          │     │
     │  └──────────────────────┬───────────────────────┘     │
     │                         │ minimized DFA               │
     │                         ▼                             │
     │  ┌──────────────────────────────────────────────┐     │
     │  │ CHFA 压缩 + 序列化                            │     │
     │  │ chfa.cc                                      │     │
     │  │ - next/check 双数组稀疏表                     │     │
     │  │ - flex 二进制格式                             │     │
     │  └──────────────────────┬───────────────────────┘     │
     │                         │ binary blob                 │
     └─────────────────────────┼─────────────────────────────┘
                               │
                               ▼
              ┌──────────────────────────────────┐
              │ Stage 6: TLV 序列化                │
              │ parser_interface.c               │
              │ - sd_serialize_profile()          │
              │ - AA_NAME/AA_STRING/AA_BLOB      │
              │ - 8 字节对齐 DFA blob              │
              └──────────────┬───────────────────┘
                             │ serialized binary
                             ▼
              ┌──────────────────────────────────┐
              │ Stage 7: 内核加载                   │
              │ kernel_interface.c               │
              │ write(fd, buffer, size)           │
              │ → /sys/kernel/security/apparmor/  │
              │   .load / .replace / .remove      │
              └──────────────────────────────────┘
                             │
                             ▼
              ┌──────────────────────────────────┐
              │ Linux Kernel AppArmor LSM         │
              │ - DFA 状态机执行                    │
              │ - 权限判定 (deny > allow)          │
              │ - audit 日志生成                    │
              └──────────────────────────────────┘
```

---

## 每个 Profile 产生的 3 个 DFA

| DFA | 用途 | 输入 | 权限分辨率 |
|-----|------|------|-----------|
| **xmatch** | 名称匹配优先级 | Profile 匹配模式 (attachment) | 匹配长度决定优先级 |
| **file DFA** | 文件访问控制 | 路径名 + 权限类型 | per-path 权限集 |
| **policy DFA** | 通用策略 | 操作类名::规则参数 | per-rule 权限集 |

---

## 核心算法一览

### DFA 构建 — 直接法 (无 NFA)

```
输入: 正则表达式字符串
  │
  ├── 1. parse.y: 正则 → Expression Tree (AST)
  │       节点: CatNode, AltNode, StarNode, CharNode, ...
  │
  ├── 2. expr-tree.cc: 树规范化
  │       - 右规范化 (star/plus 后的 trailing 节点简化)
  │       - 可将 DFA 状态从 ~1.25M 减到 ~7K
  │
  ├── 3. hfa.cc: firstpos/lastpos/followpos 计算
  │       - nullable(n): 节点是否可匹配空串
  │       - firstpos(n): 可能的首字符位置集合
  │       - lastpos(n): 可能的末字符位置集合
  │       - followpos(p): 位置 p 之后可能的下一位置集合
  │
  ├── 4. hfa.cc: 子集构造 (subset construction)
  │       - 初始状态 = firstpos(root)
  │       - Dtran[S,a] = ∪{followpos(p) | p∈S, input(p)=a}
  │       - 使用 transchar (16-bit) 支持 256 字符 + OOB 转换
  │
  └── 5. hfa.cc: DFA 最小化 (partition refinement)
          - 初始分区: 按接受状态的权限集
          - 迭代: 对每个输入字符检查转换等价性
          - 使用 otherwise 避免检查全部 256 字符
```

### 权限优先级系统

```
优先级 = priority_base × 4 + type_weight

type_weight:
  deny    = +3  (最高)
  exact   = +2
  allow   = +1
  prompt  = +0  (最低)

规则: deny > exact match > allow > prompt
```

### Flex 双数组压缩 (CHFA)

```
对于状态 s, 输入字符 c:
  if (check[base[s] + c] == s)
      next_state = next[base[s] + c]    ← 命中
  else
      next_state = default[s]           ← 未命中,走默认转换
```

- 状态按转换数量降序排列（贪心装箱）
- 时间: O(1) per character (1 次数组查找)
- 空间: 相比满 256×states 矩阵通常节省 80-95%

---

## 并行编译策略

```
parser_main.c :: main()
    │
    ├── auto_tune(): 根据 CPU 和内存自适应 nproc
    │   - 内存 < 1GB → nproc = 1
    │   - 否则: min(CPU cores, memory_based_estimate)
    │
    └── for each profile:
            work_spawn() → fork()
                └── 子进程: parse → post_process → DFA compile → serialize → load
            work_sync()  → 等待完成/回收资源
```

每个 profile 独立编译（进程隔离），通过 fork 实现最简单的并行。

---

## 内核接口

### securityfs 文件系统

```
/sys/kernel/security/apparmor/
├── .load              ← write() 加载/替换 profile
├── .replace           ← write() 替换已存在的 profile
├── .remove            ← write() 移除 profile
├── features/          ← read() 查询内核支持的特性
│   ├── caps/mask      ← 支持的 capability
│   ├── domain/        ← 支持的域特性
│   ├── file/mask      ← 支持的文件权限
│   └── ...
└── profiles           ← 已加载 profile 列表
```

### 策略缓存

```
/var/cache/apparmor/{features_hash}/
├── usr.sbin.cupsd     ← 预编译的二进制策略
├── usr.bin.firefox
└── .features          ← features 字符串备份 (验证用)
```

缓存键 = `MurmurHash3(features_string)` 的 8-hex 表示。

---

## 日志流

```
内核 AppArmor LSM
    │ 生成 audit 消息
    ▼
audit 子系统 (type=1400/1501-1506)
    │
    ├── auditd → /var/log/audit/audit.log
    ├── syslog → /var/log/syslog
    └── dmesg  → /var/log/kern.log
                    │
                    ▼ 逐行
         parse_record(line)  [libaalogparse]
                    │
                    ▼
         aa_log_record (结构化)
                    │
                    ▼
         aa-logprof / aa-genprof / aa-notify
         (策略学习/通知工具)
```

---

## 关键设计决策

| 决策 | 选择 | 原因 |
|------|------|------|
| DFA vs NFA | DFA (直接法，无 NFA) | O(1) per char 匹配，内核执行效率 |
| 树简化 | 右规范化 | 将 ~1.25M 状态减到 ~7K |
| 压缩格式 | Flex 双数组 | 经典实现，空间效率高 |
| 并行策略 | fork per profile | 简单、隔离、无共享状态 |
| 哈希算法 | MurmurHash3 | 快速、高质量、public domain |
| 日志解析器 | Flex/Bison reentrant | 线程安全、容错 |
| 内核通信 | write() to securityfs | 简单、原子性 |
| 缓存失效 | features hash | 内核升级自动触发重编译 |
| 权限模型 | deny 优先 | 安全默认：明确拒绝覆盖任何允许 |

---

## 代码量分布

| 模块 | 文件数 | 行数 (估) | 语言 | 复杂度 |
|------|--------|-----------|------|--------|
| libapparmor_re | 8 | ~5500 | C++ | ★★★★★ |
| parser (编译器) | 12 | ~10000 | C + Flex/Bison | ★★★★ |
| libapparmor (库) | 10 | ~4500 | C + Flex/Bison | ★★★ |
| 其他 (profile/rule) | 30+ | ~15000 | C++ | ★★★ |

**核心复杂度集中在 libapparmor_re：** DFA 构建、最小化、压缩 — 这是编译器后端的精华。

---

## 版本兼容性

- `supports_setload`: 检测内核是否支持多 profile 批量加载
- `next_profile_buffer()`: 通过 magic `\x04\x08\x00version` 分割多 profile 缓冲区
- `policy_compat.cc`: 为不同内核版本生成兼容的策略格式
- features hash: 自动区分不同内核版本的缓存

---

## 阅读建议

1. **入门:** 本文 (00) → 07 (编译流水线) — 理解端到端流程
2. **DFA 深入:** 01 → 02 → 03 → 04 — 按顺序理解 regex→tree→DFA→压缩→序列化
3. **Parser:** 06 → 05 — 先看语法结构，再看 glob→regex 转换
4. **Library:** 08 → 09 → 10 — API、日志解析、哈希算法
5. **参考:** Dragon Book §3.9.2 (直接法), Flex manual (双数组), Hopcroft 论文 (DFA 最小化)
