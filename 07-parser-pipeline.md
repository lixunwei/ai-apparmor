# 07 - 编译流水线: 从策略文本到内核二进制

## 概述

AppArmor 策略编译器 (`apparmor_parser`) 将人类可读的策略文件转换为内核可加载的二进制 blob。
整个流水线可分为 **7 个阶段**:

```
策略文件 (.profile)
    │
    ▼ Stage 1: 参数解析 + 环境初始化
main() → process_args() → auto_tune_parameters()
    │
    ▼ Stage 2: 词法/语法解析
yyparse() → Flex lexer + Bison grammar → Profile AST
    │
    ▼ Stage 3: 后处理 (变量展开、别名替换、规则合并)
post_process_profile()
    │
    ▼ Stage 4: DFA 编译 (正则 → 表达式树 → DFA → CHFA)
process_profile_rules() → create_dfablob()
    │
    ▼ Stage 5: 二进制序列化 (TLV 格式)
sd_serialize_top_profile()
    │
    ▼ Stage 6: 内核加载 / 缓存写入
aa_kernel_interface_load_policy() / write(cache_fd)
    │
    ▼ Stage 7: 并行调度 (fork + wait)
work_spawn() / work_sync()
```

---

## 1. Stage 1: 参数解析与环境检测

### 1.1 入口 main() (parser_main.c:1628)

```c
int main(int argc, char *argv[]) {
    init_base_dir();             // 设置基准目录
    process_early_args(argc, argv);   // 两遍解析: config-file 优先
    process_config_file(config_file); // /etc/apparmor/parser.conf
    optind = process_args(argc, argv);// 命令行参数
    auto_tune_parameters();      // 内存/CPU 自适应
    get_kernel_features(&kernel_features); // 内核能力检测
    set_supported_features();    // 根据 policy_features ∩ kernel_features
    // ... 遍历输入文件/目录
}
```

### 1.2 自动调优 (auto_tune_parameters)

```
读取 /proc/meminfo → (MemFree + Cached) / estimated_job_size = max_parallel_jobs
                   → 限制为 min(estimated, cpus * multiplier, jobs_max)

默认:
  estimated_job_size = 50MB
  jobs_max = 8 * ncpus
  jobs = JOBS_AUTO (= ncpus)
```

### 1.3 内核特性检测

```c
get_kernel_features():
  → aa_features_new_from_kernel()   // 读取 /sys/kernel/security/apparmor/features/
  → 回退: MATCH_FILE → match_cn_abi / match_n_abi / match_c_abi

set_supported_features():
  → features_intersect(kernel, policy, "network") → features_supports_network
  → features_intersect(kernel, policy, "mount")   → features_supports_mount
  → features_intersect(kernel, policy, "dbus")    → features_supports_dbus
  → ... (signal, ptrace, stacking, userns, mqueue, io_uring, ...)
  → kernel_abi_version = 6 or 7
  → kernel_supports_diff_encode, kernel_supports_permstable32, ...
```

---

## 2. Stage 2: 解析 (yyparse)

**文件**: `parser_main.c:1196`

```c
retval = yyparse();  // Bison 生成的解析器入口
```

输入: 策略文件 (`yyin`)
输出: `policy_list` (全局 ProfileList，有序集合)

解析产物:
- `Profile.entries` — 文件规则链表 (cod_entry)
- `Profile.rule_ents` — 非文件规则列表 (dbus/signal/mount/...)
- `Profile.caps` — capability 位图
- `Profile.hat_table` — 子 hat 集合
- `Profile.xattrs` — xattr 条件列表
- `Profile.rlimits` — 资源限制
- `symtab` — 变量符号表

---

## 3. Stage 3: 后处理 (post_process_profile)

**文件**: `parser_policy.c:213`

```c
int post_process_profile(Profile *profile, int debug_only) {
    profile->add_implied_rules();     // 3.1 添加隐含规则
    process_profile_variables(profile);// 3.2 展开 @{var}
    replace_profile_aliases(profile); // 3.3 别名替换
    profile_merge_rules(profile);     // 3.4 规则合并优化
    process_profile_rules(profile);   // 3.5 → Stage 4 (DFA 编译)
    post_process_policy_list(profile->hat_table, debug_only); // 递归处理子 hat
}
```

### 3.1 add_implied_rules()
添加所有 profile 默认需要的隐含规则 (如允许读取自己的 profile)。

### 3.2 process_profile_variables()
遍历所有规则中的 `@{var}` 引用，从 `symtab` 查找并原地展开。
对于多值变量，展开为多条规则。

### 3.3 replace_profile_aliases()
对路径规则应用 `alias /old/ -> /new/` 映射。

### 3.4 profile_merge_rules() (parser_merge.c:115)
将相同路径的规则合并:
- 相同 path 的 allow 规则: 权限 OR
- 相同 path 的 deny 规则: 权限 OR
- O(n²) 简单合并，O_rule_merge 控制开关

---

## 4. Stage 4: DFA 编译

**文件**: `parser_policy.c:190`, `parser_regex.c:763`

```c
int process_profile_rules(Profile *profile) {
    process_profile_regex(profile);    // 4A: 文件 DFA
    process_profile_policydb(profile); // 4B: 策略 DFA
}
```

### 4A: 文件 DFA (process_profile_regex)

每个 Profile 生成最多 **3 个 DFA blob**:

| DFA | 用途 | 生成函数 |
|-----|------|----------|
| **xmatch** | Profile 名称匹配优先级 | `process_profile_name_xmatch()` |
| **file DFA** | 文件路径权限匹配 | `process_profile_regex()` |
| **policy DFA** | 非文件规则匹配 (dbus/signal/...) | `process_profile_policydb()` |

#### xmatch DFA 生成

```c
process_profile_name_xmatch(prof):
  name = prof->attachment ?: prof->name
  convert_aaregex_to_pcre(name) → regex string
  if (有 glob/regex/altnames/xattrs):
    rules = new aare_rules()
    rules->add_rule(regex, AA_MAY_EXEC)  // 主名称
    for alt in prof->altnames:
      rules->add_rule(alt_regex, AA_MAY_EXEC)  // 备选名称
    for xattr in prof->xattrs:
      rules->append_rule(xattr_regex)  // xattr 条件
    prof->xmatch = rules->create_dfablob(...)
```

xmatch_len 用于决定 profile 匹配优先级 (长度越长 = 更精确 = 优先级越高)。

#### 文件 DFA 生成

```c
process_profile_regex(prof):
  prof->dfa.rules = new aare_rules()
  for entry in prof->entries:
    process_dfa_entry(prof->dfa.rules, entry):
      convert_aaregex_to_pcre(entry->name) → regex
      rules->add_rule(regex, priority, mode, perms, audit)
      if (link_bits): rules->add_rule_vec(2, [path, link_target])
      if (change_profile): rules->add_rule_vec(...)
  prof->dfa.dfa = rules->create_dfablob(...)
```

#### 策略 DFA 生成

```c
process_profile_policydb(prof):
  prof->policy.rules = new aare_rules()
  post_process_policydb_ents(prof):
    for rule in prof->rule_ents:
      rule->gen_policy_re(prof)  // 每种规则类型独立实现
  // 添加 "mediates" 标记规则
  rules->add_rule(mediates_file, MAX_PRIORITY, ALLOW, ...)
  rules->add_rule(mediates_mount, MAX_PRIORITY, ALLOW, ...)
  rules->add_rule(mediates_dbus, MAX_PRIORITY, ALLOW, ...)
  ...
  prof->policy.dfa = rules->create_dfablob(...)
```

#### create_dfablob 核心流程

参见 `04-dfa-aare-rules.md`，简化流程:
```
aare_rules.rule_list[]
    → regex strings → parse (parse.y) → ExprTree
    → tree merge (alternation of all rules)
    → tree simplification
    → DFA construction (subset construction)
    → DFA minimization (partition refinement)
    → Differential encoding (DAG-based)
    → CHFA compression (next/check double-array)
    → flex binary serialization
    → void* blob
```

---

## 5. Stage 5: 二进制序列化 (sd_serialize)

**文件**: `parser_interface.c`

### 5.1 TLV 编码格式

```
每个数据项 = [type_byte] [length?] [data]

enum sd_code:
  SD_U8/U16/U32/U64  — 定长整数
  SD_NAME             — 名称标签 (len16 + string)
  SD_STRING           — 字符串 (len16 + string)
  SD_BLOB             — 二进制块 (len32 + bytes)
  SD_STRUCT/END       — 结构开始/结束
  SD_LIST/END         — 列表开始/结束
  SD_ARRAY/END        — 数组 (len16 + items)
```

所有多字节整数使用 **小端序** (`cpu_to_le16/32/64`)。

### 5.2 Profile 序列化布局

```c
sd_serialize_top_profile(buf, profile):
  write_name("version")
  write_uint32(ENCODE_VERSION(complain, policy_v, parser_abi, kernel_abi))
  if (profile->ns): write_string(ns, "namespace")
  sd_serialize_profile(buf, profile, ...)
```

```
sd_serialize_profile() 输出布局:
┌─────────────────────────────────────────────┐
│ STRUCT "profile"                            │
│   STRING: profile name                      │
│   [xmatch DFA blob + xmatch_len]           │ (如果有)
│   [STRING "disconnected": path]             │ (如果有)
│   STRUCT "flags"                            │
│     U32: debug_flags                        │
│     U32: mode (enforce/complain/kill/...)    │
│     U32: audit                              │
│   END                                       │
│   [U32: path_flags]                         │ (如果有)
│   U32×4: caps.allow_low/audit/quiet/0       │
│   STRUCT "caps64"                           │
│     U32×4: caps high bits                   │
│   END                                       │
│   [STRUCT "xattrs": ARRAY[STRING...]]       │ (如果有)
│   [STRUCT "rlimits": U32 + ARRAY[U64...]]   │ (如果有)
│   [ARRAY "net_allowed_af": U16×3 per AF]    │ (旧版网络)
│   [STRUCT "policydb"                        │ (策略 DFA)
│     [STRUCT "perms": version + ARRAY[perm]]  │ (permstable32)
│     BLOB "aadfa": compressed DFA binary      │
│     [STRUCT "xtable": ARRAY[STRING...]]      │ (exec 转换表)
│   END]                                      │
│   [STRUCT "perms": ARRAY[perm]]             │ (文件 DFA perms)
│   BLOB "aadfa": file DFA binary              │ (文件 DFA)
│   [STRUCT "xtable": ARRAY[STRING...]]        │ (exec 转换表)
│ END                                         │
└─────────────────────────────────────────────┘
```

### 5.3 版本编码

```c
ENCODE_VERSION(complain, policy_version, parser_abi, kernel_abi):
  bits[0:9]   = kernel_abi & 0x3ff   (10 bits)
  bit[11]     = complain flag        (1 bit)
  bits[12:19] = parser_abi & 0xff    (8 bits)
  bits[20:27] = policy_version & 0xff (8 bits)
```

### 5.4 DFA blob 对齐

```c
sd_write_aligned_blob(buf, data, size, "aadfa"):
  pad = align64(current_pos + 5) - (current_pos + 5)  // 8 字节对齐
  write(SD_BLOB, size + pad, zeros[pad], data)
```

DFA blob 需要 8 字节对齐，因为内核直接 mmap 并使用指针访问状态表。

---

## 6. Stage 6: 内核加载

**文件**: `parser_interface.c:578`

```c
__sd_serialize_profile(option, kernel_interface, prof, cache_fd):
  sd_serialize_top_profile(work_area, prof)  // → ostringstream
  
  switch(option):
    OPTION_ADD:     aa_kernel_interface_load_policy(ki, buf, size)
    OPTION_REPLACE: aa_kernel_interface_replace_policy(ki, buf, size)
    OPTION_REMOVE:  aa_kernel_interface_remove_policy(ki, fqname)
    OPTION_STDOUT/OFILE: aa_kernel_interface_write_policy(fd, buf, size)
  
  if (cache_fd != -1):
    write(cache_fd, buf, size)  // 写入缓存文件
  
  if (prof->hat_table not empty):
    load_flattened_hats(prof, ...)  // 递归加载子 hat
```

### 内核接口 (libapparmor)

```
写入路径: /sys/kernel/security/apparmor/.load     (添加)
         /sys/kernel/security/apparmor/.replace  (替换)
         /sys/kernel/security/apparmor/.remove   (删除)
```

`aa_kernel_interface_load_policy()` 本质是 `write(fd, blob, size)` 到 securityfs。

---

## 7. Stage 7: 并行编译调度

**文件**: `parser_main.c:1284-1361`

### 7.1 work_spawn / work_sync 模型

```
基于 fork() 的进程池:
  work_spawn(WORK, RESULT):
    if (jobs == 0):  直接执行 (无 fork 开销)
    if (njobs == jobs): wait 一个子进程完成
    fork() → child: exit(WORK)
           → parent: njobs++
  
  work_sync(RESULT):
    while (njobs > 0): wait(&status), RESULT(status), njobs--
```

### 7.2 自适应扩缩

```
jobs_scale > 0 时:
  每次 spawn 检查 _SC_NPROCESSORS_ONLN
  如果在线 CPU 数增加 → 增加 jobs 上限
  如果未增加 → jobs_scale-- (减少采样次数)
```

### 7.3 目录批量处理

```c
main() 对每个参数:
  if (S_ISDIR):
    dirat_for_each(dirname, profile_dir_cb)  // 遍历目录
      → profile_dir_cb: work_spawn(process_profile(...))
  else:
    work_spawn(process_profile(profilename, ...))

最后: work_sync(handle_work_result)
```

每个 profile 编译是**独立进程**，天然隔离，无需锁。

---

## 8. 缓存系统

### 8.1 缓存命中判断

```c
process_profile():
  cachename = aa_policy_cache_filename(pc, basename)
  valid_read_cache(cachename)     // 检查缓存时间戳
  if (cache_hit(cachename)):      // 比较 feature/profile mtime
    process_binary(option, ki, cachename)  // 直接加载缓存
    return
  // 否则: 正常编译 → 写入缓存
```

### 8.2 缓存失效条件

- 策略文件比缓存新
- 内核 features 变化 (特性签名不匹配)
- include 文件变化 (mru_policy_tstamp)
- `--skip-cache` / `--skip-read-cache` 参数

### 8.3 缓存位置

```
默认: /var/cache/apparmor/<features-hash>/
可配置: --cache-loc path1,path2,...
支持多个只读缓存位置 (aa_policy_cache_add_ro_dir)
```

---

## 9. 完整数据流总结

```
┌─────────────────────────────────────────────────────────────────┐
│                        策略文件                                  │
│  /etc/apparmor.d/usr.bin.firefox                                │
└────────────────────────┬────────────────────────────────────────┘
                         │ fopen + yyrestart
                         ▼
┌─────────────────────────────────────────────────────────────────┐
│  Flex Lexer (24 状态) → tokens                                  │
│  Bison Parser → Profile { entries, rule_ents, caps, ... }      │
└────────────────────────┬────────────────────────────────────────┘
                         │ policy_list
                         ▼
┌─────────────────────────────────────────────────────────────────┐
│  后处理: 变量展开 → 别名替换 → 规则合并                          │
└────────────────────────┬────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────────┐
│  DFA 编译 (对每个 profile 生成 2~3 个 DFA):                     │
│                                                                 │
│  文件规则: cod_entry[] → regex → ExprTree → DFA → CHFA → blob  │
│  策略规则: rule_ents → gen_policy_re → regex → ... → blob       │
│  名称匹配: attachment → regex → DFA → CHFA → xmatch blob        │
└────────────────────────┬────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────────┐
│  序列化: TLV 二进制编码 (小端序, DFA 8字节对齐)                  │
│  version + flags + caps + rlimits + network + policydb + dfa    │
└────────────────────────┬────────────────────────────────────────┘
                         │
              ┌──────────┴──────────┐
              ▼                     ▼
┌──────────────────────┐  ┌──────────────────────┐
│  write() → securityfs │  │  write() → cache_fd  │
│  /sys/.../apparmor/   │  │  /var/cache/apparmor/ │
│  .load / .replace     │  │  <features>/<name>   │
└──────────────────────┘  └──────────────────────┘
```

---

## 10. 关键设计决策

1. **fork-per-profile 并行** — 简单、隔离好，但内存开销大 (每个子进程复制地址空间)。
   自适应调优根据 `MemFree / 50MB` 限制并行度。

2. **编译时特性协商** — `set_supported_features()` 交集计算确保编译产物兼容当前内核。
   不支持的规则类型被降级或警告。

3. **三 DFA 分离设计**:
   - xmatch: 名称匹配独立，优先级计算
   - file DFA: 文件路径匹配，高频热路径
   - policy DFA: 非文件规则，按类 (class byte) 前缀分区

4. **mediates 规则** — 在 policydb 中插入 "我能处理这个类" 的标记规则，
   告知内核哪些规则类型已编译 (避免 unmediated=unconfined 漏洞)。

5. **缓存优先** — 缓存命中直接二进制加载，跳过所有编译步骤。
   缓存按 features 签名分目录，自动失效。

6. **两遍参数解析** — `--config-file` 必须在读配置文件前处理完，
   所以 `process_early_args()` + `process_args()` 两遍扫描。
