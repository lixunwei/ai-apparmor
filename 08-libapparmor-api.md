# 08 - libapparmor: 用户态库 API 与内核接口

## 概述

`libapparmor` 是 AppArmor 的用户态共享库 (LGPL 2.1)，提供:
1. **内核策略管理** — 加载/替换/删除策略 (kernel_interface.c)
2. **进程约束查询/切换** — change_hat, change_profile, getcon (kernel.c)
3. **内核特性检测** — 读取 securityfs features 目录树 (features.c)
4. **策略缓存管理** — 缓存验证与路径管理 (policy_cache.c)
5. **日志解析** — (见 09-libapparmor-logparse.md)

```
应用程序 / apparmor_parser
       ↓ libapparmor API
┌──────────────────────────────────────────────────┐
│  /sys/kernel/security/apparmor/                   │ securityfs
│    .load / .replace / .remove   — 策略管理        │
│    .access                      — 权限查询        │
│    features/                    — 内核能力树      │
│    profiles                     — 已加载策略列表   │
│    revision                     — 策略修订号      │
├──────────────────────────────────────────────────┤
│  /proc/<tid>/attr/apparmor/     — 进程约束接口    │ procfs
│    current  — 当前 label/mode                     │
│    exec     — exec 时切换 label                   │
│    prev     — hat 中的父 label                    │
├──────────────────────────────────────────────────┤
│  /sys/module/apparmor/parameters/                 │ sysfs
│    enabled  — 是否启用                            │
│    available — 是否可用 (private)                  │
└──────────────────────────────────────────────────┘
```

---

## 1. 策略管理接口 (kernel_interface.c)

### 1.1 数据结构

```c
struct aa_kernel_interface {
    unsigned int ref_count;     // 引用计数
    bool supports_setload;      // 内核是否支持原子批量加载
    int dirfd;                  // securityfs apparmor 目录 fd
};
```

### 1.2 初始化

```c
aa_kernel_interface_new(&ki, kernel_features, apparmorfs):
  1. calloc + ref
  2. 检测 supports_setload = aa_features_supports(features, "policy/set_load")
  3. 定位 apparmorfs:
     aa_find_mountpoint() → 扫描 /proc/mounts 找 securityfs
     回退 → /sys/kernel/security/apparmor
  4. ki->dirfd = open(apparmorfs, O_RDONLY | O_DIRECTORY)
```

### 1.3 策略加载 API

| 函数 | 接口文件 | 说明 |
|------|----------|------|
| `aa_kernel_interface_load_policy(ki, buf, size)` | `.load` | 从内存加载 |
| `aa_kernel_interface_load_policy_from_file(ki, dirfd, path)` | `.load` | 从文件加载 |
| `aa_kernel_interface_load_policy_from_fd(ki, fd)` | `.load` | 从 fd 加载 |
| `aa_kernel_interface_replace_policy(ki, buf, size)` | `.replace` | 替换 |
| `aa_kernel_interface_replace_policy_from_file(ki, dirfd, path)` | `.replace` | 从文件替换 |
| `aa_kernel_interface_remove_policy(ki, fqname)` | `.remove` | 按名删除 |
| `aa_kernel_interface_write_policy(fd, buf, size)` | (任意 fd) | 写到文件 |

### 1.4 核心写入逻辑

```c
write_policy_buffer_to_iface(ki, iface_file, buffer, size):
  fd = openat(ki->dirfd, iface_file, O_WRONLY | O_CLOEXEC)
  if (ki->supports_setload):
    write(fd, buffer, size)  // 原子写入整个 buffer
  else:
    // 旧内核: 逐 profile 分割写入
    for each profile in buffer:
      找到 header_version 标记 → 分割边界
      write(fd, profile_start, profile_size)
```

`next_profile_buffer()`: 通过搜索 `\x04\x08\x00version` 魔数定位多 profile 边界。

---

## 2. 进程约束接口 (kernel.c)

### 2.1 proc 接口层次

```
优先级: /proc/<tid>/attr/apparmor/<attr>   (新接口, LSM stacking 安全)
回退:   /proc/<tid>/attr/<attr>            (旧接口, 可能被其他 LSM 占用)
```

初始化 (`pthread_once`):
1. 检查 `/proc/<tid>/attr/apparmor/` 是否存在
2. 存在 → 使用新接口 (`proc_attr_base_stacking`)
3. 不存在 + enabled=Y → 回退旧接口 (`proc_attr_base_old`)
4. 不存在 + enabled=N + available=Y → 私有接口
5. 全部失败 → `proc_attr_base_unavailable`

### 2.2 Label 解析

```c
splitcon(con, size, strip_newline, &mode):
  输入: "firefox (enforce)\n"
  输出: label="firefox", mode="enforce"
  
  解析: 找 " (" 分隔符 → 左边是 label, 括号内是 mode
  特殊: "unconfined" 直接返回
```

### 2.3 查询 API

| 函数 | 用途 |
|------|------|
| `aa_getcon(&label, &mode)` | 获取当前进程约束 |
| `aa_gettaskcon(pid, &label, &mode)` | 获取指定进程约束 |
| `aa_getpeercon(fd, &label, &mode)` | 获取 socket 对端约束 (SO_PEERSEC) |
| `aa_is_enabled()` | AppArmor 是否启用 |

### 2.4 切换 API

| 函数 | procattr | 协议格式 |
|------|----------|----------|
| `aa_change_hat(sub, token)` | current | `"changehat %016lx^subprofile"` |
| `aa_change_hatv(hats[], token)` | current | `"changehat %016lx^hat1\0hat2\0"` |
| `aa_change_profile(profile)` | current | `"changeprofile profile_name"` |
| `aa_change_onexec(profile)` | exec | `"exec profile_name"` |
| `aa_stack_profile(profile)` | current | `"stack profile_name"` |
| `aa_stack_onexec(profile)` | exec | `"stack profile_name"` |

#### change_hat 安全设计

```
token: 64-bit 随机数
  → 应用 change_hat("sandbox", token) 进入子 hat
  → 在 sandbox 约束下执行不可信代码
  → 应用 change_hat(NULL, token) 返回父 profile
  → 如果 token 不匹配 → 进程被杀 (SIGKILL)
  
用途: Apache mod_apparmor, 处理不同 URL 用不同 hat
```

### 2.5 权限查询 (aa_query_label)

```c
query_label(mask, query, size, &allowed, &audited):
  1. 打开 /sys/kernel/security/apparmor/.access (事务接口)
  2. 写入: "label\0" + label_string + "\0" + class_byte + path
  3. 读取: "allow 0xXXXXXXXX\ndeny 0xXXXXXXXX\naudit 0xXXXXXXXX\nquiet 0xXXXXXXXX\n"
  4. 解析: allowed = mask & ~(allow & ~deny) == 0
```

---

## 3. 内核特性检测 (features.c)

### 3.1 数据结构

```c
struct aa_features {
    unsigned int ref_count;
    char hash[9];           // MurmurHash3 hex (8 chars + NUL)
    char string[8192];      // 特性字符串 (序列化的 key{value} 树)
};
```

### 3.2 特性字符串格式

```
从 /sys/kernel/security/apparmor/features/ 目录树递归读取:
  features/
    policy/         → "policy {"
      set_load      →   "set_load {yes}"
      versions/     →   "versions {v6 {yes}v7 {yes}}"
    domain/         → "domain {"
      stack         →   "stack {yes}"
      attach_conditions/ → "attach_conditions {xattr {yes}}"
    file            → "file {yes}"
    network         → "network {yes}"
    mount           → "mount {yes}"
    ...

序列化结果: "policy {set_load {yes}versions {v6 {yes}v7 {yes}}}domain {stack {yes}...}file {yes}..."
```

### 3.3 特性查询算法

```c
aa_features_supports(features, "domain/attach_conditions/xattr"):
  1. tokenize_path_components("domain/attach_conditions/xattr")
     → ["domain", "attach_conditions", "xattr"]
  2. walk_one(): 在特性字符串中逐级匹配
     - 找到 "domain" → 进入其 {} 内容
     - 找到 "attach_conditions" → 进入其 {} 内容
     - 找到 "xattr" → 检查值 ≠ "no"
  3. 返回 true/false
```

`walk_one()` 实现: 在字符串中线性扫描 token，维护 brace_count 跳过不匹配的子树。

### 3.4 Features Hash

```c
init_features_hash(features):
  PMurHash32_Process(&hash, &carry, features->string, len)
  hash = PMurHash32_Result(hash, carry, len)
  snprintf(features->hash, "%08x", hash)
```

用途: 缓存目录名 (如 `/var/cache/apparmor/a1b2c3d4/`)，
features 变化 → hash 变化 → 自动使旧缓存失效。

---

## 4. 策略缓存管理 (policy_cache.c)

### 4.1 缓存目录结构

```
/var/cache/apparmor/
  <features-hash>/         ← 由 features hash 决定
    usr.bin.firefox        ← 编译后的二进制策略
    usr.sbin.sshd
    ...
```

### 4.2 关键函数

| 函数 | 用途 |
|------|------|
| `aa_policy_cache_new(&pc, features, dirfd, path, max_caches)` | 创建缓存对象 |
| `aa_policy_cache_filename(pc, basename)` | 获取缓存文件完整路径 |
| `aa_policy_cache_open(pc, name, flags)` | 打开缓存文件 |
| `aa_policy_cache_remove(dirfd, path)` | 清除缓存目录 |
| `aa_policy_cache_add_ro_dir(pc, dirfd, path)` | 添加只读缓存路径 |
| `aa_policy_cache_dir_path_preview(features, dirfd, path)` | 预览缓存目录路径 |

### 4.3 max_caches 参数

当 `max_caches > 0` 时，创建缓存对象时会清理超出限制的旧缓存目录
(按修改时间排序，删除最旧的)。

---

## 5. 符号版本控制

```c
symbol_version(__old_change_hat, change_hat, IMMUNIX_1.0);     // 旧名
default_symbol_version(__change_hat, change_hat, APPARMOR_1.0); // 新名

// 多版本导出: 向后兼容不同下游发行版
symbol_version(__aa_query_label, aa_query_label, APPARMOR_1.1);
default_symbol_version(query_label, aa_query_label, APPARMOR_2.9);
```

使用 GCC `__asm__ .symver` 实现 ELF 符号版本, 保证二进制兼容。

---

## 6. 线程安全设计

所有初始化路径使用 `pthread_once()`:
- `param_enabled_ctl` — "enabled" 参数只读一次
- `proc_attr_base_ctl` — proc 接口路径只探测一次  
- `aafs_access_control` — .access 路径只解析一次

接口本身是线程安全的 (无共享可变状态, 每次操作独立 open/write/close)。

---

## 7. 错误处理模式

```
所有 API 返回:
  成功: 0 或 >0 (大小)
  失败: -1, errno 设置

特殊 errno:
  ENOSYS     — AppArmor 完全不存在
  ECANCELED  — 启动时被禁用 (boot 参数)
  ENOENT     — 特性/label 不存在
  EPROTO     — 写入不完整
  ERANGE     — 缓冲区太小 (重试加倍)
  EBUSY      — 仅私有接口可用
```

`INITIAL_GUESS_SIZE = 128`: 首次分配，ERANGE 后指数扩展 (`size <<= 1`)。

---

## 8. 完整调用链: 策略加载

```
apparmor_parser
  ↓ sd_serialize_top_profile(buf, profile)  — 序列化
  ↓ aa_kernel_interface_load_policy(ki, buf.str(), buf.size())
      ↓ write_policy_buffer_to_iface(ki, ".load", buffer, size)
          ↓ fd = openat(ki->dirfd, ".load", O_WRONLY)
          ↓ if supports_setload:
              write(fd, buffer, size)  — 一次系统调用
            else:
              逐 profile 分割写入 (旧内核兼容)
          ↓ 内核 apparmor_write_load() → 解析二进制 → 注册 profile
```
