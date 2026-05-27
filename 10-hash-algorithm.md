# 10 — PMurHash: MurmurHash3 渐进式实现

## 概述

`PMurHash.c` 是 **MurmurHash3_x86_32 (Murmur3A)** 算法的可移植 ANSI C 实现，由 Shane Day 基于 Austin Appleby 的原始算法编写（两者均为 public domain）。

### 在 AppArmor 中的用途

AppArmor 使用 PMurHash 计算**内核 features 字符串的哈希值**，作为策略缓存目录的命名依据：

```c
// features.c :: init_features_hash()
uint32_t seed = 5381;
uint32_t hash = seed, carry = 0;
PMurHash32_Process(&hash, &carry, features->string, strlen(features->string));
hash = PMurHash32_Result(hash, carry, len);
snprintf(features->hash, HASH_SIZE, "%08" PRIx32, hash);  // → "a3f7c2b1"
```

当内核 features 变化时（如升级内核），哈希值改变 → 缓存目录名不同 → 旧缓存自动失效 → 触发 profile 重新编译。

### 为何选择 MurmurHash3

| 属性 | 值 |
|------|-----|
| 输出宽度 | 32 bit |
| 速度 | ~3.7 GB/s (x86-64, 单核) |
| 雪崩性 | 所有位均匀翻转 |
| 碰撞率 | 接近理想 2^(-32) |
| 非加密 | ✓ (不需要抗碰撞攻击) |
| 可移植性 | 纯 C, 无汇编依赖 |

AppArmor 仅需**快速区分**不同 features 字符串，不需要加密安全哈希，因此 MurmurHash3 是理想选择。

---

## 算法核心

### MurmurHash3_x86_32 数学公式

MurmurHash3 是一个**乘-旋-异或**流式哈希。每个 32-bit 输入块 k1 按如下方式混入哈希状态 h1：

```
DOBLOCK(h1, k1):
    k1 *= C1       (0xcc9e2d51)
    k1 = ROTL32(k1, 15)
    k1 *= C2       (0x1b873593)
    
    h1 ^= k1
    h1 = ROTL32(h1, 13)
    h1 = h1 * 5 + 0xe6546b64
```

**设计原理:**
- **两个乘法常数** C1, C2：选择使乘法后位扩散最大化
- **旋转 15/13 位**：非对齐旋转避免固定点
- **h1*5 + 常量**：线性混合确保历史信息保留
- 每个块经过 k1 的 3 步变换后才 XOR 进 h1，再经 h1 的 3 步混合

### 终结化 (Finalization / fmix)

处理完所有完整块后，执行终结化以消除最后几位的弱混合：

```c
PMurHash32_Result(h, carry, total_length):
    // 1. 处理尾部 carry (0-3 字节)
    if (n > 0):
        k1 = carry >> (4-n)*8   // 提取有效字节
        k1 *= C1
        k1 = ROTL32(k1, 15)
        k1 *= C2
        h ^= k1

    // 2. 混入总长度
    h ^= total_length

    // 3. fmix32 — 雪崩终结
    h ^= h >> 16
    h *= 0x85ebca6b
    h ^= h >> 13
    h *= 0xc2b2ae35
    h ^= h >> 16

    return h
```

**fmix32** 是关键的雪崩放大器：
- 右移 + 异或：高位信息向低位扩散
- 乘以大质数：位间依赖
- 两轮操作确保 32 位中**每一位**都受所有输入位影响

---

## 渐进式处理 (Progressive Processing)

这是 PMurHash 相对原始 MurmurHash3 的**核心创新**。

### 问题

MurmurHash3 原始实现要求所有数据一次性在内存中可用。但实际场景中：
- 数据可能分段到达（流式 I/O）
- 数据可能太大无法全部加载
- 多个字符串可能有共同前缀（可复用部分哈希）

### 解决方案：Carry 机制

```
carry (uint32_t):
  ┌─────────────────────────────────────┬────┐
  │  未处理的字节 (高位, 最多 3 字节)    │ n  │  ← 低 2 位 = 字节计数
  └─────────────────────────────────────┴────┘
   bits 31..8                            bits 1..0
```

- `n = carry & 3` — carry 中有效字节数 (0, 1, 2, 3)
- 新字节从高位进入: `c = c>>8 | *ptr++<<24`
- 当 n 达到 4 时，执行 DOBLOCK 并重置 n=0

### API 设计

```c
// 渐进式接口
void PMurHash32_Process(uint32_t *ph1, uint32_t *pcarry, const void *key, int len);
uint32_t PMurHash32_Result(uint32_t h1, uint32_t carry, uint32_t total_length);

// 便捷一次性接口
uint32_t PMurHash32(uint32_t seed, const void *key, int len);
```

**使用模式:**
```c
// 渐进式（分段输入）
uint32_t h1 = seed, carry = 0;
PMurHash32_Process(&h1, &carry, chunk1, len1);
PMurHash32_Process(&h1, &carry, chunk2, len2);
PMurHash32_Process(&h1, &carry, chunk3, len3);
uint32_t hash = PMurHash32_Result(h1, carry, total_len);

// 等价于一次性
uint32_t hash = PMurHash32(seed, all_data, total_len);
```

---

## 可移植性策略

### 字节序处理

MurmurHash3 定义在 **little-endian** 语义上。PMurHash 通过 `READ_UINT32` 宏适配不同平台：

```c
#if __BYTE_ORDER == __LITTLE_ENDIAN
    // 直接读取 — 零开销
    #define READ_UINT32(ptr) (*((uint32_t*)(ptr)))

#elif __BYTE_ORDER == __BIG_ENDIAN
    #if __GNUC__ >= 4.3
        // GCC 内建字节交换
        #define READ_UINT32(ptr) (__builtin_bswap32(*((uint32_t*)(ptr))))
    #else
        // 手动按字节组装 (little-endian 语义)
        #define READ_UINT32(ptr) (ptr[0] | ptr[1]<<8 | ptr[2]<<16 | ptr[3]<<24)
    #endif

#else  // 未知字节序
    // 最安全：逐字节读取
    #define READ_UINT32(ptr) (ptr[0] | ptr[1]<<8 | ptr[2]<<16 | ptr[3]<<24)
#endif
```

### 字节序检测优先级

```
1. 架构宏 (_M_IX86, __i386__)      → LE
2. GCC 宏 (__LITTLE_ENDIAN__=1)     → LE/BE
3. ARM/MIPS 宏 (__ARMEL__/__ARMEB__) → LE/BE
4. 都没有 → 按字节读取 (最安全)
```

### 对齐访问处理

某些 CPU (如早期 ARM) 不支持非对齐 32-bit 读取。PMurHash 区分两种情况：

**支持非对齐访问的 CPU (x86):**
```c
#if defined(UNALIGNED_SAFE)
    // 先消耗 carry 字节使对齐
    DOBYTES(i, h1, c, n, ptr, len);
    // 直接批量处理 32-bit 块
    for (; ptr < end; ptr += 4) {
        uint32_t k1 = READ_UINT32(ptr);
        DOBLOCK(h1, k1);
    }
```

**不支持非对齐访问的 CPU (ARM 早期):**
```c
#else
    // 先消耗字节到字对齐
    DOBYTES(i, h1, c, n, ptr, len);
    // 根据 carry 中剩余字节数分 4 种情况处理
    switch(n) {
    case 0: // 无 carry, 正常读取
    case 1: // carry 有 1 字节, 需要跨字拼接
    case 2: // carry 有 2 字节
    case 3: // carry 有 3 字节
    }
```

每个 case 使用移位拼接:
```
case 1: k1 = c>>24 | READ_UINT32(ptr)<<8    // 1 old + 3 new
case 2: k1 = c>>16 | READ_UINT32(ptr)<<16   // 2 old + 2 new  
case 3: k1 = c>>8  | READ_UINT32(ptr)<<24   // 3 old + 1 new
```

### ROTL32 实现

```c
#if defined(_MSC_VER)
    #define ROTL32(x,r) _rotl(x,r)        // MSVC intrinsic
#else
    // GCC 识别此模式并生成 ROL 指令
    #define ROTL32(x,r) (((uint32_t)x << r) | ((uint32_t)x >> (32 - r)))
#endif
```

---

## DOBYTES 宏 — 逐字节处理

```c
#define DOBYTES(cnt, h1, c, n, ptr, len) do { \
    int _i = cnt;                              \
    while (_i--) {                             \
        c = c >> 8 | *ptr++ << 24;  // 字节进入高位     \
        n++; len--;                            \
        if (n == 4) {               // 凑满 4 字节     \
            DOBLOCK(h1, c);         // 执行块处理      \
            n = 0;                             \
        }                                      \
    }                                          \
} while(0)
```

**可视化 carry 累积过程:**
```
初始: c=[--------]  n=0

第 1 字节 (0xAA):  c=[AA------]  n=1
第 2 字节 (0xBB):  c=[BBAA----]  n=2
第 3 字节 (0xCC):  c=[CCBBAA--]  n=3
第 4 字节 (0xDD):  c=[DDCCBBAA]  n=4 → DOBLOCK(h1, c), n=0
```

注意：carry 中字节以 stream order 存储（先到的字节在低位），这与 little-endian `READ_UINT32` 的语义一致。

---

## Carry 编码

```c
// 保存 carry (Process 函数末尾)
*pcarry = (c & ~0xff) | n;  // 低 2 位存计数, 高位存字节

// 恢复 carry (Process 函数开头)
int n = c & 3;              // 提取计数

// 终结化时提取有效字节 (Result 函数)
k1 = carry >> (4-n)*8;     // 右移掉无效位
```

**位布局示例 (carry 中有 2 字节 0xBB, 0xAA):**
```
carry = 0xBBAA0002
         ^^^^^^^^
         ||||||++--- n=2 (2 字节有效)
         ||||++---- 无意义 (被 ~0xff 清零)
         ||++------ 第 1 字节 = 0xAA
         ++-------- 第 2 字节 = 0xBB
```

---

## 完整处理流程

```
PMurHash32_Process(ph1, pcarry, key, len):
│
├── 1. 读取状态: h1 = *ph1, c = *pcarry, n = c & 3
│
├── 2. 消耗 carry 到对齐:
│      DOBYTES((4-n)&3, ...)  // 补齐到 4 字节边界
│
├── 3. 批量处理 32-bit 块 (主循环):
│      for ptr → end (步长 4):
│          k1 = READ_UINT32(ptr)
│          DOBLOCK(h1, k1)
│
├── 4. 处理剩余字节 (0-3 bytes):
│      DOBYTES(remaining, h1, c, n, ptr, len)
│
└── 5. 保存状态: *ph1 = h1, *pcarry = (c & ~0xff) | n


PMurHash32_Result(h, carry, total_length):
│
├── 1. 处理尾部 carry:
│      if n > 0:
│          k1 = carry >> (4-n)*8
│          k1 *= C1; ROTL32(15); k1 *= C2
│          h ^= k1
│
├── 2. h ^= total_length
│
└── 3. fmix32:
       h ^= h>>16; h *= 0x85ebca6b
       h ^= h>>13; h *= 0xc2b2ae35
       h ^= h>>16
       return h
```

---

## 在 AppArmor 中的集成

### Features Hash 计算

```c
// features.c:236
static int init_features_hash(aa_features *features)
{
    const char *string = features->string;  // 内核 features 完整字符串
    uint32_t seed = 5381;                   // 种子值 (与 djb2 hash 相同)
    uint32_t hash = seed, carry = 0;
    size_t len = strlen(string);

    PMurHash32_Process(&hash, &carry, string, len);
    hash = PMurHash32_Result(hash, carry, len);

    // 输出 8 位十六进制字符串
    snprintf(features->hash, HASH_SIZE, "%08" PRIx32, hash);
    return 0;
}
```

**Features 字符串示例:**
```
caps {mask {audit_read chown ... }} domain {version {1.2} ...} ...
```

典型长度 ~1-2KB，MurmurHash3 在此长度下约 2-5 微秒。

### 缓存目录命名

```
/var/cache/apparmor/
└── a3f7c2b1/          ← features hash (8 hex chars)
    ├── usr.sbin.cupsd  ← 编译后的 profile 缓存
    ├── usr.bin.firefox
    └── ...
```

内核升级 → features 改变 → hash 改变 → 新目录 → 缓存 miss → 重新编译。

---

## 算法复杂度与性能

| 维度 | 值 |
|------|-----|
| 时间复杂度 | O(n), n = 输入长度 |
| 空间复杂度 | O(1) — 只需 h1 + carry (2×uint32_t) |
| 吞吐量 (x86) | ~3-4 bytes/cycle |
| 延迟 | ~12 cycles/block (单次 DOBLOCK) |
| 最少指令 | 10 ops/block (4 mul + 2 rot + 2 xor + 1 add + 1 shift) |

### 与其他哈希的对比

| 算法 | 输出位 | 速度 (小数据) | 碰撞质量 | 用途 |
|------|--------|--------------|-----------|------|
| djb2 | 32 | ★★★★★ | ★★ | 简单hash表 |
| **MurmurHash3** | **32** | **★★★★** | **★★★★★** | **通用非加密hash** |
| FNV-1a | 32/64 | ★★★★ | ★★★ | 简单hash表 |
| CRC32 | 32 | ★★★ | ★★★ | 错误检测 |
| SHA-256 | 256 | ★★ | ★★★★★ | 加密安全 |

MurmurHash3 在非加密场景下是**速度与质量的最佳平衡点**。

---

## 类型系统与可移植性

### MH_UINT32 类型推导

由于 `uint32_t` 可能与系统头文件冲突，PMurHash 自行推导 32-bit 类型：

```c
// 优先级:
1. MSVC       → unsigned long
2. C99 stdint → uint32_t
3. limits.h   → USHRT_MAX/UINT_MAX/ULONG_MAX 匹配 0xFFFFFFFF 的那个
4. 都失败     → #error
```

### 平台兼容列表

| 平台 | 字节序 | 对齐安全 | READ_UINT32 策略 |
|------|--------|----------|------------------|
| x86/x86-64 | LE | ✓ | 直接解引用 |
| ARM (LE) | LE | 依赖版本 | bswap 或逐字节 |
| ARM (BE) | BE | 依赖版本 | __builtin_bswap32 |
| MIPS (LE) | LE | ✗ | 逐字节 |
| MIPS (BE) | BE | ✗ | bswap 或逐字节 |
| 未知 | ? | ✓(假设) | 逐字节 |

---

## 源文件索引

| 文件 | 行数 | 职责 |
|------|------|------|
| `src/PMurHash.h` | 65 | 类型推导 (MH_UINT32), API 声明 |
| `src/PMurHash.c` | 318 | 完整实现: Process + Result + 一次性 + 测试接口 |
| `src/features.c:236-257` | — | 调用处: init_features_hash() |

---

## 设计亮点总结

1. **渐进式 API** — 状态仅需 2 个 uint32_t (h1 + carry)，支持任意分段输入
2. **Carry 编码技巧** — 低 2 位存计数，高 30 位存字节，一个变量搞定
3. **编译期分支** — 字节序/对齐检测全部在预处理期完成，无运行时开销
4. **对齐特化** — 非对齐 CPU 通过 4-way switch 避免逐字节处理
5. **fmix32 雪崩** — 两轮 shift-multiply-xor 确保完全雪崩（avalanche）
6. **零依赖** — 纯 ANSI C，不依赖任何外部库或平台 API
