# 复杂策略 DFA 分析：Firefox Profile

## 概述

本文档分析 `/etc/apparmor.d/usr.bin.firefox` 策略文件的 DFA 编译特性，
这是一个中大型真实策略 (344 行 + 20 includes = 2174 文件规则)，编译后产生 **475 KB** 的二进制策略。

对比参考：

| Profile | 源行数 | 规则数 | DFA 状态 | 最小化后 | 二进制 | 编译时间 |
|---------|--------|--------|----------|----------|--------|---------|
| demo_app | 30 | ~15 | 1,178 | 1,178 | 28 KB | <0.1s |
| **Firefox** | **344+includes** | **2,174** | **33,164** | **18,437** | **475 KB** | **2.0s** |
| Evince | ~500+includes | ~3000+ | 49,513 | 25,660 | 983 KB | 10.1s |

---

## 1. Profile 结构

Firefox 策略包含 **5 个 profile** (1 主 + 4 子 hat):

```
firefox                          ← 主 profile
├── firefox//browser_java        ← Java 浏览器插件子 profile  
├── firefox//browser_openjdk     ← OpenJDK 插件子 profile
├── firefox//lsb_release         ← lsb_release 工具子 profile
└── firefox//sanitized_helper    ← 安全辅助进程子 profile
```

每个 profile 编译为 2-3 个独立 DFA:
- **xmatch DFA**: 仅主 profile 有 (名称优先级匹配)
- **file DFA**: 文件路径权限规则
- **policy DFA**: 非文件规则 (dbus, network, signal, capability 等)

总计 **11 个 DFA**。

---

## 2. DFA 编译详细统计

### 2.1 各 DFA 状态数与最小化效果

| DFA | Profile/Type | 构建 | 最小化 | 移除 | 减少% |
|-----|-------------|------|--------|------|-------|
| 0 | firefox/xmatch | 32 | 32 | 0 | 0.0% |
| 1 | firefox/file | 9,177 | 5,004 | 4,173 | **45.5%** |
| 2 | firefox/policy | 5,980 | 4,178 | 1,802 | 30.1% |
| 3 | browser_java/file | 5,536 | 3,016 | 2,520 | **45.5%** |
| 4 | browser_java/policy | 683 | 634 | 49 | 7.2% |
| 5 | browser_openjdk/file | 5,456 | 3,024 | 2,432 | 44.6% |
| 6 | browser_openjdk/policy | 701 | 649 | 52 | 7.4% |
| 7 | lsb_release/file | 1,977 | 996 | 981 | 49.6% |
| 8 | lsb_release/policy | 150 | 120 | 30 | 20.0% |
| 9 | sanitized_helper/file | 2,978 | 465 | 2,513 | **84.4%** |
| 10 | sanitized_helper/policy | 494 | 319 | 175 | 35.4% |
| **Total** | | **33,164** | **18,437** | **14,727** | **44.4%** |

### 2.2 关键发现

**1) DFA 最小化在复杂策略中至关重要**

与 demo_app (0% 减少) 形成鲜明对比：
- Firefox file DFA: 45.5% 减少 (9177 → 5004)
- sanitized_helper file: **84.4% 减少** (2978 → 465)

**原因**: 大量 abstractions (#include) 引入的规则具有大量共享路径前缀和相同权限，
产生等价状态。例如 `/dev/audio*`, `/dev/dsp*`, `/dev/midi*` 等具有相同权限 (0x3800e) 的规则，
它们的后缀匹配状态可以合并。

**2) 策略 DFA 最小化效果较弱**

policy DFA (dbus/signal 等) 仅 7-35% 减少：
- 非文件规则使用 OOB 字符分隔，路径较短
- 每条规则有独特的条件组合 (bus=session peer=... 等)
- 较少产生可合并的等价状态

**3) xmatch DFA 无法最小化**

xmatch 仅匹配 profile 名称字符串，本身就是最优的字典树形态。

### 2.3 CHFA 压缩效率

| DFA | 状态数 | next/check 条目 | 全表大小 | 压缩率 |
|-----|--------|----------------|---------|--------|
| firefox/file | 5,004 | 17,700 | 2,562,048 | **96.1%** |
| firefox/policy | 4,178 | 7,643 | 2,139,136 | 97.4% |
| browser_java/file | 3,016 | 9,057 | 1,544,192 | 96.5% |
| sanitized_helper/file | 465 | 2,153 | 238,080 | 95.2% |
| **Overall** | | **53,227** | **9,439,744** | **99.4%** |

如果不做 CHFA 压缩，完整转移表需 **9.4 MB**！压缩后仅 53K 条目。
这解释了为什么 chfa.cc 中的排序策略如此重要（大状态优先填充 → 小状态利用间隙）。

---

## 3. Firefox 文件规则分析

### 3.1 规则来源

Firefox 344 行策略通过 20 个 `#include` 展开为 2174 条文件规则：

```
#include <abstractions/audio>            ← /dev/audio*, /dev/dsp*, /dev/mixer*, ...
#include <abstractions/cups-client>      ← /etc/cups/**, /var/cache/cups/**
#include <abstractions/dbus-strict>      ← dbus 访问
#include <abstractions/gnome>            ← /usr/share/gnome/**, gconf, dconf
#include <abstractions/mesa>             ← /dev/dri/**, nvidia 设备
#include <abstractions/nameservice>      ← /etc/hosts, /etc/nsswitch.conf, ldap
#include <abstractions/openssl>          ← /etc/ssl/**, openssl 配置
#include <abstractions/ubuntu-unity7-*>  ← Unity 桌面集成路径
...
```

### 3.2 规则转换示例

```
源规则 (glob)                          →  编译后 (regex)
─────────────────────────────────────────────────────────────────────
/usr/lib/firefox/firefox{,*[^s][^h]}   → /usr/lib/firefox/firefox([]|([^\x0/])*[^s][^h])
/dev/nvidia[0-9]*                      → /dev/nvidia[0123456789]([^\x0/])*
/**/                                   → /[^\x0/]([^\x0])*/
/dev/dri/**                            → /dev/dri/[^\x0/]([^\x0])*
/proc/[0-9]*/net/arp                   → /proc/[0123456789]([^\x0/])*/net/arp
```

注意 `[0-9]` 在 AppArmor 内部展开为完整字符列表 `[0123456789]`（逐字符），
这是因为 DFA 需要在 char 粒度构建转移边。

### 3.3 DFA 状态的路径分析

从部分 DFA 图 (`firefox_file_partial.png`) 可以观察到:

```
State {1} (start)
  └─ '/' → State {2} (accept: 0x10004 = getattr+read for "/")
       ├─ 'b' → {5} → 'i' → {21}  ...  (/bin/*)
       ├─ '.' → {4} → 's' → {20}  ...  (/.suspended)
       ├─ 'h' → {7} → 't' → {24}  ...  (/home/*)
       ├─ 'e' → {6} → 'e' → {23}  ...  (/etc/*)
       ├─ 'd' → ...                     (/dev/*)
       ├─ 'p' → {13}                    (/proc/*)
       ├─ 'l' → {9}                     (/lib/*)
       ├─ 't' → {16}                    (/tmp/*)
       ├─ 'v' → ...                     (/var/*)
       ├─ 'r' → {18}                    (/run/*)
       ├─ 'm' → ...                     (/media/*, /mnt/*)
       ├─ 'u' → {14}                    (/usr/*)
       ├─ 'n' → {10}                    (/net/*)
       ├─ 'o' → {17}                    (/opt/*, /org/*)
       ├─ 's' → {11}                    (/sys/*, /snap/*, /sbin/*)
       └─ [^0x0] → {3} → '/' → {19}    (/anychar/** wildcard)
```

State {2} 本身是 accept (权限 0x10004 = read) 对应规则 `/ r`。
State {19} (accept: 0x10004) 是 `/**/` 规则产生的通配接受状态。

---

## 4. 为什么 sanitized_helper 最小化效果最好 (84.4%)

`sanitized_helper` 是一个通用的安全辅助进程 hat，它继承了大量 abstraction 规则但自身几乎没有独特路径。
这意味着:

1. 大量规则来自同一 abstraction (如 `<abstractions/base>`)
2. 这些规则有相同的权限掩码 (如 `0x10004` = read)  
3. 它们的路径后缀结构相似 (如 `/lib/x86_64-linux-gnu/lib*.so*`)
4. Subset construction 创建的这些后缀状态，在最小化时被识别为等价并合并

**对应源码**: `hfa.cc:731-914` `DFA::minimize()`:
```
初始分区: 按权限集分组
  → 权限相同的接受状态归入同一分区
  → 大量 "read-only" 状态成为一个巨大分区
  → 迭代细分时，如果这些状态的转移目标也等价，它们就保持合并
```

---

## 5. 性能分析

### 5.1 编译时间分解

| 操作 | Firefox | Evince |
|------|---------|--------|
| 多线程 (默认) | 2.0s | 10.1s |
| 单线程 (-j1) | 2.6s | - |
| user time | 0.83s | 3.95s |
| 并行加速比 | 1.3x | ~2.5x (估算) |

Firefox 5 个 profile 可以并行编译 (`work_spawn()` in parser_main.c:1628)。
实际 user time (0.83s) 说明 CPU 密集计算约 0.8 秒，其余是进程管理开销。

### 5.2 算法复杂度实测

| 算法 | 理论复杂度 | Firefox 实测 |
|------|-----------|-------------|
| Subset construction | O(2^n) worst | 9177 states from ~2174 rules ≈ 4x |
| Minimization | O(n·k·log n) | 9177 → 5004 in ~0.2s |
| CHFA packing | O(n²) worst | 5004 states, 17700 entries |

关键: 实际 DFA 状态数远小于理论最坏 2^n，因为真实策略的正则模式具有大量共享前缀结构。

### 5.3 内存占用

```
Firefox file DFA:
  - 构建阶段: ~9177 states × (state + transitions) ≈ 数 MB
  - 最小化后: 5004 states
  - CHFA 输出: 17700 entries × 8 bytes ≈ 138 KB (in binary)
  - 最终 file DFA blob size ≈ ~200 KB (含 accept tables + headers)
```

---

## 6. 与 demo_app 的对比

| 特征 | demo_app | Firefox | 倍数 |
|------|----------|---------|------|
| 源行数 | 30 | 344 | 11x |
| 展开后规则数 | ~15 | 2,174 | **145x** |
| DFA 数量 | 6 (2 profiles) | 11 (5 profiles) | 1.8x |
| 最大 file DFA | 1,178 | 9,177 | **7.8x** |
| 最小化效果 | 0% | 44.4% | ∞ |
| 压缩率 | 97% | 99.4% | - |
| 二进制大小 | 28 KB | 475 KB | **17x** |
| 编译时间 | <0.1s | 2.0s | 20x |

**关键差异**: 
- demo_app 规则路径几乎无交叉，DFA 本就最优 → 最小化无效
- Firefox 大量 abstraction 引入重叠规则 → 最小化删除 44% 状态
- 越复杂的策略，CHFA 压缩越有效 (97% → 99.4%)

---

## 7. 图片索引

| 文件 | 说明 |
|------|------|
| `graphs/firefox_xmatch.png` | Firefox 主 profile xmatch DFA (32 nodes) |
| `graphs/firefox_file_partial.{png,svg}` | Firefox file DFA 前 24 个状态 |
| `graphs/firefox_lsb_release_file_sfdp.svg` | lsb_release file DFA (sfdp 布局, 3861 nodes) |
| `graphs/demo_file_dfa_full.svg` | demo_app file DFA (完整, 对比用) |

**查看大图**: 使用 SVG 查看器 (浏览器) 缩放查看。

---

## 8. 生成命令

```bash
cd parser/

# 复制策略避免 disable 检查
cp /etc/apparmor.d/usr.bin.firefox /tmp/firefox.profile

# DFA 统计
./apparmor_parser -QT -D dfa-stats -D compress-stats --quiet \
  -I /etc/apparmor.d /tmp/firefox.profile 2>&1

# 规则展开
./apparmor_parser -QT -D rule-exprs --quiet \
  -I /etc/apparmor.d /tmp/firefox.profile 2>&1

# DFA 图 (DOT 格式, 注意输出到 stderr)
./apparmor_parser -QT -D dfa-graph --quiet \
  -I /etc/apparmor.d /tmp/firefox.profile 2> firefox_all.dot

# 计时
time ./apparmor_parser -QT --quiet -S \
  -I /etc/apparmor.d /tmp/firefox.profile > /dev/null
```

---

## 9. 对 DFA 算法源码的验证

通过 Firefox 策略编译，验证了源码文档中的以下结论：

| 文档断言 | 验证结果 |
|---------|---------|
| subset construction 通常不产生 2^n 状态 | ✅ 2174 rules → 9177 states (4x, 远非指数) |
| minimize 用 partition refinement | ✅ 45% reduction，init partitions 266 (accept 265) |
| CHFA next/check 压缩 >95% | ✅ 实测 96-97% per DFA, overall 99.4% |
| 每 profile 3 个 DFA | ✅ 5 profiles × (xmatch + file + policy) = 11 (xmatch 仅主) |
| fork-per-profile 并行 | ✅ 多线程 2.0s vs 单线程 2.6s (30% 加速) |
| otherwise 边减少图稀疏度 | ✅ 平均 3.5 transitions/state (非 256) |
