# 520ApkHook 3.1.0（Ironclad）

> 3.1 是一次**真机联调收口**：把 3.0 里「测试全绿但真机不一定成立」的地方逐条钉死。
> 命令行与 3.0 完全兼容，默认行为不变（不写新参数就是老行为）。

## 修复了什么

- 壳里 **12 处条件判断写反**（`libs/ShellDexDir/src/**`）：隐藏 API 阶梯永远走 `off`、
  `addDexFiles` 永远空表、`HiddenApi.find` 反射拿错方法、`loadHostClass` 在 loader 为 null 时
  反走 bootstrap、`attachDelegate` 的父类方法与目标类不对 —— 真机上表现为「闪退
  `ClassNotFoundException`」或「静默不加载」，日志里看不出原因。
- **模式 1/3 默认不再加密宿主 dex**：Android 10+ 隐藏 API 全量 deny，把宿主 dex 藏进 `assets/`
  必然加载失败；需要静态分析防护时显式 `--encrypt-dex`（仅 Android 9 及以下可靠）。
- **`getDir()/getFilesDir()` 在 `attachBaseContext` 阶段返回 null** 导致磁盘加载器静默跳过、
  却照样打「payload started」的假成功；改为从 `ApplicationInfo.dataDir` 派生并 `mkdirs()`。
- **保活**：`PendingIntent` 的 mutability 判断反了（Android 12+ 抛 `IllegalArgumentException`）；
  `go()` 重复执行导致每次启动两条 `foreground ok`。
- **`install.py --check`** 在 CI / 管道下打印中文会 `UnicodeEncodeError` 中断体检。
- **CI** 固定到 `ubuntu-22.04` / `windows-2022`（`ubuntu-latest` 升到 26.04 后没有 Python 3.9 构建）。

## 增加了什么

- **`.apks` / XAPK 宿主直接能吃**：先合并 `base` 与匹配的 `split_config.*` 再注入。
- **`--split abi` 对整包宿主不再伪造 split**：按 `lib/<abi>/` 产出互相独立的变体 APK，
  各自签名、普通 `adb install` 就能装；没有 so 时明确写 `reason=no-native-libs`。
- `report.json → splits` 增加变体清单、ABI、安装脚本；`--json` 摘要同步。

## 验证情况

| 项 | 结果 |
|---|---|
| `tests/test_e2e.py` | 53 组全 PASS（发布包解压后原样再跑一遍同样 PASS） |
| Xiaomi 23049PCD8G（Android 15） | `-m 1/2/3/5/6`、`--keepalive full`、`--stealth`、`--sig-bypass` 全通 |
| OPPO PEQM00（Android 13） | 同上全通 |
| `.apks` 合并产物 / `--split abi` 变体 | Android 15 实机安装并启动成功 |

判据不是「装上了没闪退」，而是 `tools/fake_handler.py` 收到 `#N connection` 且 logcat 出现 `STAGE_ALIVE`。

## 已知限制

- 没有 Android 5~9 / 16 / 17 实机；只验证到 13 与 15。
- 用的是自建 stub stage + 假 handler 验链路，未接真实 Metasploit。
- `--keepalive full` 的 `:watch` 复活速度、JobScheduler 15 分钟周期未做长跑观测。
- `--encrypt-dex` 在 Android 10+ 明确不可靠（文档已注明）。
