# 520ApkHook 3.2.0（Skyline）

这一版只做两件事：把「Android 17 上到底行不行」验清楚，然后把验证过程中暴露的壳侧问题修掉。

## 修复了什么

- **Android 17（SDK 37 / targetSdk 36）attach 阶段读不到 meta-data**
  `attachBaseContext` 里 `ApplicationInfo.metaData` 是空 `Bundle`，`Context.getApplicationInfo()` 和
  `PackageManager.getApplicationInfo(pkg, GET_META_DATA)` 两条路都一样。壳因此退回默认
  `hiddenapi=auto`，每个**明文**构建（3.x 默认）都白跑一遍隐藏 API 阶梯，Android 17 上必然打印
  `Accessing hidden method ... VMRuntime;->setHiddenApiExemptions ... denied`。
  - `ShellConfig.load` 改成 `Context.getApplicationInfo()` → `PackageManager` 两级回退，读不到时明确打日志；
  - `installDex` 增加前置判断：`assets/<assets>/dex/` 为空就直接返回，隐藏 API / legacy / inmemory
    三条阶梯一步不跑。明文包启动路径更短、日志干净。
- **`--doctor` 误报崩溃**：把 ART 的隐藏 API 拒绝行当成崩溃证据，Android 17 上做体检总是 rc=2。
  现在这类只算「提示（未导致崩溃）」，只有真正的 `FATAL EXCEPTION` 才算崩溃 —— Android 17 上体检恢复 rc=0。
- **明文构建的元数据**：`apkhook_hiddenapi` 写 `off`，壳不再申请自己用不到的豁免。

## 增加了什么

- **Android 17 真机全矩阵**（M098FE / SDK 37）：`-m 1`、`-m 2`、`-m 3`、`-m 5`、`-m 6` 磁盘、
  `-m 6` 内存、`-m 6 --keepalive full`、`-m 6 --stealth`、`-m 6 --sig-bypass` 九项全绿 ——
  判据是 handler 收到 `#N connection` 且 logcat 出现 `STAGE_ALIVE`，不是「装上没闪退」。
- `.apks` 宿主输入在 Android 17 上复测通过。
- `Readme` / `Readme.en` / `--mode-help` / CLI epilog 统一改成 Android 5.0 ~ 17（API 21 ~ 37）。

## 验证情况

| 项目 | 结果 |
|---|---|
| `tests/test_e2e.py` | 53 组全 PASS |
| Xiaomi 23049PCD8G（Android 15 / SDK 35） | 9 项模式矩阵全绿 |
| OPPO PEQM00（Android 13 / SDK 33） | m1/m2/m3/m5/m6 系列全绿 |
| M098FE（Android 17 / SDK 37） | 9 项模式矩阵全绿 + `.apks` 宿主 |
| `--doctor`（Android 17） | rc=0，`install=OK launch=OK alive=YES` |

## 已知限制

- 真机只覆盖 Android 13 / 15 / 17；Android 5.0 ~ 9 的隐藏 API 阶梯（direct）没有对应设备实测。
- `--encrypt-dex`（模式 1/3 加密宿主 dex）只在 Android 9 及以下可靠；Android 17 上隐藏 API 全量 deny，
  加密宿主无法注入，这是平台限制而不是本版回归。也正因为 `attach` 阶段拿不到 meta-data，
  `--encrypt-dex` + `--stealth` 的组合在 Android 16+ 不保证生效。
- msf 侧仍用自建 stub stage 验证链路，没有接真 msf handler 做过完整会话。
