# 更新日志

本项目按「2.0 一次性重写」发布：中间迭代过的版本号（2.1、2.2.x 等）已合并，不再单独列出。
3.1.0 起版本号与 tag 一一对应，发布说明只保留「修复了什么 / 增加了什么」。

---

## 3.2.0 —— Android 17 真机收口（Skyline）

### 修复

- Android 17（SDK 37 / targetSdk 36）的 `attachBaseContext` 阶段 `ApplicationInfo.metaData` 恒为空 Bundle，壳退回默认 `hiddenapi=auto`，导致明文构建也去申请隐藏 API 豁免，必然触发 `Accessing hidden method ... denied`；现在 `installDex` 先看 `assets/<assets>/dex/` 有没有东西，没有就直接返回，三条注入阶梯全部跳过；
- `ShellConfig.load` 改为 `Context.getApplicationInfo()` → `PackageManager.getApplicationInfo(pkg, 0x80)` 两级回退，读不到时打印明确原因；
- `--doctor` 将 ART 隐藏 API 拒绝归为提示项，只有真正 `FATAL EXCEPTION` 才算崩溃（Android 17 上 `--doctor` 由 rc=2 变 rc=0）；
- 明文构建的 `apkhook_hiddenapi` 元数据写 `off`，日志与启动路径更干净。

### 新增

- Android 17 真机（M098FE）全矩阵：m1 / m2 / m3 / m5 / m6 磁盘 / m6 内存 / `--keepalive full` / `--stealth` / `--sig-bypass` 九项全绿；`.apks` 宿主在 Android 17 上复测通过；
- `Readme` / `Readme.en` / 模式帮助 / CLI epilog 全面改为 Android 5.0 ~ 17（API 21 ~ 37）。

## 3.1.0 —— 真机联调收口（Ironclad）

### 修复

- **壳里 12 处判断反转**（`libs/ShellDexDir/src/com/sakuqi/steady/*.smali`）：
  `installDex` 的隐藏 API 阶梯判断反了，`auto` 永远走进 `off` 分支；`ClassLoaderUtils.addDexFiles` 的
  `if-lt` 写反导致表永远为空（壳打 `nothing to load` 却不报错）；`HiddenApi.find` 的 `if-nez` 写反，
  反射拿到的是第一个**不匹配**的方法（真机报 `IllegalArgumentException: argument 1 has type String, got String[]`）；
  `loadHostClass` 在 loader 为 null 时反而走 bootstrap loader；`attachDelegate` 的 base 判断与
  `getDeclaredMethod` 的目标类（`Application` → `ContextWrapper`）都不对。
- **模式 1/3 默认不再加密宿主 dex**：Android 10+ 隐藏 API 全量 deny，`DexPathList`/`LoadedApk` 注入必然失败，
  表现为 `ClassNotFoundException: androidx.core.content.FileProvider`。默认改为明文 `classesN.dex` 交给 ART；
  静态防护要显式 `--encrypt-dex`（仅 Android 9 及以下可靠）。
- **`getDir("SteadyDir", 0)` / `getFilesDir()` 在 `attachBaseContext` 阶段可能返回 null**：
  改为 `getApplicationInfo().dataDir` 派生 + `mkdirs()`，磁盘加载器同样处理（原来 null 时静默 `goto :skip`
  还打出「payload started」，属于假成功）。
- **保活**：`PendingIntent` 的 mutability 比较写反（SDK≥23 落到 `0x08000000`），Android 12+ 直接
  `IllegalArgumentException`；`go()` 被 `onCreate`/`onStartCommand` 各调一次，日志出现两条 `foreground ok`。
- **`install.py --check` 在 CI / 管道下打印中文**会 `UnicodeEncodeError` 打断体检（改为强制 UTF-8 输出）。
- **CI**：`ubuntu-latest` 升到 26.04 后没有 Python 3.9 构建，runner 固定为 `ubuntu-22.04` / `windows-2022`；
  源码包不再尝试打包不存在的 `BUILD` 文件。

### 新增

- **`.apks` / XAPK 宿主输入**：`utils/Splits.py` 的 `Prepare` 把 `base` 与匹配的 `split_config.*` 按文件级
  覆盖合并成一个可处理目录，之后照常注入；`detect` 出的形态记在 `report.json → splits.kind`。
- **`--split abi` 对整包宿主不再伪造 split**：改为按 `lib/<abi>/` 产出**互相独立**的变体 APK
  （`utils/AbiSplit.py`，各自签名，普通 `adb install` 即可装）；宿主没有 so 时明确写
  `splits.reason=no-native-libs`，不再静默假成功。
- `report.json → splits` 新增变体清单、ABI 列表、安装脚本路径；`--json` 摘要同步带上。

### 真机与自测

- 两台真机逐模式验证：Xiaomi 23049PCD8G（Android 15 / SDK 35）、OPPO PEQM00（Android 13 / SDK 33），
  `-m 1/2/3/5/6`（含内存与磁盘加载）、`--keepalive full`、`--stealth`、`--sig-bypass` 全部打通
  （判据是 handler 收到 `#N connection` + logcat `STAGE_ALIVE`，不是「装上了没闪退」）。
- `.apks` 宿主合并产物、`--split abi` 变体在 Android 15 上实机安装并启动成功。
- `tests/test_e2e.py` 53 组全 PASS，且用发布出来的源码包解压后原样再跑一遍仍然全 PASS。

## 3.0.0 —— 让 2.0 的能力在 Android 10~16 上真的成立

### 一句话

2.0 把「装得上、打得开、连得上」修通了，但它的地基是**一条**隐藏 API 路径和**一张**内置证书；
3.0 把这些单点变成可降级的阶梯，并补上签名校验绕过、拆分包、保活全家桶、隐身、诊断与自动化交付。
**命令行保持完全兼容**：2.x 的参数写过什么，3.0 仍然认什么，产物也仍然一样。

### 运行期：隐藏 API 不再是一条路（Android 10~16）

| 问题（2.x） | 3.0 的处理 |
|---|---|
| 壳只靠 `DexPathList.makePathElements` 反射塞 dex；Android 9 起该方法进灰名单，部分机型直接 `NoSuchMethodException` | 改成四级阶梯，逐级降级且全程不抛：`direct`（API<29 `VMRuntime.setHiddenApiExemptions(["L"])`）→ `unsafe`（API 29~34，`getDeclaredMethods()` 枚举 + 按名与参数个数匹配 + `setAccessible` 兜底 + `invoke` 直调）→ `inmemory`（API≥26，`ByteBuffer.allocateDirect` + `InMemoryDexClassLoader`）→ **落地兜底**（任何版本：解密到 `filesDir/apkhook/host_<pid>/`，`DexClassLoader` + `Class.forName(name, true, hostLoader)`） |
| 哪一级失败只能看崩溃栈 | 每级结果写 logcat（tag `steady`）与 `filesDir/apkhook_stage.log`，`--log` 里也能看到 `隐藏 API 阶梯: a -> b -> c` |
| 用户不知道模式 1/3 在 Android 10+ 依赖什么 | `--hiddenapi auto\|direct\|unsafe\|inmemory\|off`；`off` 且模式 1/3 时**直接拒跑**并提示改用 `-m 6`，不再生成一个注定加载失败的包 |

### 签名校验：从「只看不改」到「扫 + 改」

| 问题（2.x） | 3.0 的处理 |
|---|---|
| 只验证自己签出来的包合法，不管宿主 App 自己有没有校验签名；重签后宿主一启动就自杀 | `utils/SigScan.py` 静态扫宿主 dex：`PackageInfo.signatures`、`getPackageInfo(..., GET_SIGNATURES)`、`MessageDigest` + SHA/MD5、证书字节常量；结果进 `report.json → sigscan`（`sites`/`expected_digests`） |
| 没有运行时改写 | `utils/SigHook.py` 生成改写类：钩 `PackageInfo.signatures` 与 `MessageDigest.digest`，用**新证书**的指纹替换原值；`--sig-bypass` 开启 |
| 改写点放错地方就白干 | 自动生成入口类，把改写调用放在 `super.onCreate()` **之前**（`apkhook/features/appentry.py`），并在报告里记 `entry.pre_calls` |

### 拆分包：从「只认单 apk」到「.apks / XAPK / AAB 也能吃」

| 问题（2.x） | 3.0 的处理 |
|---|---|
| 用户从商店拖下来的是 `.apks`/XAPK，里面是 base + `config.arm64_v8a`/`config.xxhdpi` 一堆块，2.x 直接当坏包 | `utils/Splits.py`：`Detect` 认出形态，`Prepare` 把 base 与匹配的 config 块按文件级覆盖合并成可处理的单目录（`resources.arsc` 只在 base 缺失时取 split 的） |
| 产物太大，或想按机型发 | `--split abi\|density`：从成品反拆出 `base.apk` + `split_config.*.apk` + `install.sh/install.bat`（`adb install-multiple -r -t`）；自检不过自动回退成单包并标 `split_supported=false` |
| 宿主就是一个整包（没有 `split_config`），`--split` 只能吐个假的「split」 | `utils/AbiSplit.py`：按 `lib/<abi>/` 剔掉别的架构，生成 `xxx_arm64_v8a.apk` / `xxx_x86_64.apk` 等**自洽变体**（每个都是完整 APK，分别用同一证书签名，普通 `adb install` 即可）；`report.json → splits.kind = abi-variants` |
| `.apks` 只是被识别，主流程仍按单 APK 解包 → 报「没有 AndroidManifest.xml」 | `Prepare` 里接上 `Splits.Prepare`：`.apks`/XAPK 先合并成目录再注入，输出仍是**一个**通用 APK（要再拆就加 `--split`） |

### 低版本与模式 6：不再退回明文

| 问题（2.x） | 3.0 的处理 |
|---|---|
| `minSdk < 26` 时 `InMemoryDexClassLoader` 不存在，2.x 干脆把 payload 解密回明文落盘 | 新增 `strategy='disk'`：payload 仍加密进 `assets/<assets>/payload.bin`，运行时解密到 `filesDir/payload.dex`，再 `DexClassLoader` 加载；文件长度一致即复用，不重复解密 |
| 用户不知道降级了 | `report.json → inject.loader_strategy` 写 `memory`/`disk`，CLI 打印「已自动降级为磁盘 dex 加载（payload 仍保持加密）」；`--strict-compat` 则改为**拒跑**而不是静默降级 |

### 证书：从「一张内置 520.keystore」到「按构建生成」

| 问题（2.x） | 3.0 的处理 |
|---|---|
| 所有人共用一个 keystore + 固定口令 `520ApkHook`，等于给检测方一个稳定指纹 | `--cert-profile random`（每次构建随机 DN/口令，`--seed` 可复现）、`play`（RSA4096/9125 天，冒充 Play 签名形状）、`self`（用 `--keystore/--ks-pass/--key-pass` 指定）、`legacy`（默认，行为与 2.x 完全一致） |
| 不签名的包没法装 | `--no-sign` 仍在；随机证书失败自动退回内置证书并记 warning，不会让整条流水线断掉 |

### 保活：从「一个前台服务」到「全家桶」

| 问题（2.x） | 3.0 的处理 |
|---|---|
| 只有 `startForeground`，Android 12+ 被冻结、被系统清掉后不再起来（壳里自己都写着「Android 12~17 会被冻结」） | `--keepalive full`：前台服务（`foregroundServiceType=dataSync`）+ 看门狗（`android:process=":watch"`）+ `JobScheduler`（15 分钟，`BIND_JOB_SERVICE`）+ `AlarmManager`（`setExactAndAllowWhileIdle`）+ 开机广播（`BOOT_COMPLETED`/`MY_PACKAGE_REPLACED`/`QUICKBOOT_POWERON`） |
| 清单里声明了 `RECEIVE_BOOT_COMPLETED` 却没有 receiver | 现在真有 receiver 了，而且组件由 `utils/ComponentTools.py` 统一追加（同名幂等），不再受 `ManifestTools.Patch` 一次只认一个 service 的限制 |
| 关不掉 | `--keepalive service\|full\|none`，默认 `service`（=2.x 行为） |

### 隐身：`--stealth`

- 入口类、assets 子目录、日志文件名、logcat tag 全部按 seed 随机（`apkhook/features/stealth.py`），清单里不再出现 `com.sakuqi.steady.SteadyApplication` 这个稳定指纹；
- 自动去掉 `debuggable`/`allowBackup`/`usesCleartextTraffic`，通知文案改用宿主 App 自己的名字；
- 壳的 JNI 符号一个没动（改名会让 `native decrypt` 直接 `UnsatisfiedLinkError`），随机化的只是外层入口子类。

### 模式 1 / 3：宿主 dex 默认改为明文（`--encrypt-dex` 可开回加密）

| 问题（2.x） | 3.0 的处理 |
|---|---|
| 2.x 默认把宿主 `classes*.dex` 加密进 `assets/`，运行时靠壳把它塞回 `PathClassLoader` 的 `dexElements`；而这条路径依赖的 `DexPathList`/`makePathElements`/`LoadedApk` 从 Android 10 起全是隐藏 API（`setHiddenApiExemptions` 本身也被 deny），注入必然失败，表现为「App 闪退：`ClassNotFoundException: androidx.core.content.FileProvider`」 | 默认改为**明文** `classesN.dex` 交给 ART 自己加载（任何版本都成立），壳只负责换 `Application` 与注入 payload；静态分析防护改由 `--encrypt-dex` 显式开启（仅 Android 9 及以下可靠），`report.json → dex.encrypted` 记录实际形态 |
| 2.0 文档声称「支持到 Android 17」，但没有任何真机证据 | 见下节真机结论（13 / 15 实测） |

### 交付与运维

| 新增 | 说明 |
|---|---|
| `--doctor` | 装包 → 启动 → 抓 logcat → 按 10 条根因表给结论（`utils/Doctor.py`）；无设备时返回 `no-device` 而不是抛异常 |
| `--json` | 最后一行输出机器可读 JSON（mode/features/inject/verify/warnings/errors/exit_code），可直接喂 CI |
| `--batch DIR` | 目录批量处理，产物 `<stem>.520.apk`，汇总 `batch-report.json` |
| `--lhost2/--lport2` | 一次生成两个 handler 段（双人/双端口回连） |
| `--payload-file` | 用自定义 msf stage dex 代替内置 `libs/MsfDexDir/classes.dex`（仍会校验 `com/metasploit/stage` 结构） |
| `--gui` | 可选 PySide6 界面，本质是「把 CLI 参数拼给你看再执行同一条流水线」；没装 PySide6 只提示一句，**纯命令行不受影响** |
| `tools/build_exe.py` | Nuitka 单文件打包（`--include-data-dir=libs=libs`） |
| `docker/Dockerfile` | `python:3.12-slim + JRE17`，挂卷跑 CLI |
| `.github/workflows/ci.yml` | ubuntu/windows × py3.9/3.12 跑 e2e；打 `v*` tag 自动发 Release |
| `Readme.en.md` | 英文说明 |

### 结构

- `main.py` 从 1499 行单文件拆成 `apkhook/`（`cli.py`、`pipeline.py`、`texts.py`、`features/*`、`gui.py`），`main.py` 只剩入口；`Hooker` 的方法链和逻辑逐行搬运，产物 SHA256 与 2.0 逐字节一致（`tests/test_e2e.py` 的 `mode4` 指纹用例守着）。

### 兼容性

- CLI 参数只增不减，默认值都取「=2.x 行为」；`--keepalive service`、`--hiddenapi auto`、`--cert-profile legacy` 时不产生任何新增行为。
- `report.json` 只加字段不改旧字段（`manifest_patch.service`、`keepalive_service` 等仍按 2.x 形状输出）。
- `tests/test_e2e.py` 从 41 组扩到 53 组（新增 3.0 的 stealth / keepalive full / hiddenapi / sig-bypass / 随机证书 / 拆分包 / `--json` / `--doctor` / `--gui` 退化 / GUI 拼参 / 默认明文 dex / 整包按 ABI 出变体）。
- 模式 1/3 的主用例改为显式 `--encrypt-dex`（守住 2.x 的加密布局断言），另加 `v3/plain-dex` 守住 3.0 默认的明文布局。

### 真机实测（3.0）

发布前在两台真机上按矩阵跑通（宿主 = Via 浏览器 `mark.via`，payload = 自建 stage + 假 handler，链路走 `adb reverse`）：

| 机型 | 系统 | m1 | m2 | m3 | m5 | m6 内存 | m6 磁盘 | keepalive full | stealth | sig-bypass |
|---|---|---|---|---|---|---|---|---|---|
| Xiaomi 23049PCD8G | Android 15 / SDK 35 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OPPO PEQM00 | Android 13 / SDK 33 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

- 「✓」= App 正常启动、payload 真的连上 handler（`#N connection`）、stage 在进程内存活（`STAGE_ALIVE`）；m3 的验收锚点是 `bindRealApplication: delegate ok`（该模式不注入 payload）。
- 实测中修掉的壳侧缺陷（都会导致「静默假成功」）：`installDex` 的 `if-nez/if-eqz` 反转导致 `auto` 永远走 off 分支；`ClassLoaderUtils` 的 `if-lt` 写反导致 `addDexFiles` 永远空表；`HiddenApi.find` 的 `if-nez` 写反导致返回错方法；`loadHostClass`/`attachDelegate` 的 null 判断反转；`getDeclaredMethod` 目标类写成 `Application`（应为 `ContextWrapper`）；`getDir("SteadyDir", 0)` 在 `attachBaseContext` 阶段可能返回 null，已加 `dataDir` 兜底。
- payload 侧同类缺陷也修了：磁盘 loader 用 `getFilesDir()`（可为 null）→ 改 `ApplicationInfo.dataDir` + `mkdirs()`；写盘分支缺 `goto :ready` 会掉进「filesDir unavailable」直接跳过后面的 `DexClassLoader`；长度比较写成 `if-eqz` 导致「相等反而重写」、缓存复用分支不可达。

### 已知限制

- 未覆盖：Android 16 / 17（无实机）、`--encrypt-dex` 在 Android 10+ 上的隐藏 API 通过率（该组合默认不启用）、`:watch` 进程被国产 ROM 清理后的实际复活速度、JobScheduler 15 分钟周期的长跑数据。

- `--stealth` 只改外层入口与资源名，不改壳内部类名（JNI 按名绑定）。

---

## 2.0.0 —— 相对最初版本（1.x）的重写

### 一句话

最初版本（1.1）能做到「注入 + 换壳」，但在 Android 11 及以上**装不上**，装上后**打开就闪退**，MSF 会话**连上就断**；
2.0 把这条链路从头到尾修通，并在 Android 13 / 17 真机上逐模式验证（这是 2.0.0 发布时的说法；3.x 复测只用到 Android 13 / 15，见 3.1.0 节）。

### 安装期（装不上 → 能装）

| 问题（1.x） | 2.0 的处理 |
|---|---|
| 所有条目都用 DEFLATE 打包，`resources.arsc` 被压缩 → Android 11+ 直接拒装 | `resources.arsc` 强制 STORE 并 4 字节对齐 |
| `.so` 按 4KB 页对齐 → Android 15+ 16KB 页设备拒装/崩溃 | `ElfAlign` 重排 ELF：所有段 `p_offset` 同步平移、`p_align` 抬到 16KB、section 偏移与 `e_shoff` 一致（`PT_DYNAMIC` 与 `.dynamic` 必须相等，否则 linker 拒载） |
| `targetSdk` 沿用原值，`≤22` 在 Android 14+ 拒装、`<24` 在 Android 15+ 拒装 | 低于 24 自动抬到 24，`--target-sdk` 可显式指定；`targetSdk ≥ 31` 时给带 `intent-filter` 的组件补 `android:exported` |
| 签名用旧 apksigner，只有 v1 | v1/v2/v3 全开（`--no-v1/2/3` 可关） |
| Windows/macOS 解包时**大小写重名条目**互相覆盖（混淆资源名的包有 300+ 组）→ 重打包丢条目、资源错乱、启动崩 | 冲突条目隔离到 `_apkhook_dup/<序号>/` + `namemap.json` 还原原名；逐条 CRC 校验到 0 差异 |
| 解包无路径校验（zip slip） | `safe_extract()` 校验 CRC、拒绝 `..`/绝对路径/加密条目 |

### 运行期（装上但起不来 → 能跑）

| 问题（1.x） | 2.0 的处理 |
|---|---|
| 壳里 12 处判断写反（`isBindReal`、`isEmpty(app_name)`、`hiddenApiExempted`、`getPackageName`、`delegate` 判空、`isEmpty(dex列表)`…），导致 dex 永不加载、delegate 永不绑定 | 全部改正为 `if-nez`/`if-eqz` 正确方向，并在真机 logcat 上逐条验证 |
| 解密只走 native `decrypt([B)[B`，`libsteady-lib.so` 加载失败就整包崩 | 新增纯 Java `CryptoUtils.decryptAes`（AES/ECB/PKCS5，与打包端同 key），native 仅作兜底 |
| dex 加载只有一条路，失败就白屏/闪退 | 三级兜底：`makePathElements` 4 参 → 3 参 → 自建 `PathClassLoader` 取 `dexElements` 合并回写 |
| 解密目标目录未 `mkdirs`、旧版本 dex 残留 → 首次启动必失败 / 版本升级后加载陈旧 dex | 先清目录再建，解密产物固定写 `dexDir/classesN.dex` |
| 加密 dex 仍叫 `classesN.dex` 放 APK 根目录 → ART 打开 APK 时把密文当真 dex，进程起来之前就失败 | 加密产物改名 `*.bin` 放 `assets/apkhook/dex/`，壳自己解出来（**这是「打开就闪退」的根因之一**） |
| 崩了没有任何日志 | 壳日志落 `Android/data/<包名>/files/steady.log`（含栈）；provider 注入路径另写 `apkhook_probe.log`；`--log` 落全量运行日志 |
| 切后台就被回收，会话断 | 模式 1/2/5/6 注入前台服务保活：清单加 `foregroundServiceType=dataSync`（并修正 AXML resource-map，否则平台把该属性读成 0）+ 通知渠道 + `startForeground(id, n, type)` |
| `getApplication()` 在注入后返回壳，`(MyApp) getApplication()` 抛 `ClassCastException` | 壳覆写 `getApplication()/getApplicationContext()` 返回 delegate |

### 注入逻辑（必坏 → 可用）

| 问题（1.x） | 2.0 的处理 |
|---|---|
| 生成的 smali 带字面 `{p0}` 当类描述符、`invoke-static` 插在 `.locals` 之前 → 汇编必失败 | 类描述符按 `com/a/b/c` 正确生成；指令统一插在 `.locals/.registers` 后 |
| payload 与宿主同一个 dex，方法数一超 64K 就汇编失败 | payload 独立成新 dex；多 dex 场景按编号倒序整体 `+1` 改名，槽位顺序严格 |
| 目标 dex 用字符串排序取（`classes2` > `classes`），常选错 | 在 dex 字节里按类描述符定位目标 dex；只处理命中的那一个 |
| 用 baksmali→smali 往返宿主 dex（**遇到 ktor 等库必崩**：`IncompatibleClassChangeError: Found interface ..., but class was expected`，零改动往返也能复现） | **宿主 dex 一律逐字节保留**（模式 2/4/5/6）；改为 ContentProvider 注入 / 壳反射启动 payload |
| 注入点只认 Activity | 优先 Application，其次 launcher Activity；都找不到再全量兜底 |
| payload 类名固定，静态特征明显 | 包名/类名随机化（`--seed` 可复现），并生成 try/catch guard，payload 抛异常不会带崩宿主 |

### MSF 链路（连上就断 → 会话建立）

| 问题（1.x） | 2.0 的处理 |
|---|---|
| stage 落在可写目录再 `DexClassLoader` → Android 14+ 拒绝加载动态代码，会话立刻 `Reason: Died` | 写入后 `File.setReadOnly()` 再加载 |
| payload 配置是 2021 年的定长布局，现代 meterpreter stage 用 `ConfigParser`/`TLVPacket` 解析 → `NegativeArraySizeException` | 按上游格式生成完整 meterpreter packet（xor key + guid + `PACKET_TYPE_CONFIG` + TLV：`SESSION_EXPIRY`/`UUID`/`SESSION_GUID`/`SESSION_FLAGS`/`C2` 组），并用上游 `ConfigParser` 验证 `PARSE_OK`；URL 另写 `0x1000` 偏移，供内置 stager 直读，避免在 smali 里复刻 TLV 解析 |
| stager 异常被吞，msfconsole 只有「not valid」 | `:catch` 无条件打 `Log.e("apkhook", "stager: stage load or exec failed", e)` |
| 没法脱离真 msf 自测 | `tools/fake_handler.py`：本地假 handler + stub stage，验证 stager 连接、只读落盘、`DexClassLoader` 加载执行 |

### 功能（1.x 没有的）

- 六种模式：`-m 1` 加固+注入 / `2` 只注入明文 / `3` 只加固 / `4` 只整备 / `5` 零改 dex 注入 / `6` 零改 dex + 加密 payload（推荐，Android 8+）；
- `--analyze` 体检：zip 完整性、对齐、每个 `.so` 的页对齐、dex 明文/密文、签名、**Android 5.0~17 兼容矩阵**与处置建议（有兼容问题退出码 2，可挂 CI）；
- `--dry-run` 计划预览；`--mode-help` 模式说明；`--about` 版本与归属；
- `--rename-package` / `--label` 马甲包；`--debuggable`；`--jobs` 并行；`--log` / `--quiet`；
- `--strict-compat` 兼容严格模式（默认策略是「能降级就降级」，例如 `minSdk < 26` 时 `-m 6` 自动改明文 payload）；
- 一键安装：`install.py` / `install.sh` / `install.bat`（体检、装 pip 依赖、下载 Temurin JDK 17、生成 `tools/env.*`、容器/CI 友好）；
- 产物报告 `report.json` + `handler.rc`，以及 `utils/ApkVerifier.py`、`utils/ElfAlign.py` 两个可直接调用的校验器。

### 已验证

- `tests/test_e2e.py`：**41 组全 PASS**（5 种 APK 形态 × 模式 1/2/3/5/6 + 12 组回归：模式 4、`--analyze`、`--dry-run`、马甲包、`--jobs/--log`、`--quiet`、安装器体检、大小写重名条目、模式说明、兼容降级/严格、MSF 配置 TLV、stager URL 偏移、stager 补丁、保活服务）；
- 真机矩阵（Android 13 / SDK 33 与 Android 17 / SDK 37；此矩阵为 2.0.0 发布时的记录）：`-m 2 / 4 / 5 / 6` 全部正常打开且 payload 连上；`-m 1 / 3` 仅 Android 5.0~9（Android 10+ 隐藏 API 全部 denied，实测必崩）；
- 后台保活：切桌面 90 秒后进程存活、`startForegroundCount=1`、TCP 连接仍在。

### 已知限制

- `-m 1` / `-m 3` 依赖隐藏 API（`VMRuntime.setHiddenApiExemptions`、`DexPathList.makePathElements`），Android 10 及以上不可用，请改用 `-m 6`；
- `-m 6` 需要 Android 8.0+（`InMemoryDexClassLoader`），低版本自动降级为明文 payload；
- 重签后签名必然变化：若原 App 有签名校验/加固壳自校验，需要额外处理；
- 只修安装期/运行期兼容性，不负责对抗目标 App 的完整性校验（native 层校验、服务端校验）。

### 原始版本（1.1）的已知问题（仅存档）

`resources.arsc` 压缩、`.so` 4KB 页对齐、签名仅 v1、壳里 12 处判断反转、加密 dex 放根目录、baksmali→smali 往返宿主 dex、payload 与宿主同 dex、MSF stage 落在可写目录且配置格式过时 —— 这些在 2.0 均已修复，详见上面各表。
