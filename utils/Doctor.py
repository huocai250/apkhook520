"""装机诊断（--doctor）。

重打包产物「装不上 / 一启动就闪退」是 520ApkHook 最高频的求助场景，而用户能提供的
信息往往只有一句「不行」。这个模块把最可能的三段事实一次性采集回来：

1. **装得进去吗** —— ``adb install -r -t``，把 ``INSTALL_FAILED_*`` 直接翻译成人话；
2. **起得来吗** —— ``am start`` + ``pidof``，回答「进程活了没有」；
3. **为什么死** —— ``logcat`` 抓 ``FATAL EXCEPTION`` / ``AndroidRuntime`` / ``hiddenapi``
   等关键行，按根因表给出「改哪个开关」。

根因表对应 apkhook 的几种注入模式（见 README 的模式 1~6）：

* ``hiddenapi`` / ``Accessing hidden`` / ``VMRuntime`` → Android 10+ 的隐藏 API 限制，
  需要 v3 壳或降到 ``-m 6``；
* ``ClassNotFoundException`` + 我们注入的类 → dex 布局/slot 分配问题；
* ``IncompatibleClassChangeError`` → 整包 baksmali 改了元信息，类层次对不上；
* ``SecurityException: Permission Denial`` + ``content://`` → provider 未 exported
  或 authorities 与已装应用撞车；
* ``UnsatisfiedLinkError`` → 壳库 ABI 与设备不匹配（split 只装了 base？）。

约束：**任何 adb 调用都不能抛**。没有设备、adb 不在、设备离线、命令超时，都要变成
返回值里的 ``reason`` + ``advice``，因为 doctor 本身就是「排查工具」，它自己崩掉
就完全失去意义。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

try:  # 作为包被导入
    from . import ApkZipper, ManifestTools, config
    from .Tools import resolve
except ImportError:  # 直接 python utils/Doctor.py
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    from utils import ApkZipper, ManifestTools, config
    from utils.Tools import resolve

__all__ = [
    'DoctorError', 'Run', 'Devices', 'AdbPath', 'ReadPackage', 'LOG_FILTER',
    'INSTALL_TABLE', 'CRASH_TABLE',
]

# logcat 只留这些行（其余全量落盘，控制台/返回不刷屏）
LOG_FILTER = ('FATAL EXCEPTION|AndroidRuntime|steady|apkhook|DexClassLoader|'
              'InMemoryDexClassLoader|hiddenapi|ActivityManager: Process')

# adb install 的失败码 → 结论/建议
INSTALL_TABLE = [
    (r'INSTALL_FAILED_UPDATE_INCOMPATIBLE',
     '设备上已装的应用签名/版本不同，无法覆盖',
     '先卸载旧版：adb uninstall <包名>，再重装；若要保留数据，改用相同 keystore 重签'),
    (r'INSTALL_FAILED_VERSION_DOWNGRADE',
     'versionCode 比已装版本低',
     '提升 versionCode（或在测试机上 adb uninstall 后重装）'),
    (r'INSTALL_PARSE_FAILED_NO_CERTIFICATES',
     'APK 没有签名，或 v2 签名块被破坏',
     '用 Tools.apksigner_sign 重新签名；检查是否被二次 zip 改写破坏了签名块'),
    (r'INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES',
     '同一个 install-multiple 里的 APK 签名不一致',
     'base 与所有 split 必须用同一把 keystore 重签'),
    (r'INSTALL_PARSE_FAILED_NOT_APK|INSTALL_PARSE_FAILED_BAD_MANIFEST',
     'APK 结构/清单损坏',
     '重新打包；确认 AndroidManifest.xml 是二进制 AXML 且 resources.arsc 未被破坏'),
    (r'INSTALL_FAILED_INVALID_APK',
     'APK 无效（多为 zip 对齐或 split 清单属性写坏）',
     '检查 zipalign（4 字节 / .so 16KB 页对齐）与 splits 的 split= 属性'),
    (r'INSTALL_FAILED_NO_MATCHING_ABIS',
     '设备 ABI 与包内 lib/ 不匹配',
     '换 arm64-v8a 包，或把对应 ABI 的 split 一起装上'),
    (r'INSTALL_FAILED_MISSING_SPLIT',
     '拆分包没装全（少了某个 config split）',
     '用 install-multiple 把 base + 所有 split_config.*.apk 一起装'),
    (r'INSTALL_FAILED_INSUFFICIENT_STORAGE',
     '设备空间不足', '清理 /data 后重试'),
    (r'INSTALL_FAILED_USER_RESTRICTED',
     '系统限制安装（MIUI/EMUI 的「USB 安装」未开）',
     '在开发者选项里打开「USB 安装/通过 USB 安装应用」'),
    (r'INSTALL_FAILED_TEST_ONLY',
     'APK 带 testOnly 标记',
     '安装时加 -t（本模块已默认带），或从清单里去掉 testOnly'),
    (r'INSTALL_FAILED_DEPRECATED_SDK_VERSION|INSTALL_FAILED_OLDER_SDK',
     'minSdk 高于设备版本',
     '降低 minSdk，或换更高版本的设备'),
]

# logcat 根因表：pattern → (原因, 建议)
CRASH_TABLE = [
    (r'Accessing hidden|VMRuntime\.(getRuntime|setHiddenApiExemptions)',
     '命中 Android 9+/10+ 的隐藏 API 限制',
     '模式 1/3 加密宿主 dex 时在 Android 10+ 会被拦；改用明文宿主 dex（3.x 默认），'
     '或降级到 -m 6（不再反射 VMRuntime）', 'soft'),
    (r'java\.lang\.ClassNotFoundException: (L?apkhook|L?com\.apkhook|L?stub)',
     '注入的壳类找不到（dex 布局/slot 不对）',
     '确认注入的 dex 已进 classes.dex 且 Application 类名指向 stub；换用 -d 指定 dex 序号重试'),
    (r'java\.lang\.IncompatibleClassChangeError',
     '整包 baksmali 改写后元信息（接口/父类/字段）对不上',
     '改用 -m 1/2（不整包重写），或对报错的类单独回填原始 smali'),
    (r'(?:SecurityException|Permission Denial).{0,200}content://',
     'provider 权限被拒（authorities 冲突或未 exported）',
     '换一个唯一 authorities；需要跨进程读写的 provider 在清单里加 android:exported="true"'),
    (r'java\.lang\.UnsatisfiedLinkError',
     '壳库 .so 缺失或 ABI 不符',
     '把 lib/<abi>/ 的壳库打进 base，或保证设备 ABI 对应的 split 一起安装'),
    (r'java\.lang\.NoSuchMethodError: .*VMRuntime|NoSuchFieldError: .*VMRuntime',
     '反射的 VMRuntime 成员在当前 ROM 上不存在',
     '换 -m 6（不碰 VMRuntime 的模式），或针对该 ROM 版本调整反射点'),
    (r'java\.lang\.NoClassDefFoundError: android\.app\.',
     '宿主清单被改写后引用了不存在的框架类',
     '检查 ManifestTools.Patch 是否写坏了 application/组件名，回滚清单改动'),
    (r'java\.lang\.RuntimeException: Unable to instantiate application',
     'Application 类名指向的 stub 没被加载（dex 没合并进去）',
     '确认 stub dex 合并顺序在 classes.dex 之前，且 extractNativeLibs 设置与加载方式匹配'),
    (r'INSTALL_FAILED_[A-Z_]+',
     '安装阶段就已失败（详见 install 段）',
     '按 install 段的建议处理，先解决安装再谈启动'),
    (r'FATAL EXCEPTION',
     '进程崩溃（原始栈在 logcat.txt）',
     '把 logcat.txt 里的 Caused by 段完整贴出，按第一条根因处理'),
]

_DEFAULT_TIMEOUT = 60


class DoctorError(RuntimeError):
    """诊断流程自身的错误（极少用到——大多数失败都降级成返回值）。"""


# ---------------------------------------------------------------- adb 基础

def AdbPath():
    """定位 adb：PATH → ANDROID_HOME/ANDROID_SDK_ROOT/platform-tools → 常见安装位。"""
    exe = 'adb.exe' if os.name == 'nt' else 'adb'
    got = shutil.which('adb')
    if got:
        return got
    for env in ('ANDROID_HOME', 'ANDROID_SDK_ROOT', 'ANDROID_SDK'):
        root = os.environ.get(env)
        if root:
            cand = os.path.join(root, 'platform-tools', exe)
            if os.path.isfile(cand):
                return cand
    for cand in (r'D:\google_sdk_fastboot\platform-tools\adb.exe',
                 r'C:\Android\platform-tools\adb.exe',
                 os.path.expanduser('~/Android/Sdk/platform-tools/adb')):
        if os.path.isfile(cand):
            return cand
    return None


def _run(args, timeout=_DEFAULT_TIMEOUT):
    """跑一条命令，永不抛：返回 (rc, stdout+stderr)。"""
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout)
        out = (p.stdout or b'').decode('utf-8', 'replace')
        err = (p.stderr or b'').decode('utf-8', 'replace')
        return p.returncode, (out + err)
    except FileNotFoundError:
        return 127, '找不到命令：%s' % args[0]
    except subprocess.TimeoutExpired:
        return 124, '命令超时（%ss）：%s' % (timeout, ' '.join(args[1:]))
    except Exception as e:  # noqa: BLE001 - 诊断工具不允许崩
        return 1, '命令异常：%s' % e


def Adb(adb, args, timeout=_DEFAULT_TIMEOUT, serial=None):
    cmd = [adb]
    if serial:
        cmd += ['-s', serial]
    cmd += list(args)
    return _run(cmd, timeout=timeout)


def Devices(adb=None, timeout=10):
    """解析 ``adb devices``，返回 ``[{'serial','state','model'}]``。"""
    adb = adb or AdbPath()
    if not adb:
        return []
    rc, out = _run([adb, 'devices'], timeout=timeout)
    if rc != 0:
        return []
    items = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.lower().startswith('list of devices'):
            continue
        if '\t' in line:
            serial, state = line.split('\t', 1)
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
        serial, state = serial.strip(), state.strip()
        if not state.startswith('device') and state != 'offline':
            continue
        items.append({'serial': serial, 'state': state, 'model': None})
    # 补型号（对无设备场景无用，有设备时日志更好读）
    for it in items:
        if it['state'] != 'device':
            continue
        rc, out = Adb(adb, ['shell', 'getprop', 'ro.product.model'],
                      timeout=8, serial=it['serial'])
        if rc == 0 and out.strip():
            it['model'] = out.strip().splitlines()[0]
    return items


# ---------------------------------------------------------------- 清单读取

def _read_info(apk):
    """读包名/launcher。

    注意 ``ManifestTools.ReadInfo`` 吃的是**AndroidManifest.xml 文件**而不是 APK，
    所以这里先把清单从 zip 里拎出来（只有几 KB，不必整包解压），再交给它解析。
    实在拎不出来（加密/坏 zip）才退回 ``ApkZipper.safe_extract`` 解整包再读。
    """
    if os.path.isdir(apk):
        manifest = os.path.join(apk, 'AndroidManifest.xml')
        if not os.path.isfile(manifest):
            raise DoctorError('目录里没有 AndroidManifest.xml：%s' % apk)
        return ManifestTools.ReadInfo(manifest), None

    if not os.path.isfile(apk):
        raise DoctorError('APK 不存在：%s' % apk)

    first = None
    try:
        with zipfile.ZipFile(apk) as z:
            data = z.read('AndroidManifest.xml')
    except KeyError:
        first = 'zip 里没有 AndroidManifest.xml'
    except (zipfile.BadZipFile, OSError) as e:
        first = '不是合法 zip：%s' % e

    if first is None:
        tmp = tempfile.mkdtemp(prefix='apkhook_doctor_')
        path = os.path.join(tmp, 'AndroidManifest.xml')
        with open(path, 'wb') as f:
            f.write(data)
        try:
            return ManifestTools.ReadInfo(path), tmp
        except Exception as e:  # noqa: BLE001
            shutil.rmtree(tmp, ignore_errors=True)
            raise DoctorError('清单解析失败：%s（%s）' % (e, apk))

    # 兜底：整包解压后再读（部分自解压/嵌套 zip 的产物走这条路）
    tmp = tempfile.mkdtemp(prefix='apkhook_doctor_')
    try:
        ApkZipper.safe_extract(apk, tmp)
        return ManifestTools.ReadInfo(os.path.join(tmp, 'AndroidManifest.xml')), tmp
    except Exception as e:  # noqa: BLE001
        shutil.rmtree(tmp, ignore_errors=True)
        raise DoctorError('无法读取 APK 清单：%s（%s / %s）' % (apk, first, e))


def ReadPackage(apk, package=None):
    """返回 ``{'package','launcher','target_sdk','min_sdk','version_name'}``。"""
    info, tmp = _read_info(apk)
    try:
        pkg = package or info.get('package')
        launcher = info.get('launcher_activity')
        if launcher and not launcher.startswith('.'):
            launcher = launcher
        return {
            'package': pkg,
            'launcher': launcher,
            'target_sdk': info.get('target_sdk'),
            'min_sdk': info.get('min_sdk'),
            'version_name': info.get('version_name'),
        }
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 匹配

def _match_table(text, table, fatal=False):
    """按 (pattern, cause, advice[, 'soft']) 匹配日志。

    第四项为 ``'soft'`` 的行是「提示级」证据：只有真的出现 FATAL 时才当成崩溃，
    否则只作为提示输出（例如 ART 的 ``Accessing hidden method … denied`` 噪声，
    3.x 壳在不需要隐藏 API 豁免时也会被框架打一条，不代表注入失败）。
    """
    hits = []
    low = text
    for row in table:
        pattern, cause, advice = row[0], row[1], row[2]
        soft = len(row) > 3 and str(row[3]).lower() == 'soft'
        try:
            if re.search(pattern, low):
                hit = {'pattern': pattern, 'cause': cause, 'advice': advice}
                if soft and not fatal:
                    hit['soft'] = True
                hits.append(hit)
        except re.error:
            continue
    return hits


def _excerpt(text, limit=120):
    out = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line:
            continue
        if re.search(LOG_FILTER, line, re.I):
            out.append(line)
        if len(out) >= limit:
            break
    return '\n'.join(out)


def _default_outdir(pkg):
    try:
        base = resolve(getattr(config, 'TestDir', 'WorkDir') or 'WorkDir')
    except Exception:
        base = os.path.abspath('WorkDir')
    tag = re.sub(r'[^\w.\-]+', '_', pkg or 'apk')
    path = os.path.join(base, 'doctor', '%s_%s' % (tag, time.strftime('%Y%m%d_%H%M%S')))
    os.makedirs(path, exist_ok=True)
    return path


# ---------------------------------------------------------------- 主流程

def _summary(res):
    """拼几行人话摘要（CLI/主流程直接打印，不用再自己格式化）。"""
    lines = []
    lines.append('package: %s  device: %s' % (res.get('package') or '-',
                                              res.get('device') or '-'))
    lines.append('install=%s launch=%s alive=%s' % (
        'OK' if res['installed'] else 'FAIL',
        'OK' if res['launched'] else 'FAIL',
        '-' if res['alive_after_wait'] is None else
        ('YES' if res['alive_after_wait'] else 'NO')))
    if res.get('reason'):
        lines.append('reason: %s' % res['reason'])
    if res.get('note'):
        lines.append(res['note'])
    for h in res['crashes'][:4]:
        lines.append('根因: %s' % h['cause'])
    for i, x in enumerate(res['advice'][:4], 1):
        lines.append('建议%d: %s' % (i, x))
    if res.get('logcat_file'):
        lines.append('logcat: %s' % res['logcat_file'])
    return lines


def Run(apk, device=None, java=None, wait=8, package=None, outdir=None,
        timeout=_DEFAULT_TIMEOUT, keep_running=False):
    """装包 → 启动 → 抓日志 → 按根因表给建议。

    参数
    ----
    apk : str
        待诊断的 APK（重打包产物优先）。也接受已解包目录。
    device : str|None
        adb serial；不给则取第一台 ``state=device`` 的设备。
    java : str|None
        预留（apksigner 相关检查用），本模块不强制使用。
    wait : int
        启动后等待多少秒再判断存活（默认 8s，冷启动 + dex2oat 都够）。
    package : str|None
        覆盖清单里的包名（改了包名又没同步清单时用）。
    outdir : str|None
        logcat 落盘目录，默认 ``<WorkDir>/doctor/<pkg>_<时间戳>/``。
    timeout : int
        单条 adb 命令超时。
    keep_running : bool
        诊断结束后不 ``am force-stop``。

    返回
    ----
    dict: ``ok, reason, device, package, installed, launched, alive_after_wait,
    crashes, log_excerpt, advice, logcat_file, steps, install_output``
    （另有 ``healthy/lines/report`` 兼容别名，方便 CLI 直接打印）
    """
    res = _Run(apk, device=device, java=java, wait=wait, package=package,
               outdir=outdir, timeout=timeout, keep_running=keep_running)
    res['healthy'] = bool(res.get('ok'))
    res['lines'] = _summary(res)
    res['report'] = res.get('logcat_file')
    return res


def _Run(apk, device=None, java=None, wait=8, package=None, outdir=None,
        timeout=_DEFAULT_TIMEOUT, keep_running=False):
    """装包 → 启动 → 抓日志 → 按根因表给建议。

    参数
    ----
    apk : str
        待诊断的 APK（重打包产物优先）。也接受已解包目录。
    device : str|None
        adb serial；不给则取第一台 ``state=device`` 的设备。
    java : str|None
        预留（apksigner 相关检查用），本模块不强制使用。
    wait : int
        启动后等待多少秒再判断存活（默认 8s，冷启动 + dex2oat 都够）。
    package : str|None
        覆盖清单里的包名（改了包名又没同步清单时用）。
    outdir : str|None
        logcat 落盘目录，默认 ``<WorkDir>/doctor/<pkg>_<时间戳>/``。
    timeout : int
        单条 adb 命令超时。
    keep_running : bool
        诊断结束后不 ``am force-stop``。

    返回
    ----
    dict: ``ok, reason, device, package, installed, launched, alive_after_wait,
    crashes, log_excerpt, advice, logcat_file, steps, install_output``
    """
    res = {
        'ok': False, 'reason': None, 'device': device, 'package': package,
        'installed': False, 'launched': False, 'alive_after_wait': None,
        'crashes': [], 'log_excerpt': '', 'advice': [], 'logcat_file': None,
        'steps': [], 'install_output': '', 'apk': os.path.abspath(apk),
        'device_model': None, 'logcat_line_count': 0,
    }

    def note(msg):
        res['steps'].append(msg)

    def advice(msg):
        if msg not in res['advice']:
            res['advice'].append(msg)

    # 0) 环境
    adb = AdbPath()
    if not adb:
        res['reason'] = 'no-adb'
        res['note'] = ('PATH 上找不到 adb；请安装 platform-tools 并把它加入 PATH，'
                       '或设置 ANDROID_HOME')
        advice('安装 Android platform-tools，然后 adb devices 确认能看到设备')
        return res
    note('adb: %s' % adb)

    if not os.path.exists(apk):
        res['reason'] = 'no-apk'
        res['note'] = 'APK 不存在：%s' % apk
        return res

    # 1) 设备
    devs = Devices(adb, timeout=min(timeout, 15))
    res['devices'] = devs
    online = [d for d in devs if d['state'] == 'device']
    if not online:
        res['reason'] = 'no-device'
        res['note'] = ('没有可用设备（adb devices 输出：%s）。'
                       '请插好 USB / 打开无线调试，并在手机上允许 USB 调试；'
                       '若显示 unauthorized，请在手机上点「允许」。'
                       % ('; '.join('%s=%s' % (d['serial'], d['state']) for d in devs)
                          or '空'))
        advice('先用 adb devices 确认设备处于 device 状态（unauthorized 需在手机上授权）')
        return res

    if device:
        hit = next((d for d in online if d['serial'] == device), None)
        if not hit:
            res['reason'] = 'device-not-found'
            res['note'] = '指定设备 %s 不在线（在线：%s）' % (
                device, ', '.join(d['serial'] for d in online))
            return res
    else:
        hit = online[0]
        res['device'] = hit['serial']
    serial = res['device']
    res['device_model'] = hit.get('model')
    note('device: %s%s' % (serial, ' (%s)' % hit['model'] if hit.get('model') else ''))

    # 2) 清单
    try:
        pinfo = ReadPackage(apk, package)
    except DoctorError as e:
        res['reason'] = 'bad-apk'
        res['note'] = str(e)
        advice('确认这个 APK 是完整产物（能 unzip 出 AndroidManifest.xml）')
        return res
    res['package'] = pinfo['package']
    res['launcher'] = pinfo['launcher']
    res['target_sdk'] = pinfo['target_sdk']
    res['min_sdk'] = pinfo['min_sdk']
    note('package: %s / launcher: %s / targetSdk %s' % (
        pinfo['package'], pinfo['launcher'], pinfo['target_sdk']))

    pkg = pinfo['package']
    if not pkg:
        res['reason'] = 'no-package'
        res['note'] = '清单里读不到包名'
        return res

    # 3) 安装
    rc, out = Adb(adb, ['install', '-r', '-t', os.path.abspath(apk)],
                  timeout=max(timeout, 180), serial=serial)
    res['install_output'] = out.strip()
    ok_install = (rc == 0 and 'Success' in out)
    res['installed'] = ok_install
    note('install: rc=%s %s' % (rc, out.strip().splitlines()[-1] if out.strip() else ''))
    if not ok_install:
        res['reason'] = 'install-failed'
        for h in _match_table(out, INSTALL_TABLE):
            advice('%s → %s' % (h['cause'], h['advice']))
        if not res['advice']:
            advice('安装失败但未匹配到已知失败码，请把 install_output 原文贴出')
        res['crashes'] = [{'line': l.strip(), 'cause': 'INSTALL',
                           'advice': '见 advice'}
                          for l in out.splitlines() if 'INSTALL_' in l or 'Failure' in l][:20]
        return res

    # 4) 启动 + 日志
    Adb(adb, ['logcat', '-c'], timeout=min(timeout, 20), serial=serial)
    note('logcat 已清空')

    comp = None
    if pinfo['launcher']:
        act = pinfo['launcher']
        comp = '%s/%s' % (pkg, act if act.startswith('.') or '/' in act else '.' + act)
    launched = False
    am_out = ''
    if comp:
        rc, am_out = Adb(adb, ['shell', 'am', 'start', '-W', '-n', comp],
                         timeout=max(timeout, 60), serial=serial)
        launched = ('Status: ok' in am_out) or ('Activity:' in am_out and rc == 0)
        note('am start %s → rc=%s' % (comp, rc))
    if not launched:
        # 没有 launcher 或显式启动失败 → 用 monkey 兜底（等价于点桌面图标）
        rc, m_out = Adb(adb, ['shell', 'monkey', '-p', pkg, '-c',
                              'android.intent.category.LAUNCHER', '1'],
                        timeout=max(timeout, 60), serial=serial)
        launched = rc == 0 and 'No activities found' not in m_out
        note('monkey 兜底启动 → rc=%s' % rc)
        if not comp:
            am_out = m_out
    res['launched'] = bool(launched)
    if not launched:
        res['reason'] = 'launch-failed'
        advice('清单里没有可启动的 launcher activity，或组件被改名；'
               '确认 AndroidManifest 的 MAIN/LAUNCHER intent-filter 完整')
        if am_out.strip():
            res['install_output'] = (res['install_output'] + '\n' + am_out.strip()).strip()

    # 5) 等待 + 存活判断
    t0 = time.time()
    while time.time() - t0 < max(0, wait):
        time.sleep(min(1.0, max(0, wait - (time.time() - t0))))
    rc, pid_out = Adb(adb, ['shell', 'pidof', pkg],
                      timeout=min(timeout, 20), serial=serial)
    alive = rc == 0 and pid_out.strip() != ''
    if not alive:
        rc2, ps_out = Adb(adb, ['shell', 'ps', '-A'], timeout=min(timeout, 30),
                          serial=serial)
        if rc2 == 0 and pkg in ps_out:
            alive = True
    res['alive_after_wait'] = bool(alive)
    note('pidof %s → %s' % (pkg, '存活' if alive else '已退出'))

    # 6) 日志
    rc, log = Adb(adb, ['logcat', '-d', '-v', 'time'],
                  timeout=max(timeout, 120), serial=serial)
    # 只看本进程相关段（有的 ROM 会把进程名写成包名:子进程）
    res['logcat_line_count'] = len(log.splitlines())
    outdir = outdir or _default_outdir(pkg)
    os.makedirs(outdir, exist_ok=True)
    logfile = os.path.join(outdir, 'logcat.txt')
    try:
        with open(logfile, 'w', encoding='utf-8', errors='replace') as f:
            f.write('# adb logcat -d  (%s)  package=%s  device=%s\n'
                    % (time.strftime('%Y-%m-%d %H:%M:%S'), pkg, serial))
            f.write(log)
        res['logcat_file'] = logfile
        note('logcat 已落盘：%s（%d 行）' % (logfile, res['logcat_line_count']))
    except OSError as e:
        note('logcat 落盘失败：%s' % e)

    excerpt = _excerpt(log)
    res['log_excerpt'] = excerpt

    fatal = bool(re.search(r'FATAL EXCEPTION|E AndroidRuntime|'
                          r'AndroidRuntime: (?:java|android)\.', log))
    hits_all = _match_table(log, CRASH_TABLE, fatal=fatal)
    hits = [h for h in hits_all if not h.get('soft')]
    soft = [h for h in hits_all if h.get('soft')]
    res['crashes'] = hits
    res['notes'] = [{'cause': h['cause'], 'advice': h['advice']} for h in soft]
    for h in hits:
        advice('%s → %s' % (h['cause'], h['advice']))
    for h in soft:
        note('提示（未导致崩溃）：%s' % h['cause'])

    if not hits and not alive:
        advice('进程启动后退出但没有匹配到已知根因：请把 logcat.txt 里 '
               'FATAL EXCEPTION / Caused by 段完整贴出')

    if not keep_running:
        Adb(adb, ['shell', 'am', 'force-stop', pkg], timeout=min(timeout, 20),
            serial=serial)
        note('已 force-stop %s' % pkg)

    res['ok'] = bool(res['installed'] and res['launched'] and alive
                     and not res['crashes'])
    if res['ok']:
        res['reason'] = None
    elif not res['reason']:
        res['reason'] = 'crash' if not alive else 'log-suspicious'
    return res


def __main__():
    import argparse
    import json

    ap = argparse.ArgumentParser(
        prog='Doctor.py',
        description='520ApkHook 3.0 —— 装机诊断（安装/启动/logcat 根因）')
    ap.add_argument('apk', nargs='?', help='待诊断 APK 或已解包目录')
    ap.add_argument('-s', '--device', help='adb serial')
    ap.add_argument('-w', '--wait', type=int, default=8, help='启动后等待秒数')
    ap.add_argument('-p', '--package', help='覆盖清单里的包名')
    ap.add_argument('-o', '--outdir', help='logcat 落盘目录')
    ap.add_argument('--timeout', type=int, default=_DEFAULT_TIMEOUT)
    ap.add_argument('--keep-running', action='store_true')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--devices', action='store_true', help='只列设备')
    a = ap.parse_args()

    if a.devices:
        adb = AdbPath()
        print('adb: %s' % (adb or '(未找到)'))
        devs = Devices(adb)
        if not devs:
            print('  (无设备)')
        for d in devs:
            print('  %-24s %-10s %s' % (d['serial'], d['state'], d.get('model') or ''))
        return 0

    if not a.apk:
        ap.error('需要 apk 参数（或用 --devices 只列设备）')

    res = Run(a.apk, device=a.device, wait=a.wait, package=a.package,
              outdir=a.outdir, timeout=a.timeout, keep_running=a.keep_running)

    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res['ok'] else 1

    print('package : %s' % (res.get('package') or '-'))
    print('device  : %s %s' % (res.get('device') or '-',
                               res.get('device_model') or ''))
    print('install : %s' % ('OK' if res['installed'] else 'FAIL'))
    print('launch  : %s' % ('OK' if res['launched'] else 'FAIL'))
    print('alive   : %s' % ('-' if res['alive_after_wait'] is None
                            else ('YES' if res['alive_after_wait'] else 'NO')))
    print('reason  : %s' % (res.get('reason') or '-'))
    if res.get('note'):
        print('note    : %s' % res['note'])
    if res['steps']:
        print('\n步骤:')
        for s in res['steps']:
            print('  - %s' % s)
    if res['crashes']:
        print('\n命中根因:')
        for h in res['crashes']:
            print('  * %s' % h['cause'])
    if res['advice']:
        print('\n建议:')
        for i, x in enumerate(res['advice'], 1):
            print('  %d. %s' % (i, x))
    if res['log_excerpt']:
        print('\n日志摘录:')
        print(res['log_excerpt'][:3000])
    if res['logcat_file']:
        print('\n完整日志: %s' % res['logcat_file'])
    return 0 if res['ok'] else 1


if __name__ == '__main__':
    sys.exit(__main__())
