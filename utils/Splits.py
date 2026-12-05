#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Splits —— 拆分包（.apks / XAPK / APK 目录 / 单 APK）的识别、合并与再拆分（3.0 新增）

为什么需要这一层：
  2019 年起 Google Play 与大部分三方商店都改发 App Bundle，用户手里能直接拿到的
  是 `*.apks`（bundletool 产物）或 `*.xapk`（第三方商店格式）：

      base.apk + split_config.arm64_v8a.apk + split_config.xxhdpi.apk + toc.pb

  这些包**单独装任何一个都起不来**（INSTALL_FAILED_MISSING_SPLIT，或者装上了
  一启动就 ClassNotFoundException / Resources$NotFoundException），而 apkhook 的
  注入流水线只认"一个完整的解包目录"。所以这里先把拆分包摊平，再交给主流程。

为什么合并是"文件级"而不是"资源级"：
  机器上没有 aapt2 / bundletool，做不了真正的资源表合并。split 里的
  resources.arsc 用的是**独立的资源 ID 段**（0x7f 之外的 package id），把它覆盖
  进 base 会把 base 的资源表打坏（所有 @string/@drawable 一起错位）。所以：

      * lib/<abi>/**、res/**、assets/**、root/**  直接覆盖进 base —— 这几类是
        纯文件条目，覆盖后资源 ID 不变，App 能正常加载；
      * resources.arsc 只在 base 缺失时才补，**绝不覆盖**；
      * AndroidManifest.xml 保持 base 的，只摘掉 isSplitRequired / split 属性，
        让合并后的包能独立安装；targetSdk 之类仍由主流程负责。

  确实需要"完整资源语义合并"（比如 split 里有 base 没声明过的 @string）的场景，
  仍然建议先用 `bundletool build-apks --mode=universal` 出一个 universal.apk。

对外 API：
    Detect(src)                                  -> dict  识别输入类型
    Prepare(src, outdir, abi, density, java)     -> dict  摊平成可直接注入的目录
    Write(apkdir, outdir, abis, page_align)      -> dict  把完整目录按 ABI 再拆开
"""
import os
import re
import shutil
import tempfile
import zipfile

try:
    from . import ApkZipper, AxmlEdit, ManifestTools, Tools, config
except ImportError:  # 直接 `python utils/Splits.py` 时走这条
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from utils import ApkZipper, AxmlEdit, ManifestTools, Tools, config

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
# 未指定 abi 时的默认目标（现在线上 95% 是 arm64）
DEFAULT_ABI = 'arm64-v8a'
# 未指定密度时的默认目标；480dpi 就是 xxhdpi，两者等价
DEFAULT_DENSITY = 'xxhdpi'
DEFAULT_DPI = 480

# 选包优先级（同一份 .apks 里可能同时有 arm64-v8a 和 armeabi-v7a）
ABI_PRIORITY = ['arm64-v8a', 'armeabi-v7a', 'armeabi', 'x86_64', 'x86', 'riscv64',
                'mips64', 'mips']

# Android 的密度桶；split_config.<名字>.apk / split_config.<数字>dpi.apk 两种写法都有
DENSITY_DPI = {'ldpi': 120, 'mdpi': 160, 'tvdpi': 213, 'hdpi': 240,
               'xhdpi': 320, 'xxhdpi': 480, 'xxxhdpi': 640}
DPI_DENSITY = {v: k for k, v in DENSITY_DPI.items()}

# 文件名里的 abi 可能写成 arm64_v8a / arm64-v8a（.apks 用下划线，XAPK 两种都有）
_ABI_TOKEN = re.compile(
    r'(?:^|[._-])(arm64[_-]v8a|armeabi[_-]v7a|armeabi|x86[_-]64|x86|mips64|mips|riscv64)'
    r'(?:$|[._-])')
_DENSITY_TOKEN = re.compile(
    r'(?:^|[._-])(ldpi|mdpi|tvdpi|hdpi|xhdpi|xxhdpi|xxxhdpi)(?:$|[._-])')
_DPI_TOKEN = re.compile(r'(?:^|[._-])(\d{2,3})dpi(?:$|[._-])')


class SplitError(RuntimeError):
    """拆分包处理失败（格式不认识 / 缺 base / 合并后为空）。"""


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _norm_abi(value):
    """把 arm64_v8a / ARM64-V8A 统一成 arm64-v8a。"""
    if not value:
        return None
    return value.strip().lower().replace('_', '-')


def _abi_token(value):
    """arm64-v8a -> arm64_v8a（.apks 里 split 文件名的写法）。"""
    return (value or '').replace('-', '_')


def _norm_density(value):
    """把 480 / '480dpi' / 'xxhdpi' 统一成 ('xxhdpi', 480)。"""
    if value is None or value == '':
        return None, None
    if isinstance(value, int):
        return DPI_DENSITY.get(value, '%ddpi' % value), value
    text = str(value).strip().lower()
    if text in DENSITY_DPI:
        return text, DENSITY_DPI[text]
    m = re.fullmatch(r'(\d{2,3})\s*dpi', text)
    if m:
        dpi = int(m.group(1))
        return DPI_DENSITY.get(dpi, '%ddpi' % dpi), dpi
    if text.isdigit():
        dpi = int(text)
        return DPI_DENSITY.get(dpi, '%ddpi' % dpi), dpi
    return None, None


def _clean(path):
    """删目录/文件，Windows 上被杀软/索引占住时重试几次。"""
    if not path or not os.path.exists(path):
        return
    def _on_error(func, target, _exc):
        try:
            os.chmod(target, 0o700)
            func(target)
        except OSError:
            pass
    if os.path.isdir(path):
        shutil.rmtree(path, onerror=_on_error)
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            os.remove(path)
        except OSError:
            pass


def _classify_name(name):
    """从文件名猜 split 的归属：{'role','abi','density','dpi'}。

    role:
        base        —— base.apk / base-master.apk
        split       —— 带 abi 或密度标识的 config split
        universal   —— universal.apk（.apks 里的一体包，最省事）
        standalone  —— standalones/ 下的单 ABI 一体包
        other       —— 认不出来（后面会读清单再判）
    """
    base = os.path.basename(name or '').lower()
    item = {'role': 'other', 'abi': None, 'density': None, 'dpi': None}
    if not base.endswith('.apk'):
        return item
    stem = base[:-4]

    m = _ABI_TOKEN.search(stem)
    if m:
        item['abi'] = _norm_abi(m.group(1))
    m = _DENSITY_TOKEN.search(stem)
    if m:
        item['density'] = m.group(1)
        item['dpi'] = DENSITY_DPI[m.group(1)]
    else:
        m = _DPI_TOKEN.search(stem)
        if m:
            item['dpi'] = int(m.group(1))
            item['density'] = DPI_DENSITY.get(item['dpi'], '%ddpi' % item['dpi'])

    if 'universal' in stem:
        item['role'] = 'universal'
    elif stem.startswith('standalone'):
        item['role'] = 'standalone'
    elif item['abi'] or item['density']:
        item['role'] = 'split'
    elif stem in ('base', 'base-master', 'base_master') or stem.startswith('base'):
        item['role'] = 'base'
    return item


def _int_attr(el, name, ns=AxmlEdit.ANDROID_NS):
    """取 AXML 的整型属性值（int 类型没有 raw 串，只能读 data）。"""
    attr = el.get(name, ns)
    if attr is None:
        return None
    try:
        value = int(getattr(attr, 'data', 0))
    except (TypeError, ValueError):
        return None
    # bool 的 data 是 0xFFFFFFFF，versionCode 永远是正数，这里顺手兜一下
    return value if value >= 0 else None


def _probe_manifest_bytes(data):
    """解析 AndroidManifest.xml 的字节，返回关键字段（不落盘）。"""
    doc = AxmlEdit.parse(data)
    root = doc.root
    if root is None:
        raise SplitError('AndroidManifest.xml 没有根元素')
    app = AxmlEdit.application_element(doc)
    return {
        'package': AxmlEdit.get_package_name(doc) or '',
        'split': root.get_str('split', None),
        'config_for_split': root.get_str('configForSplit', None),
        'version_code': _int_attr(root, 'versionCode'),
        'version_name': (root.get('versionName', AxmlEdit.ANDROID_NS).value
                         if root.get('versionName', AxmlEdit.ANDROID_NS) is not None else None),
        'has_code': (None if app is None or app.get('hasCode', AxmlEdit.ANDROID_NS) is None
                     else bool(app.get('hasCode', AxmlEdit.ANDROID_NS).data)),
        'is_split_required': (root.get('isSplitRequired', AxmlEdit.ANDROID_NS) is not None),
    }


def _probe_apk(path):
    """从 apk（zip）里读清单摘要；读不出来就返回空壳，不抛异常。"""
    out = {'package': '', 'split': None, 'config_for_split': None,
           'version_code': None, 'version_name': None, 'has_code': None,
           'is_split_required': False, 'error': None}
    try:
        with zipfile.ZipFile(path) as zf:
            out.update(_probe_manifest_bytes(zf.read('AndroidManifest.xml')))
    except (KeyError, zipfile.BadZipFile, OSError, SplitError, AxmlEdit.AxmlError) as exc:
        out['error'] = str(exc)
    return out


def _lib_abis(src):
    """列出 lib/ 下的 ABI 目录名。src 可以是 apk 文件，也可以是解包目录。"""
    found = []
    if os.path.isdir(src):
        libdir = os.path.join(src, 'lib')
        if os.path.isdir(libdir):
            for name in sorted(os.listdir(libdir)):
                if os.path.isdir(os.path.join(libdir, name)):
                    found.append(name)
        return found
    try:
        with zipfile.ZipFile(src) as zf:
            for name in zf.namelist():
                parts = name.split('/')
                if len(parts) >= 3 and parts[0] == 'lib' and parts[1] not in found:
                    found.append(parts[1])
    except (zipfile.BadZipFile, OSError):
        pass
    return found


def _pick_abi(avail, want, base_abis, notes):
    """决定要合并哪个 ABI 的 config split；返回 (abi, 来源说明)。"""
    avail = [a for a in avail if a]
    if want:
        abi = _norm_abi(want)
        if abi in avail:
            return abi, 'requested'
        notes.append('拆分包里没有 %s 的 config split（实际有：%s）'
                     % (abi, ', '.join(avail) or '无'))
        return None, None
    if DEFAULT_ABI in avail:
        return DEFAULT_ABI, 'default'
    if len(base_abis) == 1 and base_abis[0]:
        # base 自己带了唯一 ABI 的 lib/，说明没有对应 split，保持原样即可
        notes.append('没有 %s 的 split，base 自带 lib/%s，按 base 处理'
                     % (DEFAULT_ABI, base_abis[0]))
        return None, None
    ordered = [a for a in ABI_PRIORITY if a in avail]
    if ordered:
        notes.append('没有 %s 的 split，回退到 %s' % (DEFAULT_ABI, ordered[0]))
        return ordered[0], 'fallback'
    for a in avail:  # 未知 ABI 名，随便挑一个也比没有强
        notes.append('无法识别的 ABI 名 %s，按文件名直接使用' % a)
        return a, 'fallback'
    return None, None


def _pick_density(avail, want, notes):
    """决定要合并哪个密度的 config split；返回 (density, dpi, 来源)。"""
    if want:
        name, dpi = _norm_density(want)
        for item in avail:
            if item['density'] == name or (dpi and item['dpi'] == dpi):
                return item['density'], item['dpi'], 'requested'
        notes.append('拆分包里没有 %s 的 density split，跳过' % (name or want))
        return None, None, None
    for item in avail:
        if item['density'] == DEFAULT_DENSITY:
            return DEFAULT_DENSITY, DEFAULT_DPI, 'default'
    for item in avail:
        if item['dpi'] == DEFAULT_DPI:
            return item['density'], DEFAULT_DPI, 'default-dpi'
    if avail:
        notes.append('没有 xxhdpi/480dpi 的 density split，跳过密度合并')
    return None, None, None


# ---------------------------------------------------------------------------
# 识别
# ---------------------------------------------------------------------------
def Detect(src):
    """识别输入：单 APK / 解包目录 / *.apks / *.xapk / *.aab。

    :return: {'kind': 'apk'|'dir'|'apks'|'xapk'|'aab'|'unknown', ...}
    """
    path = os.path.abspath(src) if src else ''
    if not path or not os.path.exists(path):
        return {'kind': 'unknown', 'path': path, 'note': '路径不存在'}

    if os.path.isdir(path):
        apks = []
        for root, dirs, files in os.walk(path):
            dirs.sort()
            for name in sorted(files):
                if name.lower().endswith('.apk'):
                    apks.append(os.path.join(root, name))
        base = None
        for item in apks:
            if os.path.basename(item).lower() in ('base.apk', 'base-master.apk'):
                base = item
                break
        return {'kind': 'dir', 'path': path, 'apks': apks, 'count': len(apks),
                'base_apk': base}

    if not zipfile.is_zipfile(path):
        head = b''
        try:
            with open(path, 'rb') as fp:
                head = fp.read(4)
        except OSError:
            pass
        return {'kind': 'unknown', 'path': path,
                'note': '不是 zip（魔数 %r），也不是目录' % head}

    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        lowered = [n.lower() for n in names]
        apk_entries = [n for n in names if n.lower().endswith('.apk')
                       and not n.endswith('/')]
        has_toc = 'toc.pb' in lowered
        has_bundle = ('bundleconfig.pb' in lowered
                      or 'base/manifest/androidmanifest.xml' in lowered)
        has_xapk_manifest = 'manifest.json' in lowered
        has_manifest = 'androidmanifest.xml' in lowered
        manifest_json = None
        if has_xapk_manifest:
            try:
                import json
                manifest_json = json.loads(zf.read('manifest.json').decode('utf-8', 'replace'))
            except (ValueError, KeyError, OSError):
                manifest_json = None

    splits = []
    universal = None
    for name in apk_entries:
        item = _classify_name(name)
        item['apk'] = name
        if item['role'] == 'universal':
            universal = name
        if item['role'] in ('split', 'standalone'):
            splits.append(item)

    if has_xapk_manifest and apk_entries:
        base = None
        split_entries = []
        if manifest_json and isinstance(manifest_json.get('split_apks'), list):
            for entry in manifest_json['split_apks']:
                if not isinstance(entry, dict):
                    continue
                fname = entry.get('file') or entry.get('path') or ''
                sid = entry.get('id') or ''
                stem = (sid or fname).lower()
                item = _classify_name(fname)
                if item['role'] == 'other':
                    # XAPK 的 id 形如 config.arm64_v8a / config.xxhdpi / base
                    if 'base' == stem:
                        item['role'] = 'base'
                    else:
                        probe = _classify_name('x.' + stem.replace('.', '_') + '.apk')
                        item['abi'] = _norm_abi(probe.get('abi')) or item['abi']
                        if probe.get('density'):
                            item['density'] = probe['density']
                            item['dpi'] = probe['dpi']
                        item['role'] = ('base' if stem == 'base'
                                        else 'split' if (item['abi'] or item['density'])
                                        else 'other')
                item['apk'] = fname
                item['id'] = sid
                if item['role'] == 'base':
                    base = fname
                elif item['role'] == 'split':
                    split_entries.append(item)
        if base is None:
            base = next((n for n in apk_entries
                         if _classify_name(n)['role'] == 'base'), None)
        if not split_entries:
            split_entries = [dict(_classify_name(n), apk=n) for n in apk_entries
                             if _classify_name(n)['role'] == 'split']
        return {'kind': 'xapk', 'path': path, 'base_apk': base,
                'splits': split_entries,
                'abis': sorted({s['abi'] for s in split_entries if s['abi']}),
                'densities': sorted({s['density'] for s in split_entries if s['density']},
                                    key=lambda d: DENSITY_DPI.get(d, 0)),
                'app_name': (manifest_json or {}).get('name'),
                'package_name': (manifest_json or {}).get('package_name'),
                'version_code': (manifest_json or {}).get('version_code'),
                'count': len(apk_entries)}

    if apk_entries and (has_toc or any(
            _classify_name(n)['role'] == 'base' for n in apk_entries)):
        base = next((n for n in apk_entries
                     if _classify_name(n)['role'] == 'base'), None)
        return {'kind': 'apks', 'path': path, 'base_apk': base,
                'universal': universal,
                'splits': [s for s in splits if s['role'] == 'split'],
                'abis': sorted({s['abi'] for s in splits if s['abi']}),
                'densities': sorted({s['density'] for s in splits if s['density']},
                                    key=lambda d: DENSITY_DPI.get(d, 0)),
                'count': len(apk_entries)}

    if has_bundle:
        return {'kind': 'aab', 'path': path, 'note': 'App Bundle 发布格式，不能直接安装'}

    if has_manifest:
        info = _probe_apk(path)
        return {'kind': 'apk', 'path': path, 'package': info.get('package') or '',
                'abis': _lib_abis(path), 'size': os.path.getsize(path),
                'split': info.get('split')}

    return {'kind': 'unknown', 'path': path,
            'note': 'zip 里既没有 AndroidManifest.xml，也没有 toc.pb/manifest.json'}


# ---------------------------------------------------------------------------
# 合并
# ---------------------------------------------------------------------------
def _extract_apks(zip_path, destdir):
    """把 .apks/.xapk 里的 *.apk 逐个解到 destdir（保持相对路径）。"""
    out = []
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir() or not name.lower().endswith('.apk'):
                continue
            parts = name.replace('\\', '/').split('/')
            if '..' in parts or name.startswith('/'):
                continue
            target = os.path.join(destdir, *parts)
            if not os.path.abspath(target).startswith(os.path.abspath(destdir) + os.sep):
                continue
            os.makedirs(os.path.dirname(target) or destdir, exist_ok=True)
            with zf.open(info) as src, open(target, 'wb') as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            out.append(target)
    return out


def _overlay(split_dir, base_dir, notes, label):
    """把 split 解包目录里的内容按需覆盖进 base 解包目录。"""
    copied = 0
    for sub in ('lib', 'res', 'assets'):
        src = os.path.join(split_dir, sub)
        if not os.path.isdir(src):
            continue
        dst = os.path.join(base_dir, sub)
        os.makedirs(dst, exist_ok=True)
        for root, dirs, files in os.walk(src):
            rel = os.path.relpath(root, src)
            target_dir = dst if rel == '.' else os.path.join(dst, rel)
            os.makedirs(target_dir, exist_ok=True)
            for name in files:
                shutil.copy2(os.path.join(root, name), os.path.join(target_dir, name))
                copied += 1

    # 少数 split 用 root/ 前缀表示"落到 APK 根目录"
    root_src = os.path.join(split_dir, 'root')
    if os.path.isdir(root_src):
        for root, dirs, files in os.walk(root_src):
            rel = os.path.relpath(root, root_src)
            target_dir = base_dir if rel == '.' else os.path.join(base_dir, rel)
            os.makedirs(target_dir, exist_ok=True)
            for name in files:
                shutil.copy2(os.path.join(root, name), os.path.join(target_dir, name))
                copied += 1

    arsc = os.path.join(split_dir, 'resources.arsc')
    if os.path.isfile(arsc):
        base_arsc = os.path.join(base_dir, 'resources.arsc')
        if not os.path.isfile(base_arsc):
            shutil.copy2(arsc, base_arsc)
            copied += 1
            notes.append('%s: base 缺 resources.arsc，用 split 的补上' % label)
        else:
            notes.append('%s: 跳过 resources.arsc（split 资源表 ID 段不同，'
                         '覆盖会打坏 base 的资源表）' % label)
    notes.append('%s: 覆盖 %d 个文件进 base' % (label, copied))
    return copied


def _strip_split_attrs(manifest_path, notes):
    """摘掉 base 清单里的 split / isSplitRequired / configForSplit。"""
    if not os.path.isfile(manifest_path):
        notes.append('合并目录里没有 AndroidManifest.xml，跳过清单处理')
        return False
    try:
        doc = AxmlEdit.load(manifest_path)
    except (AxmlEdit.AxmlError, OSError) as exc:
        notes.append('清单解析失败，保持原样: %s' % exc)
        return False
    if doc.root is None:
        notes.append('清单没有根元素，保持原样')
        return False

    removed = []
    for name, ns in (('split', None), ('configForSplit', None),
                     ('isSplitRequired', AxmlEdit.ANDROID_NS),
                     ('isFeatureSplit', AxmlEdit.ANDROID_NS)):
        if doc.root.remove(name, ns):
            removed.append(name)
    if not removed:
        return False
    try:
        doc.to_file(manifest_path)
    except (AxmlEdit.AxmlError, OSError) as exc:
        notes.append('清单写回失败，保持原样: %s' % exc)
        return False
    notes.append('清单里摘掉了 %s（合并后应可独立安装）' % ', '.join(removed))
    return True


def _signing_defaults(keystore=None, ks_pass=None, key_pass=None):
    if keystore is None:
        keystore = Tools.resolve(config.OPTIONS.get('Keystorefile', 'libs/520.keystore'))
    if ks_pass is None:
        ks_pass = config.OPTIONS.get('KeystorePass', '520ApkHook')
    if key_pass is None:
        key_pass = config.OPTIONS.get('KeyPass') or ks_pass
    return keystore, ks_pass, key_pass


def _sign(apk, java, keystore, ks_pass, key_pass, notes, min_sdk=21):
    """给一个 apk 签名；失败只记 notes，不抛（产物仍可用于分析）。"""
    if not keystore or not os.path.isfile(keystore):
        notes.append('未找到签名证书 %s，%s 未签名（adb 装不上）'
                     % (keystore, os.path.basename(apk)))
        return False
    try:
        Tools.apksigner_sign(apk, keystore, ks_pass, key_pass,
                             min_sdk=min_sdk, java=java)
        return True
    except (Tools.ToolError, OSError) as exc:
        notes.append('签名失败 %s: %s' % (os.path.basename(apk), exc))
        return False


def _write_install_scripts(script_dir, install_apks):
    """生成 install.sh / install.bat：adb install-multiple 一次装全。"""
    names = [os.path.basename(p) for p in install_apks]
    sh_path = os.path.join(script_dir, 'install.sh')
    bat_path = os.path.join(script_dir, 'install.bat')
    lines = [
        '#!/bin/sh',
        '# 520ApkHook 3.0 —— 拆分包安装脚本（自动生成）',
        '# base 与所有 config split 必须一起装，少装一个就是 INSTALL_FAILED_MISSING_SPLIT',
        'set -e',
        'cd "$(dirname "$0")"',
        ': "${ADB:=adb}"',
    ]
    if names:
        args = ' '.join('apk/' + n for n in names)
        lines.append('"$ADB" ${SERIAL:+-s "$SERIAL"} install-multiple -r -t ' + args)
    lines.append('')
    with open(sh_path, 'w', encoding='utf-8', newline='\n') as fp:
        fp.write('\n'.join(lines))

    bat = [
        '@echo off',
        'rem 520ApkHook 3.0 —— 拆分包安装脚本（自动生成）',
        'cd /d "%~dp0"',
    ]
    if names:
        args = ' '.join('apk\\' + n for n in names)
        bat.append('adb %SERIAL_ARG% install-multiple -r -t ' + args)
    bat.append('')
    with open(bat_path, 'w', encoding='utf-8', newline='\r\n') as fp:
        fp.write('\n'.join(bat))
    return sh_path, bat_path


def Prepare(src, outdir, abi=None, density=None, java=None, sign=True,
            keystore=None, ks_pass=None, key_pass=None, page_align=None,
            min_sdk=21):
    """把拆分包摊平成一个可直接走后续 APK 流水线的完整目录。

    :param src:      .apks / .xapk / 含 *.apk 的目录 / 单个 .apk
    :param outdir:   工作目录；产物在 <outdir>/base（解包目录）、<outdir>/apk（可安装包）
    :param abi:      指定 ABI，如 arm64-v8a；None 时按 DEFAULT_ABI 规则挑
    :param density:  指定密度，如 xxhdpi / 480 / 480dpi；None 时取 xxhdpi
    :return: {'kind','merged_dir','base_apk','splits','abis','density',
              'install_script','apk_dir','packed_base','signed','notes'}
    """
    det = Detect(src)
    kind = det['kind']
    outdir = os.path.abspath(outdir)
    notes = []
    keystore, ks_pass, key_pass = _signing_defaults(keystore, ks_pass, key_pass)
    if page_align is None:
        page_align = int(config.OPTIONS.get('PageAlign', 0x4000))

    if kind == 'apk':
        # 单包：原样交回，主流程本来就能吃
        return {'kind': 'apk', 'merged_dir': None, 'base_apk': det['path'],
                'splits': [], 'abis': det.get('abis') or [],
                'density': None, 'install_script': None, 'apk_dir': None,
                'packed_base': None, 'signed': False,
                'notes': ['单 APK，无需合并']}

    if kind == 'aab':
        return {'kind': 'aab', 'merged_dir': None, 'base_apk': None,
                'splits': [], 'abis': [], 'density': None,
                'install_script': None, 'apk_dir': None, 'packed_base': None,
                'signed': False,
                'notes': ['.aab 是发布格式，不能直接安装，也不能靠文件级合并还原；'
                          '请先用 bundletool build-apks 转成 .apks 再跑 Prepare']}

    if kind == 'unknown':
        raise SplitError('无法识别输入格式: %s（%s）' % (src, det.get('note') or ''))

    os.makedirs(outdir, exist_ok=True)

    # ---------------------------------------------------------------- 1. 取包
    pkgdir = os.path.join(outdir, '_pkg')
    _clean(pkgdir)
    os.makedirs(pkgdir, exist_ok=True)

    if kind in ('apks', 'xapk'):
        extracted = _extract_apks(det['path'], pkgdir)
        by_base = {os.path.basename(p): p for p in extracted}
        entries = []
        for item in det.get('splits') or []:
            name = os.path.basename(item.get('apk') or '')
            path = by_base.get(name)
            if not path:
                continue
            entries.append({'apk': path, 'name': name, 'role': 'split',
                            'abi': item.get('abi'), 'density': item.get('density'),
                            'dpi': item.get('dpi')})
        base_name = os.path.basename(det.get('base_apk') or '')
        base_path = by_base.get(base_name)
        if base_path is None and det.get('universal'):
            base_path = by_base.get(os.path.basename(det['universal']))
            if base_path:
                notes.append('没有 base.apk，改用 %s' % os.path.basename(base_path))
        if not entries:
            # 清单里没写全，按文件名重新分类
            for path in extracted:
                item = _classify_name(path)
                if item['role'] == 'base' and base_path is None:
                    base_path = path
                elif item['role'] == 'split':
                    entries.append({'apk': path, 'name': os.path.basename(path),
                                    'role': 'split', 'abi': item['abi'],
                                    'density': item['density'], 'dpi': item['dpi']})
        if base_path is None:
            raise SplitError('%s 里找不到 base.apk（条目：%s）'
                             % (kind, ', '.join(sorted(by_base)) or '无'))
    else:  # dir
        base_path = None
        entries = []
        for path in det['apks']:
            item = _classify_name(path)
            if item['role'] == 'other':
                info = _probe_apk(path)
                if info.get('split'):
                    item = _classify_name('x.' + info['split'].replace('.', '_') + '.apk')
                    item['role'] = 'split'
                elif not info.get('error'):
                    item['role'] = 'base'
            if item['role'] == 'base' and base_path is None:
                base_path = path
            elif item['role'] == 'split':
                entries.append({'apk': path, 'name': os.path.basename(path),
                                'role': 'split', 'abi': item['abi'],
                                'density': item['density'], 'dpi': item['dpi']})
        if base_path is None and det['apks']:
            base_path = det['apks'][0]
            notes.append('目录里没有 base.apk，按文件名排序取第一个当 base: %s'
                         % os.path.basename(base_path))
        if base_path is None:
            raise SplitError('目录里没有 *.apk: %s' % src)

    base_info = _probe_apk(base_path)
    if base_info.get('split'):
        notes.append('警告：%s 自己带 split="%s"，不是真正的 base'
                     % (os.path.basename(base_path), base_info['split']))

    # ---------------------------------------------------------------- 2. 选包
    base_abis = _lib_abis(base_path)
    avail_abis = [e['abi'] for e in entries if e.get('abi')]
    want_abi, abi_src = _pick_abi(avail_abis, abi, base_abis, notes)
    chosen = []
    if want_abi:
        for entry in entries:
            if entry.get('abi') and _norm_abi(entry['abi']) == want_abi:
                chosen.append(entry)
                notes.append('选中 ABI split: %s（%s）' % (entry['name'], abi_src))
                break

    dens_entries = [e for e in entries if e.get('density')]
    want_dens, want_dpi, dens_src = _pick_density(dens_entries, density, notes)
    if want_dens:
        for entry in dens_entries:
            if entry['density'] == want_dens or (want_dpi and entry.get('dpi') == want_dpi):
                chosen.append(entry)
                notes.append('选中密度 split: %s（%s）' % (entry['name'], dens_src))
                break

    # ---------------------------------------------------------------- 3. 合并
    merged = os.path.join(outdir, 'base')
    _clean(merged)
    os.makedirs(merged, exist_ok=True)
    try:
        stat = ApkZipper.safe_extract(base_path, merged)
        notes.append('解出 base: %d 个文件（大小写冲突 %d）'
                     % (stat['files'], stat['collisions']))
    except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
        raise SplitError('解包 base 失败: %s' % exc)

    for idx, entry in enumerate(chosen):
        tmp = os.path.join(pkgdir, '_split_%02d' % idx)
        os.makedirs(tmp, exist_ok=True)
        try:
            ApkZipper.safe_extract(entry['apk'], tmp)
        except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
            notes.append('解包 %s 失败，跳过: %s' % (entry['name'], exc))
            continue
        _overlay(tmp, merged, notes, entry['name'])

    _strip_split_attrs(os.path.join(merged, 'AndroidManifest.xml'), notes)

    # ---------------------------------------------------------------- 4. 打包 + 签名
    apkdir = os.path.join(outdir, 'apk')
    _clean(apkdir)
    os.makedirs(apkdir, exist_ok=True)
    packed_base = os.path.join(apkdir, 'base.apk')
    try:
        report = ApkZipper.ApkZipper(merged, packed_base, page_align=page_align,
                                     store_libs=True).Build()
        notes.append('重打包 base: %d 条目 / %.2f MB'
                     % (report['entries'], report['size'] / 1048576.0))
    except (RuntimeError, OSError) as exc:
        raise SplitError('重打包 base 失败: %s' % exc)

    signed = False
    install_apks = [packed_base]
    if sign:
        signed = _sign(packed_base, java, keystore, ks_pass, key_pass, notes, min_sdk)
        for entry in chosen:
            out_name = 'split_config.%s.apk' % _abi_token(entry['abi']) \
                if entry.get('abi') else 'split_config.%s.apk' % entry['density']
            out_path = os.path.join(apkdir, out_name)
            shutil.copy2(entry['apk'], out_path)
            ok = _sign(out_path, java, keystore, ks_pass, key_pass, notes, min_sdk)
            signed = signed and ok
            entry['out'] = out_path
            install_apks.append(out_path)

    sh_path, bat_path = _write_install_scripts(outdir, install_apks)

    # .apks/.xapk 解出来的中间量（可能几百 MB）用完就删，只留 base 目录和 apk/
    if kind in ('apks', 'xapk'):
        _clean(pkgdir)

    abis = sorted({e['abi'] for e in chosen if e.get('abi')} | set(base_abis))
    return {
        'ok': True,
        'kind': kind,
        'merged_dir': merged,
        'base_apk': packed_base or base_path,
        'splits': [{'apk': e.get('out') or e['apk'],
                    'source': e['name'] if kind in ('apks', 'xapk') else e['apk'],
                    'abi': e.get('abi'), 'density': e.get('density')}
                   for e in chosen],
        'abis': abis,
        'density': want_dens,
        'install_script': sh_path,
        'install_bat': bat_path,
        'apk_dir': apkdir,
        'packed_base': packed_base,
        'signed': signed,
        'notes': notes,
        # 兼容别名：主流程按 files/script 取产物
        'files': [packed_base] + [e['out'] for e in chosen if e.get('out')],
        'script': sh_path,
        'reason': None,
    }


# ---------------------------------------------------------------------------
# 再拆分（可选）
# ---------------------------------------------------------------------------
def _copy_tree(src, dst, skip_dirs=()):
    """拷贝目录，跳过 skip_dirs（相对 src 的 posix 路径，如 lib/arm64-v8a）。"""
    src = os.path.abspath(src)
    skip = {d.strip('/').replace('\\', '/') for d in skip_dirs}

    def _ignore(dirname, names):
        rel = os.path.relpath(dirname, src).replace(os.sep, '/')
        rel = '' if rel == '.' else rel
        drop = []
        for name in names:
            full = name if not rel else rel + '/' + name
            if full in skip:
                drop.append(name)
        return drop

    os.makedirs(dst, exist_ok=True)
    shutil.copytree(src, dst, dirs_exist_ok=True, ignore=_ignore)


def _ensure_app(doc):
    """拿到 <application>，没有就补一个（split 要挂 android:hasCode）。"""
    app = AxmlEdit.application_element(doc)
    if app is not None:
        return app
    app = AxmlEdit.AxmlElement('application', pool=doc.strings)
    line = doc.root.line if doc.root is not None else 0
    app.line = line
    app.end_line = line
    app.end_comment = app.comment
    doc.root.append_child(app)
    return app


def _probe_apk_full(path):
    return _probe_apk(path)


def Write(apkdir, outdir, abis=None, page_align=0x4000, java=None, sign=True,
          keystore=None, ks_pass=None, key_pass=None, min_sdk=21,
          base_name='base.apk'):
    """把已构建好的完整 APK 目录按 ABI 拆成 base + split_config.<abi>.apk。

    拆分规则（和 bundletool 的 ABI split 对齐）：
        * base 保留 lib/ 以外的全部内容（dex / 资源 / 壳都在 base）；
        * 每个 split 只含 lib/<abi>/**，清单里写 split="config.<abi>"、
          configForSplit="base"、application android:hasCode="false"，
          package / versionCode 与 base 完全一致（不一致会 INSTALL_FAILED_INVALID_APK）；
        * 所有包用同一张证书签（多包安装要求证书一致）。

    自检不过（清单改写失败 / 签名失败 / 包名或 versionCode 对不上）就**不拆**：
    回退成 base 单包，返回 split_supported=False，绝不输出装不上的半成品。

    :return: {'split_supported','base_apk','splits','ok','checks','notes'}
    """
    apkdir = os.path.abspath(apkdir)
    outdir = os.path.abspath(outdir)
    notes = []
    keystore, ks_pass, key_pass = _signing_defaults(keystore, ks_pass, key_pass)
    page_align = int(page_align or 0x4000)

    manifest = os.path.join(apkdir, 'AndroidManifest.xml')
    if not os.path.isfile(manifest):
        raise SplitError('不是解包后的 APK 目录（缺 AndroidManifest.xml）: %s' % apkdir)
    try:
        info = ManifestTools.ReadInfo(manifest)
    except ManifestTools.ManifestError as exc:
        raise SplitError('读取清单失败: %s' % exc)
    package = info.get('package') or ''
    version_code = info.get('version_code')
    if not package:
        raise SplitError('清单里没有 package 名，无法生成 split')

    lib_abis = _lib_abis(apkdir)
    target_abis = []
    for item in (abis or lib_abis):
        name = _norm_abi(item)
        if name and name in lib_abis and name not in target_abis:
            target_abis.append(name)
    missing = [a for a in (abis or []) if _norm_abi(a) not in lib_abis]
    for a in missing:
        notes.append('目录里没有 lib/%s，跳过该 ABI' % _norm_abi(a))

    build = os.path.join(outdir, '_build')
    _clean(build)
    apkout = os.path.join(outdir, 'apk')
    _clean(apkout)
    os.makedirs(build, exist_ok=True)
    os.makedirs(apkout, exist_ok=True)

    checks = {'manifest_patched': False, 'same_package': False,
              'same_version_code': False, 'has_code_false': False,
              'signed': False, 'splits': []}
    built = []
    ok = True

    for abi_name in target_abis:
        # split 名与文件名都用下划线形式（bundletool 的约定：config.arm64_v8a）
        split_name = 'config.%s' % _abi_token(abi_name)
        sdir = os.path.join(build, 'split_%s' % _abi_token(abi_name))
        os.makedirs(sdir, exist_ok=True)
        try:
            doc = AxmlEdit.load(manifest)
            doc.root.set_str('split', split_name, None)
            doc.root.set_str('configForSplit', 'base', None)
            if version_code is not None:
                doc.root.set_int('versionCode', int(version_code))
            _ensure_app(doc).set_bool('hasCode', False, AxmlEdit.ANDROID_NS)
            doc.to_file(os.path.join(sdir, 'AndroidManifest.xml'))
        except (AxmlEdit.AxmlError, OSError) as exc:
            notes.append('%s: 清单改写失败，放弃拆分: %s' % (abi_name, exc))
            ok = False
            break

        shutil.copytree(os.path.join(apkdir, 'lib', abi_name),
                        os.path.join(sdir, 'lib', abi_name), dirs_exist_ok=True)
        out_path = os.path.join(apkout, 'split_config.%s.apk' % _abi_token(abi_name))
        try:
            ApkZipper.ApkZipper(sdir, out_path, page_align=page_align,
                                store_libs=True).Build()
        except (RuntimeError, OSError) as exc:
            notes.append('%s: 打包失败，放弃拆分: %s' % (abi_name, exc))
            ok = False
            break
        if sign and not _sign(out_path, java, keystore, ks_pass, key_pass, notes, min_sdk):
            ok = False
            break

        probe = _probe_apk(out_path)
        item = {
            'abi': abi_name,
            'apk': out_path,
            'split': probe.get('split'),
            'package': probe.get('package'),
            'version_code': probe.get('version_code'),
            'has_code': probe.get('has_code'),
        }
        checks['splits'].append(item)
        if probe.get('package') != package:
            notes.append('%s: split 的 package=%r 与 base=%r 不一致'
                         % (abi_name, probe.get('package'), package))
            ok = False
        if version_code is not None and probe.get('version_code') != version_code:
            notes.append('%s: split 的 versionCode=%r 与 base=%r 不一致'
                         % (abi_name, probe.get('version_code'), version_code))
            ok = False
        if probe.get('has_code') is not False:
            notes.append('%s: split 的 android:hasCode 不是 false' % abi_name)
            ok = False
        checks['manifest_patched'] = probe.get('split') == split_name
        if not checks['manifest_patched']:
            notes.append('%s: 清单 split 属性没写进去' % abi_name)
            ok = False
        built.append(out_path)

    if target_abis and ok:
        checks['same_package'] = True
        checks['same_version_code'] = True
        checks['has_code_false'] = True

    # base：拆成功就去掉被拆出去的 lib/<abi>，否则保持完整内容
    base_dir = os.path.join(build, '_base')
    skip = ['lib/' + a for a in target_abis] if (target_abis and ok) else []
    _copy_tree(apkdir, base_dir, skip_dirs=skip)
    base_out = os.path.join(apkout, base_name or 'base.apk')
    try:
        ApkZipper.ApkZipper(base_dir, base_out, page_align=page_align,
                            store_libs=True).Build()
    except (RuntimeError, OSError) as exc:
        raise SplitError('打包 base 失败: %s' % exc)
    if sign:
        checks['signed'] = _sign(base_out, java, keystore, ks_pass, key_pass, notes, min_sdk)
        ok = ok and checks['signed']

    split_supported = bool(target_abis) and ok
    if target_abis and not split_supported:
        # 回退：删掉半成品 split，base 用完整内容重打一次
        for path in built:
            _clean(path)
        checks['splits'] = []
        _clean(base_dir)
        _copy_tree(apkdir, base_dir)
        ApkZipper.ApkZipper(base_dir, base_out, page_align=page_align,
                            store_libs=True).Build()
        if sign:
            checks['signed'] = _sign(base_out, java, keystore, ks_pass, key_pass, notes, min_sdk)
        notes.append('拆分自检未通过，回退为 base 单包（split_supported=False）')
    elif not target_abis:
        notes.append('目录里没有 lib/，无需拆分；输出 base 单包')

    files = [base_out]
    if split_supported:
        files += [os.path.join(apkout, 'split_config.%s.apk' % _abi_token(a))
                  for a in target_abis]
    sh_path, bat_path = None, None
    if split_supported and all(os.path.isfile(p) for p in files):
        sh_path, bat_path = _write_install_scripts(
            outdir, ['apk/' + os.path.basename(p) for p in files])

    return {
        'ok': (not target_abis) or split_supported,
        'split_supported': split_supported,
        'base_apk': base_out,
        'splits': [{'apk': p, 'abi': a} for p, a in zip(built, target_abis)]
        if split_supported else [],
        'abis': target_abis,
        'apk_dir': apkout,
        'page_align': page_align,
        'checks': checks,
        'notes': notes,
        # 兼容别名：主流程按 files/script 展示产物清单
        'files': files,
        'script': sh_path,
        'install_bat': bat_path,
        'install_script': sh_path,
        'reason': None if split_supported or not target_abis else
                  '拆分包自检未通过，已回退为 base 单包',
    }


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print('usage: Splits.py <apk|dir|.apks|.xapk>            # 只识别')
        print('       Splits.py prepare <src> <outdir> [abi] [density]')
        print('       Splits.py write <unpacked_apk_dir> <outdir> [abi,abi]')
        raise SystemExit(0)
    cmd = sys.argv[1]
    if cmd == 'prepare':
        res = Prepare(sys.argv[2], sys.argv[3],
                      abi=sys.argv[4] if len(sys.argv) > 4 else None,
                      density=sys.argv[5] if len(sys.argv) > 5 else None)
    elif cmd == 'write':
        abis = sys.argv[4].split(',') if len(sys.argv) > 4 else None
        res = Write(sys.argv[2], sys.argv[3], abis=abis)
    else:
        res = Detect(cmd)
    for key, value in res.items():
        print('%-16s %s' % (key, value))
