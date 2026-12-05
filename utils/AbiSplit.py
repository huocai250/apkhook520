# -*- coding: utf-8 -*-
"""按 ABI 从「单一整包」里切出可独立安装的分包。

场景：宿主 APK 不是 Google Play 拆分包（没有 ``split_config.<abi>.apk``），
但用户仍然希望按 CPU 架构瘦身分发。此时不需要 aapt2，只要把 ``lib/<abi>``
之外的 so 目录从产物里剔掉，再各自签名即可 —— 每个包都是自洽的完整 APK。

与 :mod:`utils.Splits` 的分工：

* ``Splits`` 处理「宿主本身就是 .apks/.xapk/AAB」的合并/拆分；
* ``AbiSplit`` 处理「宿主是整包，按 ABI 生成多个变体」。
"""

import os
import re
import shutil
import zipfile

__all__ = ['Split', 'ListAbis', 'AbiSplitError']

_LIB_RE = re.compile(r'^lib/([^/]+)/')


class AbiSplitError(Exception):
    """按 ABI 分包失败。"""


def ListAbis(apkpath):
    """读出一个 APK 里出现过的 ABI 列表（按底层 ``lib/<abi>/`` 目录）。"""
    try:
        with zipfile.ZipFile(apkpath) as zf:
            names = zf.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        raise AbiSplitError('无法读取 APK: %s' % exc)
    abis = []
    for name in names:
        found = _LIB_RE.match(name)
        if found and found.group(1) not in abis:
            abis.append(found.group(1))
    return sorted(abis)


def _copy_entries(src, dst, drop_abis, keep_abis):
    """把 ``src`` 重新打包到 ``dst``，剔除不需要的 ABI 目录，其余条目原样保留。"""
    written = 0
    dropped = 0
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, 'w') as zout:
        for info in zin.infolist():
            found = _LIB_RE.match(info.filename)
            if found:
                abi = found.group(1)
                if drop_abis and abi in drop_abis:
                    dropped += 1
                    continue
                if keep_abis is not None and abi not in keep_abis:
                    dropped += 1
                    continue
            data = zin.read(info.filename)
            out = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            out.compress_type = info.compress_type
            out.external_attr = info.external_attr
            out.internal_attr = info.internal_attr
            out.create_system = info.create_system
            zout.writestr(out, data)
            written += 1
    return written, dropped


def Split(apkpath, outdir, abis=None, keep_all=False):
    """按 ABI 生成变体包。

    :param apkpath: 已打好（可已签名）的 APK
    :param outdir: 输出目录，通常 ``WorkDir/splits``
    :param abis: 只切这几个 ABI，``None`` 表示自动发现
    :param keep_all: True 时每个变体保留全部 so（只做分组，不瘦身）
    :return: ``{ok, abis, variants[], files[], reason, notes[]}``
    """
    apkpath = os.path.abspath(apkpath)
    if not os.path.isfile(apkpath):
        return {'ok': False, 'abis': [], 'variants': [], 'files': [],
                'reason': 'apk-missing', 'notes': []}

    found = ListAbis(apkpath)
    wanted = [a for a in found if not abis or a in abis]
    if not wanted:
        return {'ok': False, 'abis': found, 'variants': [], 'files': [],
                'reason': 'no-native-libs' if not found else 'abi-not-found',
                'notes': ['产物里没有 lib/<abi>/ 目录，无需按 ABI 瘦身']}

    absdir = os.path.join(outdir, 'apk')
    if os.path.isdir(absdir):
        shutil.rmtree(absdir, ignore_errors=True)
    os.makedirs(absdir, exist_ok=True)

    stem = os.path.splitext(os.path.basename(apkpath))[0]
    variants = []
    for abi in wanted:
        name = '%s_%s.apk' % (stem, abi.replace('-', '_'))
        target = os.path.join(absdir, name)
        keep = None if keep_all else {abi}
        written, dropped = _copy_entries(apkpath, target, set(), keep)
        size = os.path.getsize(target)
        print('[%s] 按 ABI 分包: %s  (保留 %d 条目 / 剔除 %d 个其他架构文件, %.2f MB)'
              % ('+' if dropped else '*', name, written, dropped, size / 1048576.0))
        variants.append({'abi': abi, 'path': target, 'name': name,
                         'entries': written, 'dropped': dropped, 'size': size})

    script = _write_scripts(absdir, variants)
    return {'ok': True, 'abis': found, 'variants': variants,
            'files': [v['path'] for v in variants], 'script': script,
            'reason': None, 'notes': []}


def _write_scripts(outdir, variants):
    """写一份装任意一个变体的命令行，省得用户自己拼路径。"""
    if not variants:
        return None
    lines = ['@echo off', 'rem 按机型 ABI 选一个 install（arm64 机型装 *_arm64_v8a.apk）']
    for item in variants:
        lines.append('adb install -r -t "%%~dp0%s"' % item['name'])
    bat = os.path.join(outdir, 'install-variant.bat')
    with open(bat, 'w', encoding='utf-8', newline='\r\n') as fp:
        fp.write('\n'.join(lines) + '\n')
    sh = os.path.join(outdir, 'install-variant.sh')
    with open(sh, 'w', encoding='utf-8', newline='\n') as fp:
        fp.write('#!/bin/sh\n# 按机型 ABI 选一个 install（arm64 机型装 *_arm64_v8a.apk）\n')
        for item in variants:
            fp.write('adb install -r -t "$(dirname "$0")/%s"\n' % item['name'])
    return sh
