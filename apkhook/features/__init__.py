#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""3.0 新增能力集合。

每个子模块只负责一件事，pipeline 通过下面的薄封装调用；
任何模块缺失都只降级、不抛异常（纯命令行模式必须永远能跑）。
"""
import os

from . import appentry, hiddenapi, keepalive, stealth

__all__ = ['stealth', 'hiddenapi', 'keepalive', 'appentry', 'sigscan',
           'sigbypass', 'splits', 'keystore', 'doctor', 'jsonout']


def entry_class(stealth_plan, default='apkhook.Entry'):
    """入口类的点分类名：开 --stealth 时用随机名，否则用固定的 apkhook.Entry。"""
    if stealth_plan:
        return stealth_plan['app_class_dotted']
    return default


# --------------------------------------------------------------------------
# 外部模块（utils/ 下的重活）统一在这里做「缺失即降级」的封装
# --------------------------------------------------------------------------
def sigscan(apkdir, java=None):
    """静态扫描签名校验点；模块没装/版本旧就返回 ok=False 的空结果。"""
    try:
        from utils import SigScan  # noqa: WPS433
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'utils.SigScan 不可用: {exc}',
                'sites': [], 'expected_digests': {}, 'count': 0, 'notes': []}
    try:
        return SigScan.Scan(apkdir, java=java)
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'扫描失败: {exc}',
                'sites': [], 'expected_digests': {}, 'count': 0, 'notes': []}


def sigbypass(root, variables, seed=None, expected=None, cert_sha256=None,
              strategy='auto'):
    try:
        from utils import SigHook  # noqa: WPS433
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'utils.SigHook 不可用: {exc}'}
    try:
        return SigHook.Build(root, variables, seed=seed, expected=expected,
                             cert_sha256=cert_sha256, strategy=strategy)
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'生成签名 hook 失败: {exc}'}


def splits_detect(src):
    try:
        from utils import Splits
    except Exception as exc:  # noqa: BLE001
        return {'kind': 'apk' if os.path.isfile(src) else 'unknown',
                'ok': False, 'reason': f'utils.Splits 不可用: {exc}'}
    try:
        return Splits.Detect(src)
    except Exception as exc:  # noqa: BLE001
        return {'kind': 'unknown', 'ok': False, 'reason': str(exc)}


def splits_prepare(src, outdir, abi=None, density=None, java=None,
                   sign=False, **kwargs):
    """合并 .apks/XAPK 的 base + config 块；合并结果是个可直接打包的目录。"""
    from utils import Splits
    return Splits.Prepare(src, outdir, abi=abi, density=density, java=java,
                          sign=sign, **kwargs)


def splits_write(apkdir, outdir, abis=None, page_align=0x4000):
    try:
        from utils import Splits
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'utils.Splits 不可用: {exc}', 'files': []}
    try:
        return Splits.Write(apkdir, outdir, abis=abis, page_align=page_align)
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'拆分包失败: {exc}', 'files': []}


def keystore_ensure(path=None, profile='random', seed=None, force=False):
    from utils import Keystore
    return Keystore.Ensure(path=path, profile=profile, seed=seed, force=force)


def doctor_run(apk, device=None, java=None, wait=8, package=None, outdir=None):
    try:
        from utils import Doctor
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'utils.Doctor 不可用: {exc}'}
    try:
        return Doctor.Run(apk, device=device, java=java, wait=wait,
                          package=package, outdir=outdir)
    except Exception as exc:  # noqa: BLE001
        return {'ok': False, 'reason': f'诊断失败: {exc}'}
