#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""--hiddenapi：把「谁去绕过隐藏 API 限制」这件事变成可选项。

背景：Android 9 起 `Class.getDeclaredMethod()` 之类会抛
`NoSuchMethodException`（黑名单）或返回带 stub 的方法（灰名单），壳
`ClassLoaderUtils` 里靠反射调 `addDexPath` 的老路在 10+ 上会直接失败。
3.0 给壳加了三级降级阶梯（见 libs/ShellDexDir 的 ClassLoaderUtils.smali）：

    direct    Android ≤ 9：原样反射，不需要豁免
    unsafe    10 ~ 14：Unsafe 取 VMRuntime，调 setHiddenApiExemptions({"L"})
    inmemory  8+：把 dex 落到私有目录 → DexClassLoader 加载（不需要反射隐藏 API）

`auto` 由壳自己按 Build.VERSION 逐级试，任何一级成功就停。这里只负责
把选择写进清单 meta-data `apkhook_hiddenapi`，以及做「选了但用不上」的提示。
"""
MODES = ('auto', 'direct', 'unsafe', 'inmemory', 'off')

_META_KEY = 'apkhook_hiddenapi'


def Resolve(choice='auto', min_sdk=None, target_sdk=None, mode=1):
    """归一化 --hiddenapi 的取值。

    :return: dict(strategy=写入 meta 的值, enabled=bool, notes=[...], meta={...})
    """
    choice = choice or 'auto'
    if choice not in MODES:
        choice = 'auto'
    notes = []
    if choice == 'off':
        return {'strategy': 'off', 'enabled': False, 'meta': {},
                'notes': ['已关闭隐藏 API 绕过：模式 1/3 在 Android 10+ 上大概率失败。']}

    if mode not in (1, 3):
        return {'strategy': choice, 'enabled': False, 'meta': {},
                'notes': [f'模式 {mode} 不走壳反射路径，--hiddenapi 不生效。']}

    if choice == 'direct' and target_sdk is not None and int(target_sdk) >= 29:
        notes.append('--hiddenapi direct 对 targetSdk>=29 只在 Android 9 及以下有效，'
                     '更老设备之外请用 auto 或 inmemory。')
    if choice == 'inmemory' and min_sdk is not None and int(min_sdk) < 26:
        notes.append(f'宿主 minSdk={min_sdk} < 26：inmemory 阶梯在 Android 7 及以下不可用，'
                     '壳会退回 unsafe/direct。')
    if choice == 'unsafe' and min_sdk is not None and int(min_sdk) < 28:
        notes.append('宿主要到 Android 9 以下设备：unsafe 阶梯对 ≤9 无意义，'
                     '壳会先走 direct。')

    return {'strategy': choice, 'enabled': True, 'meta': {_META_KEY: choice},
            'notes': notes}


def MetaKey():
    return _META_KEY


def ShellLadder(choice):
    """壳内部实际尝试顺序（文档/报告用）。"""
    return {
        'auto': ['direct', 'unsafe', 'inmemory'],
        'direct': ['direct'],
        'unsafe': ['direct', 'unsafe'],
        'inmemory': ['direct', 'inmemory'],
        'off': [],
    }.get(choice, ['direct', 'unsafe', 'inmemory'])
