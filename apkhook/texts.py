#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""文案常量：LOGO、模式名、每模式说明书。"""
from . import VERSION, CODENAME, AUTHOR, MAINTAINER

LOGO = r'''
   ___ ____  ____         _    ____  _  _ _____
  | __|___ \|  _ \  __ _ | | _|___ \| || |___ /
  | _|  __) | |_) |/ _` || |/ / __) | || | |_ \
  |_|  / __/|____/ \__,_||_|\_\___/ \__/ ___) |
      ApkHook v%s  (%s)
      original by %s  |  v3.x maintained by %s
''' % (VERSION, CODENAME, AUTHOR, MAINTAINER)

MODES = {
    1: '加固 + 注入 payload',
    2: '只注入 payload',
    3: '只加固（不注入）',
    4: '只整备（不注入不换壳，修新版 Android 兼容性）',
    5: '零改 dex 注入（ContentProvider，不换壳不加密）',
    6: '零改 dex + 加密 payload（assets + 内存 dex 加载）',
}

# 每个模式的「说明书」：装到哪、加不加密、要什么参数、坑在哪。
# 命令行 --mode-help 会整段打印；跑任务时也会把当前模式的关键信息回显一遍。
MODE_HELP = {
    1: {
        'title': '加固 + 注入 payload',
        'shell': True, 'encrypt_dex': True, 'encrypt_payload': True,
        'needs_lport': True, 'min_android': '5.0 (API 21)',
        'works_on': 'Android 5.0 ~ 9（Android 10 及以上隐藏 API 被封，实测必崩）',
        'do': 'Application 换成 SteadyApplication；原 dex 全部 AES 加密进 assets/apkhook/dex/*.bin；'
              '壳在 attachBaseContext 里解包、解密，再反射把 dex 塞进 BaseDexClassLoader。',
        'pro': '加密程度最高，静态看到的是密文 dex + 壳。',
        'con': '塞 dex 依赖隐藏 API（VMRuntime.setHiddenApiExemptions / DexPathList.makePathElements），'
               'Android 10 起这些接口对普通 App 全部 denied（Android 13 / 15 真机实测），'
               '宿主 dex 加载不进来 → 打开就闪退。',
        'use': '只在 Android 5.0 ~ 9 的老机器上用；Android 10+ 请用 -m 6（零改 dex + 加密 payload）。',
    },
    2: {
        'title': '只注入 payload（不换壳、不加密）',
        'shell': False, 'encrypt_dex': False, 'encrypt_payload': False,
        'needs_lport': True, 'min_android': '5.0 (API 21)',
        'works_on': 'Android 5.0 ~ 17',
        'do': '在原 App 的 Application.onCreate（没有 Application 就找 launcher Activity.onCreate）'
              '插一句 invoke-static 调 guard；payload 编成独立明文 dex 追加。',
        'pro': '不换壳、不用隐藏 API，兼容性比模式 1 好很多；实现最简单，出问题最好排查。',
        'con': 'payload 明文躺在 classesN.dex 里，几乎零隐蔽性；会改动宿主 dex（多一条调用）。',
        'use': '只在旧系统上做验证、或不在乎静态特征时用。',
    },
    3: {
        'title': '只加固（不注入 payload）',
        'shell': True, 'encrypt_dex': True, 'encrypt_payload': False,
        'needs_lport': False, 'min_android': '5.0 (API 21)',
        'works_on': 'Android 5.0 ~ 9（Android 10 及以上同模式 1，隐藏 API 被封）',
        'do': '和模式 1 完全一样的换壳 + dex 加密，但不带 payload。',
        'pro': '可以当「壳功能自检包」：装上去能开就说明壳链路 OK；也可只给 App 加壳。',
        'con': '同模式 1，Android 15+ 隐藏 API 被拦，不可用。',
        'use': '只想加壳/只想验证壳时用。',
    },
    4: {
        'title': '只整备（不注入、不换壳）',
        'shell': False, 'encrypt_dex': False, 'encrypt_payload': False,
        'needs_lport': False, 'min_android': '5.0 (API 21)',
        'works_on': 'Android 5.0 ~ 17',
        'do': '只做安装期合规修复：.so 16KB 页对齐（含 App 自带 4KB 页的）、'
              'resources.arsc STORED+4 字节对齐、targetSdk 抬到 ≥24、targetSdk≥31 补 android:exported、重签。',
        'pro': '最安全：不注入、不换壳、dex 逐字节不变；老包在新系统装不上/一开就崩时的首选。',
        'con': '没有任何注入能力，只是把包修好。',
        'use': '排障第一步：先用它确认「重打包链路没问题」，再上 -m 6。',
    },
    5: {
        'title': '零改 dex 注入（provider 起 payload）',
        'shell': False, 'encrypt_dex': False, 'encrypt_payload': False,
        'needs_lport': True, 'min_android': '5.0 (API 21)',
        'works_on': 'Android 5.0 ~ 17',
        'do': '宿主 dex 一个字节不动；清单里加一个 <provider>，ContentProvider.onCreate() 里'
              '直接调 payload 的 start(Context)（payload 为明文 dex，追加为 classesN.dex）。',
        'pro': '兼容性最好（真机 Android 13 / 15 实测通过）；不碰隐藏 API；report 里 host_dex_modified=false。',
        'con': 'payload 明文，静态可见；App 自身的完整性/签名校验仍可能拦。',
        'use': '要注入但不要求加密时；也是排障利器（配 --no-payload-start 只装探针）。',
    },
    6: {
        'title': '零改 dex + 加密 payload（assets + 内存 dex 加载）',
        'shell': False, 'encrypt_dex': False, 'encrypt_payload': True,
        'needs_lport': True, 'min_android': '8.0 (API 26)',
        'works_on': 'Android 8.0 ~ 17',
        'do': 'payload 用 AES/ECB/PKCS7 加密进 assets/apkhook/payload.bin；追加一个明文 wrapper dex'
              '（只含 provider + loader + probe）；运行时 provider → loader → '
              'InMemoryDexClassLoader(allocateDirect) → 反射调 start(Context)。',
        'pro': '既有加密又不碰隐藏 API，Android 8.0+ 可用（15 实测）；宿主 dex 逐字节不变。',
        'con': '需要 minSdk ≥ 26（InMemoryDexClassLoader）；首启多一次读 assets + AES 解密（几十毫秒）。'
               '目标 minSdk < 26 时会自动降级成明文 payload（等同模式 5）。',
        'use': '新机型要加密时的首选（3.x 推荐模式）。',
    },
}
