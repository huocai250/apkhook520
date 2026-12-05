#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""--stealth：把「一眼看出是 520ApkHook」的静态特征打散。

3.0 的做法（每一项都对应 report.stealth 里的一行，方便核对）：

    assets 目录     assets/apkhook            -> assets/<随机 8 位>
    壳日志文件      files/apkhook*.log        -> files/<随机 8 位>.log
    壳入口类        com.sakuqi.steady.SteadyApplication
                                              -> L<随机包>/<随机类>;（继承壳真身，
                                                 清单里只出现随机名，JNI 绑定不变）
    通知文案        固定字符串               -> 原 App 的显示名
    清单开关        debuggable/allowBackup   -> 一律关掉

没人指望「改名 = 免杀」：真正的静态特征还有 meta-data 键名和壳 dex 本身。
这里只做**低成本、零风险**的那一层，剩下的交给 --signature/加固策略，文档里
写得明明白白，不吹牛。
"""
import os
import random
import string

# 壳的 JNI 真身：改名会让 libsteady-lib.so 的 Java_com_sakuqi_steady_* 绑定失效，
# 所以随机化只发生在「入口类」这一层，真身永远保持原名。
SHELL_CLASS = 'com.sakuqi.steady.SteadyApplication'

# 随机名字母表：避免 l/1/O/0 之类容易看错的字符，也避开 Java 关键字。
_LOWER = 'abcdefghijkmnopqrstuvwxyz'
_ALNUM = _LOWER + '23456789'


def _rand(rng, n=8, first_lower=True):
    if first_lower:
        return rng.choice(_LOWER) + ''.join(rng.choice(_ALNUM) for _ in range(n - 1))
    return ''.join(rng.choice(_ALNUM) for _ in range(n))


def Plan(seed=None):
    """生成一份隐蔽命名方案；同一个 seed 得到同一份方案（可复现构建）。"""
    rng = random.Random(seed) if seed is not None else random.Random()
    plan = {
        'assets': _rand(rng, 8),
        'log': _rand(rng, 8) + '.log',
        'tag': _rand(rng, 6),
        'app_pkg': '.'.join(_rand(rng, 4) for _ in range(3)),
        'app_class': _rand(rng, 7),
        'seed': seed,
    }
    plan['app_class_dotted'] = plan['app_pkg'] + '.' + plan['app_class']
    plan['app_descriptor'] = 'L' + plan['app_class_dotted'].replace('.', '/') + ';'
    plan['app_smali_path'] = os.path.join(
        *plan['app_pkg'].split('.'), plan['app_class'] + '.smali')
    return plan


APP_SMALI = '''.class public final %(descriptor)s
.super L%(parent)s;

# --stealth 生成的空壳入口：清单里只出现随机类名，真身仍是 %(parent)s。
# 重写 <init> 只是为了确保 super() 被调到，别的什么都不做。
.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, L%(parent)s;-><init>()V

    return-void
.end method
'''


def EnsureAppSubclass(smali_root, plan, parent=SHELL_CLASS):
    """在 smali 根目录下写一个随机命名的 Application 子类，返回类信息。

    Args:
        smali_root: smali 根目录（会和别的生成物一起编成 wrapper dex）
        plan: Plan() 的返回值
        parent: 壳真身的点分类名（默认 com.sakuqi.steady.SteadyApplication）
    """
    path = os.path.join(smali_root, plan['app_smali_path'])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    body = APP_SMALI % {'descriptor': plan['app_descriptor'],
                        'parent': parent.replace('.', '/')}
    with open(path, 'w', encoding='utf-8', newline='\n') as fp:
        fp.write(body)
    return {
        'class': plan['app_class_dotted'],
        'descriptor': plan['app_descriptor'],
        'smali': path,
        'parent': parent,
    }


def ManifestKwargs(plan, label=None):
    """--stealth 需要塞进 Patch() 的清单改动（pipeline 直接 update 到 kwargs）。"""
    out = {
        'application_name': plan['app_class_dotted'],
        'debuggable': False,
    }
    if label:
        out['label'] = label
    return out


def AssetDirName(plan):
    """壳读 assets 的子目录名（写进 meta-data apkhook_assets）。"""
    return plan['assets']


def LogFileName(plan):
    return plan['log']
