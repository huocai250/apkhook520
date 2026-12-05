#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""生成「清单入口类」：一个空壳 Application 子类，负责在 super.onCreate() 之前
把 3.0 需要的运行时补丁装好。

为什么非得在 super.onCreate() 之前：
  宿主（或壳）的 Application.onCreate 里很可能立刻做签名校验、反调试检查；
  等它跑完再打补丁就晚了。所以入口类只做三件事：

      public void onCreate() {
          <pre_calls...>          # 签名改写 / 反调试规避，按顺序静态调用
          super.onCreate();       # 原本的 Application 逻辑（壳或宿主）
      }

父类可以是壳真身 `com.sakuqi.steady.SteadyApplication`（模式 1/3），也可以是
宿主自己的 Application（模式 2/5/6，此时它继承宿主类，不碰宿主任何 dex）。

副产品：清单里出现的是随机类名（--stealth）或 `apkhook.Entry`，宿主 Application
的名字只留在 meta-data `apkhook_app_name` 里，静态检查一眼看不到。
"""
import os

SHELL_CLASS = 'com.sakuqi.steady.SteadyApplication'

TEMPLATE = '''.class public final %(descriptor)s
.super L%(parent)s;

# 520ApkHook 3.0 入口类（自动生成，勿手改）
%(comments)s
.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, L%(parent)s;-><init>()V

    return-void
.end method

.method public onCreate()V
    .locals 0
%(calls)s
    invoke-super {p0}, L%(parent)s;->onCreate()V

    return-void
.end method
'''


def _comment_lines(items):
    return ''.join(f'#   - {item}\n' for item in items)


def EnsureEntry(smali_root, class_dotted, parent=SHELL_CLASS, pre_calls=(),
                notes=()):
    """写入口类 smali。

    :param smali_root: 生成物写入的 smali 根（会一起编进 wrapper dex）
    :param class_dotted: 入口类点分类名，如 'apkhook.Entry'
    :param parent: 父类的点分类名
    :param pre_calls: 要在 super.onCreate() 之前调用的静态无参方法描述符列表，
                      例如 ['Lapkhook/SigHook;->install()V']
    :param notes: 写进 smali 注释的说明（报告/排障用）
    :return: {'class', 'descriptor', 'smali', 'parent', 'pre_calls'}
    """
    descriptor = 'L' + class_dotted.replace('.', '/') + ';'
    rel = os.path.join(*class_dotted.split('.')) + '.smali'
    path = os.path.join(smali_root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)

    calls = []
    for desc in pre_calls:
        calls.append(f'    invoke-static {{}}, {desc}\n')
    body = TEMPLATE % {
        'descriptor': descriptor,
        'parent': parent.replace('.', '/'),
        'comments': _comment_lines(list(notes) or ['无额外前置调用']),
        'calls': ''.join(calls),
    }
    with open(path, 'w', encoding='utf-8', newline='\n') as fp:
        fp.write(body)
    return {'class': class_dotted, 'descriptor': descriptor, 'smali': path,
            'parent': parent, 'pre_calls': list(pre_calls)}


def NeedsEntry(pre_calls, stealth=False):
    """没有任何前置调用、也没开 --stealth 时不必多包一层，保持 v2 行为。"""
    return bool(pre_calls) or bool(stealth)
