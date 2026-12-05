#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""清单组件补充（3.0 保活全家桶用）。

`ManifestTools.Patch()` 只认一个 service / 一个 provider，而「完整保活」要加
1 个服务 + 1 个 JobService + 1 个开机广播接收器。这里补一个通用入口，
复用 AxmlEdit 的元素/字符串池操作，不碰二进制格式本身：

    AddComponents('AndroidManifest.xml',
                  services=[{'name': '...', 'permission': 'android.permission.BIND_JOB_SERVICE'}],
                  receivers=[{'name': '...', 'actions': ['android.intent.action.BOOT_COMPLETED']}])

幂等：同名组件已存在时只更新属性、不重复插入。
"""
import os

from utils import AxmlEdit
from utils.AxmlEdit import (ANDROID_NS, TYPE_STRING, AxmlAttr, _ensure_application,
                            _new_element)


class ComponentError(Exception):
    """清单组件写入失败。"""


def _component(app, doc, tag, class_name):
    """找同名组件，找不到就新建并挂到 <application> 下。"""
    for ch in app.children:
        if getattr(ch, 'tag', None) == tag and \
                ch.get_str('name', ANDROID_NS) == class_name:
            return ch, False
    el = _new_element(tag, doc.strings, app.line)
    el.attrs.append(AxmlAttr('name', ns=ANDROID_NS, raw=class_name,
                             type=TYPE_STRING, data=0, pool=doc.strings))
    app.append_child(el)
    return el, True


def _add_intent_filter(el, doc, actions=(), categories=()):
    """给组件挂 intent-filter（已存在同样的就不重复挂）。"""
    if not actions and not categories:
        return False
    existing = set()
    for ch in el.children:
        if getattr(ch, 'tag', None) == 'intent-filter':
            for sub in ch.children:
                if getattr(sub, 'tag', None) == 'action':
                    existing.add(('action', sub.get_str('name', ANDROID_NS)))
    wanted = [('action', a) for a in actions] + \
             [('category', c) for c in categories]
    if all(item in existing for item in wanted):
        return False
    filt = _new_element('intent-filter', doc.strings, el.line)
    for kind, name in wanted:
        sub = _new_element(kind, doc.strings, el.line)
        sub.attrs.append(AxmlAttr('name', ns=ANDROID_NS, raw=name,
                                  type=TYPE_STRING, data=0, pool=doc.strings))
        filt.append_child(sub)
    el.append_child(filt)
    return True


def AddServices(doc, services=()):
    out = []
    app = _ensure_application(doc)
    for spec in services:
        name = spec.get('name')
        if not name:
            raise ComponentError('service 缺少 name')
        el, created = _component(app, doc, 'service', name)
        el.set_bool('exported', bool(spec.get('exported', False)), ANDROID_NS)
        if spec.get('foreground_service_type') is not None:
            el.set_int('foregroundServiceType',
                       int(spec['foreground_service_type']), ANDROID_NS)
        if spec.get('permission'):
            el.set_str('permission', spec['permission'], ANDROID_NS)
        if spec.get('process'):
            el.set_str('process', spec['process'], None)
        if spec.get('stop_with_task') is not None:
            el.set_bool('stopWithTask', bool(spec['stop_with_task']), ANDROID_NS)
        out.append({'name': name, 'created': created,
                    'permission': spec.get('permission'),
                    'process': spec.get('process')})
    return out


def AddReceivers(doc, receivers=()):
    out = []
    app = _ensure_application(doc)
    for spec in receivers:
        name = spec.get('name')
        if not name:
            raise ComponentError('receiver 缺少 name')
        el, created = _component(app, doc, 'receiver', name)
        # 收系统广播的 receiver 必须 exported=true（targetSdk>=31 强制显式声明）
        el.set_bool('exported', bool(spec.get('exported', True)), ANDROID_NS)
        if spec.get('permission'):
            el.set_str('permission', spec['permission'], ANDROID_NS)
        if spec.get('process'):
            el.set_str('process', spec['process'], None)
        filtered = _add_intent_filter(el, doc, spec.get('actions') or (),
                                       spec.get('categories') or ())
        out.append({'name': name, 'created': created, 'filter_added': filtered,
                    'actions': list(spec.get('actions') or ())})
    return out


def AddComponents(path, services=(), receivers=(), out=None):
    """就地（或写到 out）补充组件。返回变更摘要，便于写进 report.json。"""
    if not os.path.isfile(path):
        raise ComponentError(f'AndroidManifest.xml 不存在: {path}')
    doc = AxmlEdit.load(path)
    if doc.root is None or doc.root.tag != 'manifest':
        raise ComponentError('AndroidManifest.xml 根节点不是 <manifest>')
    summary = {
        'services': AddServices(doc, services) if services else [],
        'receivers': AddReceivers(doc, receivers) if receivers else [],
    }
    AxmlEdit.save(doc, out or path)
    summary['path'] = os.path.abspath(out or path)
    return summary
