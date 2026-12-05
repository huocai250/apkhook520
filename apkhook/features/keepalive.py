#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""--keepalive：把壳生成的保活组件翻译成清单改动。

壳侧（utils/ProviderInject.py）负责写 smali，返回一份组件类名表；
这里只做「类名 -> <service>/<receiver> 规格」的翻译，方便 pipeline 一次写完清单。

约定（与 ProviderInject.BuildKeepAlive 对齐，缺字段就少加组件）：

    {'level': 'full',
     'service': 'com.xxx.KeepAliveService',      # 前台服务，必须有
     'boot':    'com.xxx.BootReceiver',          # BOOT_COMPLETED
     'job':     'com.xxx.KeepAliveJobService',   # JobScheduler
     'watchdog':'com.xxx.WatchdogService',       # 双进程互相拉起
     'alarm':   'com.xxx.AlarmReceiver'}         # AlarmManager 自唤醒

兼容三种返回形态：扁平的 'service' 键、嵌套的 'components' 字典、
以及每个值本身是 {'class': ...} 的字典。
"""

LEVELS = ('service', 'full', 'none')

BOOT_ACTIONS = (
    'android.intent.action.BOOT_COMPLETED',
    'android.intent.action.MY_PACKAGE_REPLACED',
    'android.intent.action.QUICKBOOT_POWERON',
    'android.intent.action.LOCKED_BOOT_COMPLETED',
)

JOB_PERMISSION = 'android.permission.BIND_JOB_SERVICE'


def _name(value):
    if value is None:
        return None
    if isinstance(value, dict):
        return value.get('class') or value.get('name')
    return str(value)


def _collect(built):
    """把各种形态的返回字典压平成 {'service': 'a.b.C', ...}。"""
    flat = {}
    if not isinstance(built, dict):
        return flat
    nested = built.get('components')
    if isinstance(nested, dict):
        for key, value in nested.items():
            name = _name(value)
            if name:
                flat[key] = name
    for key in ('service', 'boot', 'job', 'watchdog', 'alarm', 'receiver'):
        name = _name(built.get(key))
        if name:
            flat.setdefault(key, name)
    return flat


def ManifestSpec(built, level='service'):
    """返回 (services, receivers) 两个可交给 ComponentTools.AddComponents 的列表。"""
    if level == 'none':
        return [], []
    flat = _collect(built)
    services, receivers = [], []

    if flat.get('service'):
        services.append({
            'name': flat['service'],
            'exported': False,
            'foreground_service_type': 1,      # dataSync
            'stop_with_task': False,
            'process': flat.get('service_process'),
        })
    if flat.get('watchdog'):
        services.append({
            'name': flat['watchdog'],
            'exported': False,
            'stop_with_task': False,
            'process': flat.get('watchdog_process'),
        })
    if flat.get('job'):
        services.append({
            'name': flat['job'],
            'exported': False,
            'permission': JOB_PERMISSION,
        })
    if flat.get('boot'):
        receivers.append({
            'name': flat['boot'],
            'exported': True,
            'actions': list(BOOT_ACTIONS),
        })
    if flat.get('alarm'):
        receivers.append({
            'name': flat['alarm'],
            'exported': False,
            'actions': ['com.sakuqi.steady.ALARM_WAKE'],
        })
    return services, receivers


def ExtraPermissions(level='service'):
    """保活需要额外补的权限（宿主清单里缺的会被 Patch 补上）。"""
    perms = ['android.permission.FOREGROUND_SERVICE']
    if level == 'full':
        perms += [
            'android.permission.RECEIVE_BOOT_COMPLETED',
            'android.permission.WAKE_LOCK',
            'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS',
            'android.permission.SCHEDULE_EXACT_ALARM',
            'android.permission.FOREGROUND_SERVICE_DATA_SYNC',
        ]
    return perms
