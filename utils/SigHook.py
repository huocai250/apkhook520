#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
SigHook —— 运行时对抗宿主自带的签名校验（3.0 新增）

`SigScan` 找出宿主在哪几个方法里校验签名，本模块负责让那些校验「看见旧签名」。
思路是最小侵入：**不改宿主的校验代码**，只改它读到的数据。

生成物（和 `ProviderInject.BuildProvider` 一样纯字符串拼装、内部自己建包目录）：

  ``Lcom/x/y/Sig;``
      ``<init>(Landroid/content/Context;)V``   构造时顺手跑一次
      ``run(Landroid/content/Context;)V``      静态入口，宿主任意位置可调
      ``patchAll(Context)``                    读 PackageInfo -> 逐个候选改写
      ``patchPi(PackageInfo,[B)``              改 ``PackageInfo.signatures[*]``
      ``setSignature(Signature,[B)``           改 ``Signature.mSignature``
      ``setField(Object,String,Object)Z``      通用字段改写（先 Unsafe 后 Field.set）
      ``log(String)``                          logcat(tag=steady) + filesDir/apkhook_sig.log
      ``install()V``                           无参入口：反射取 ActivityThread 的
                                               Application（退 AppGlobals）再转 ``run``，
                                               给 ``<<Application>>`` 入口直接调用

  返回值除 ``class``/``descriptor``/``mode``/``patched`` 外还带 ``ok``/``method``
  （=``install``）/``pre_call``（=``Lx/y/Sig;->install()V``），直接喂给
  ``apkhook/features`` 的入口生成器。

用到的 Android / hidden API：

  * ``Context.getPackageManager()`` / ``PackageManager.getPackageInfo(String,int)``
    （``GET_SIGNATURES = 0x40``）
  * ``PackageInfo.signatures`` -> ``[Landroid/content/pm/Signature;``
  * ``Signature.toByteArray()``、字段 ``Signature.mSignature``（private，多数版本 final）
  * ``sun.misc.Unsafe``：``Class.forName("sun.misc.Unsafe")`` 拿 ``theUnsafe``，
    再反射调 ``objectFieldOffset`` / ``putObject``——字节码里**不出现** Unsafe 类型，
    避免编译期找不到类或被 hidden API 名单直接卡住
  * 兜底 ``java.lang.reflect.Field#setAccessible(true)`` + ``set``
  * ``android.util.Base64#decode(String,int)``（候选证书以 base64 常量内嵌）
  * 可选档：``java.lang.reflect.Proxy`` 代理 ``IPackageManager``，挂到
    ``ApplicationPackageManager.mPM`` 上——只有 ``strategy='proxy'`` 才生成

为什么默认档不是 Proxy：``android.content.pm.PackageManager`` 是**抽象类**，
``java.lang.reflect.Proxy`` 只能代理接口，包不住它；真正能拦住宿主
``getPackageInfo`` 的挂点是 ``ApplicationPackageManager.mPM``（一个
``IPackageManager`` Binder 接口，可以代理），但它在新版本是 ``final`` 字段，
只能靠 Unsafe 硬写，风险高于只改数据。所以默认 ``mode='signature-patch'``。

**默认档的真实边界**（别被「已改写」的日志骗了）：宿主自己再调一次
``pm.getPackageInfo`` 拿到的是新 parcelled 对象，我们改的是自己手里那份。
默认档真正生效的场景是「宿主复用我们传过去的 PackageInfo」；要拦所有调用，
必须 ``strategy='proxy'``。这一点在返回值的 ``patched``/``notes`` 里写清楚了。

生成物里所有逻辑 try/catch 全包：任何异常只写日志，绝不让宿主因为 hook 崩。
"""
import base64
import os
import random
import string

try:
    from .FsSafe import write_bytes
except Exception:  # pragma: no cover - 直接跑脚本时
    from FsSafe import write_bytes  # type: ignore

LOG_TAG = 'steady'
SIG_LOG_FILE = 'apkhook_sig.log'
GET_SIGNATURES = 0x40            # PackageManager.GET_SIGNATURES


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------
def _rand(n=8, rng=None):
    rng = rng or random.SystemRandom()
    return ''.join(rng.choice(string.ascii_lowercase) for _ in range(n))


def _pkg_path(vars, seed=None):
    """从 vars 推包路径（smali 目录用斜杠）。

    优先级：descriptor（`Lx/y/Z;` -> `x/y`）> package（`com.x.y` -> `com/x/y`）
    > 随机。descriptor 只借它的包路径，类名固定 `Sig`，避免和 payload 类撞名。
    """
    descriptor = (vars or {}).get('descriptor') or ''
    if descriptor.startswith('L') and descriptor.endswith(';'):
        inner = descriptor[1:-1]
        if '/' in inner:
            return inner.rsplit('/', 1)[0]
        return inner
    package = (vars or {}).get('package') or ''
    if package:
        return package.replace('.', '/')
    rng = random.Random(seed) if seed is not None else None
    return 'com/apkhook/%s' % _rand(6, rng)


def _dot(path):
    return path.replace('/', '.')


def _b64_certs(expected):
    """把 expected_digests 里的候选还原成字节，只留「像 DER 证书」的那批。

    其余候选（sha256/sha1 的 hex、32 字节 base64 摘要）**不写进 mSignature**：
    写进去只能骗过「比 raw bytes」的校验，反而会让任何解析证书的代码炸掉，
    所以只在运行日志里记一条，交给人工判断（见模块尾部「已知限制」）。
    """
    certs = []
    expected = expected or {}
    for tok in (expected.get('base64') or []):
        try:
            raw = base64.b64decode(tok + '=' * (-len(tok) % 4), validate=False)
        except Exception:  # noqa: BLE001
            continue
        if raw[:1] == b'\x30' and len(raw) >= 32 and raw not in certs:
            certs.append(raw)
    for tok in (expected.get('raw_hex_prefix') or []):
        try:
            raw = bytes.fromhex(tok)
        except Exception:  # noqa: BLE001
            continue
        if raw[:1] == b'\x30' and len(raw) >= 32 and raw not in certs:
            certs.append(raw)
    return certs


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
def Build(root, vars, seed=None, expected=None, cert_sha256=None,
          strategy='auto'):
    """生成运行时签名 hook 的 smali 类。

    :param root: smali 输出根目录（内部自己建 `com/x/y/` 子目录）
    :param vars: `{'package': 'com.x.y', 'descriptor': 'Lx/y/Z;', ...}`
    :param seed: 随机包名种子（给了就固定）
    :param expected: `SigScan.Scan()['expected_digests']`
    :param cert_sha256: 可选，只写进日志便于对齐「本该是谁的证书」
    :param strategy: 'auto'/'signature-patch'（默认档）或 'proxy'（额外生成代理档）
    :return: dict(class/descriptor/mode/patched/notes/...)
    """
    vars = vars or {}
    root = os.path.abspath(root)
    pkg_path = _pkg_path(vars, seed)
    cls = 'Sig'
    descriptor = 'L%s/%s;' % (pkg_path, cls)
    proxy_descriptor = 'L%s/%sProxy;' % (pkg_path, cls)

    certs = _b64_certs(expected)
    cert_b64 = [base64.b64encode(raw).decode('ascii') for raw in certs]
    want_proxy = str(strategy).lower() in ('proxy', 'proxy-only')

    common = {
        'pkg': pkg_path,
        'descriptor': descriptor,
        'proxy_descriptor': proxy_descriptor,
        'tag': LOG_TAG,
        'logfile': SIG_LOG_FILE,
        'get_sig': '0x%x' % GET_SIGNATURES,
        'cert_sha256': cert_sha256 or '',
    }

    out_dir = os.path.join(root, *pkg_path.split('/'))
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError:
        pass

    smali = _render_sig(common, cert_b64, want_proxy)
    smali_path = os.path.join(out_dir, cls + '.smali')
    write_bytes(smali_path, smali.encode('utf-8'))

    patched = []
    if cert_b64:
        patched.append('Signature;->mSignature（Unsafe.putObject，兜底 Field.set）')
        patched.append('PackageInfo;->signatures[*]（逐个元素）')
    else:
        patched.append('无 DER 候选：只记录当前证书，不改写')

    notes = []
    if cert_b64:
        notes.append('默认档只改「我们自己拿到的那份 PackageInfo」；'
                     '宿主重新 getPackageInfo 拿到的是新对象，要拦全部调用需 strategy="proxy"')
    if cert_sha256:
        notes.append('cert_sha256 仅用于日志比对，不参与改写')

    result = {
        'ok': True,
        'method': 'install',
        'pre_call': '%s->install()V' % descriptor,
        'class': _dot(pkg_path + '/' + cls),
        'descriptor': descriptor,
        'mode': 'signature-patch' if cert_b64 else 'report-only',
        'patched': patched,
        'notes': notes,
        'smali': smali_path,
        'package_dir': out_dir,
        'certs': len(cert_b64),
        'strategy': strategy,
    }

    if want_proxy:
        proxy_smali = _render_proxy(common)
        proxy_path = os.path.join(out_dir, cls + 'Proxy.smali')
        write_bytes(proxy_path, proxy_smali.encode('utf-8'))
        result['proxy_class'] = _dot(pkg_path + '/' + cls + 'Proxy')
        result['proxy_descriptor'] = proxy_descriptor
        result['proxy_smali'] = proxy_path
        result['patched'].append('ApplicationPackageManager.mPM -> IPackageManager 代理（opt-in）')
        result['notes'].append('proxy 档改的是 final 字段 mPM，OEM 改过字段名时会在日志里报失败')
        result['mode'] = 'signature-patch'
    return result


# ---------------------------------------------------------------------------
# smali 模板
# ---------------------------------------------------------------------------
_SIG_TEMPLATE = '''\
# 由 utils/SigHook.py 生成：运行时签名 hook（只改数据，不劫持逻辑）
# 入口：@DESC@->run(Landroid/content/Context;)V
.class public final @DESC@
.super Ljava/lang/Object;

# 宿主 Context（日志落盘用；可为 null）
.field private static CTX:Landroid/content/Context;

# 改写用的证书字节（DER），Proxy 档也读它
.field public static CERT:[B

.method public constructor <init>(Landroid/content/Context;)V
    .locals 0
    invoke-direct {{p0}}, Ljava/lang/Object;-><init>()V
    invoke-static {{p1}}, @DESC@->run(Landroid/content/Context;)V
    return-void
.end method

# ---------------------------------------------------------------- 入口
.method public static run(Landroid/content/Context;)V
    .locals 2
    :try_start_0
    sput-object p0, @DESC@->CTX:Landroid/content/Context;
    invoke-static {{p0}}, @DESC@->patchAll(Landroid/content/Context;)V
{proxy_call}    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void
    :catch_0
    move-exception v0
    invoke-virtual {{v0}}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    return-void
.end method

# ---------------------------------------------------------------- 主流程
.method public static patchAll(Landroid/content/Context;)V
    .locals 8
    :try_start_0
    invoke-virtual {{p0}}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;
    move-result-object v0
    invoke-virtual {{p0}}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v1
    const/16 v2, {get_sig}
    invoke-virtual {{v0, v1, v2}}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;
    move-result-object v0
    if-eqz v0, :cond_pi
    const-string v1, "PackageInfo 为 null，跳过"
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    return-void
    :cond_pi
    # 记录当前（我们自己的）证书字节，便于对齐日志
    iget-object v1, v0, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;
    if-eqz v1, :cond_sig
    array-length v2, v1
    if-lez v2, :cond_sig
    const/4 v3, 0x0
    aget-object v3, v1, v3
    invoke-virtual {{v3}}, Landroid/content/pm/Signature;->toByteArray()[B
    move-result-object v3
    new-instance v4, Ljava/lang/StringBuilder;
    invoke-direct {{v4}}, Ljava/lang/StringBuilder;-><init>()V
    const-string v5, "当前证书 "
    invoke-virtual {{v4, v5}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    array-length v5, v3
    invoke-virtual {{v4, v5}}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    const-string v5, "B "
    invoke-virtual {{v4, v5}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-static {{v3}}, @DESC@->hex([B)Ljava/lang/String;
    move-result-object v5
    invoke-virtual {{v4, v5}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {{v4}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v4
    invoke-static {{v4}}, @DESC@->log(Ljava/lang/String;)V
    :cond_sig
    # 候选证书：逐个 base64 解码，patchPi 只认 DER（0x30 开头）
    invoke-static {{}}, @DESC@->candidatesB64()[Ljava/lang/String;
    move-result-object v1
    array-length v2, v1
    const/4 v3, 0x0
    :goto_cand
    if-ge v3, v2, :cond_done
    aget-object v4, v1, v3
    const/4 v5, 0x0
    invoke-static {{v4, v5}}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B
    move-result-object v4
    if-eqz v4, :cond_next
    sput-object v4, @DESC@->CERT:[B
    invoke-static {{v0, v4}}, @DESC@->patchPi(Landroid/content/pm/PackageInfo;[B)V
    :cond_next
    add-int/lit8 v3, v3, 0x1
    goto :goto_cand
    :cond_done
    const-string v1, "签名 hook 完成"
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void
    :catch_0
    move-exception v0
    invoke-virtual {{v0}}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    return-void
.end method

# 无参入口：自己反射拿 Application 再转 run()，给 <<Application>> 入口直接调
.method public static install()V
    .locals 5
    :try_start_0
    const/4 v0, 0x0
    const-string v1, "android.app.ActivityThread"
    invoke-static {{v1}}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v1
    const-string v2, "currentActivityThread"
    const/4 v3, 0x0
    new-array v3, v3, [Ljava/lang/Class;
    invoke-virtual {{v1, v2, v3}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v1
    const/4 v2, 0x0
    invoke-virtual {{v1, v2, v2}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v1
    # thread.getApplication()
    const-string v2, "getApplication"
    const/4 v3, 0x0
    new-array v3, v3, [Ljava/lang/Class;
    const/4 v4, 0x0
    invoke-static {{v1, v2, v3, v4}}, @DESC@->o(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Class;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v0
    if-nez v0, :have_app
    # 兜底：AppGlobals.getInitialApplication()
    const-string v1, "android.app.AppGlobals"
    invoke-static {{v1}}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v1
    const-string v2, "getInitialApplication"
    const/4 v3, 0x0
    new-array v3, v3, [Ljava/lang/Class;
    invoke-virtual {{v1, v2, v3}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v1
    const/4 v2, 0x0
    invoke-virtual {{v1, v2, v2}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v0
    :have_app
    if-nez v0, :ret_void
    check-cast v0, Landroid/content/Context;
    invoke-static {{v0}}, @DESC@->run(Landroid/content/Context;)V
    :ret_void
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void
    :catch_0
    move-exception v0
    invoke-virtual {{v0}}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    return-void
.end method

# ---------------------------------------------------------------- 改 PackageInfo
.method public static patchPi(Landroid/content/pm/PackageInfo;[B)V
    .locals 5
    if-eqz p0, :ret_void
    if-eqz p1, :ret_void
    :try_start_0
    const/4 v0, 0x0
    aget-byte v0, p1, v0
    const/16 v1, 0x30
    if-eq v0, v1, :not_der
    iget-object v0, p0, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;
    if-eqz v0, :ret_void
    array-length v1, v0
    const/4 v2, 0x0
    :goto_sig
    if-ge v2, v1, :done_sig
    aget-object v3, v0, v2
    invoke-static {{v3, p1}}, @DESC@->setSignature(Landroid/content/pm/Signature;[B)V
    add-int/lit8 v2, v2, 0x1
    goto :goto_sig
    :done_sig
    const-string v1, "PackageInfo.signatures 已逐个改写"
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :ret_void
    return-void
    :not_der
    const-string v1, "候选不是 DER 证书（更像 hash），只记录不写入"
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    return-void
    :catch_0
    move-exception v0
    invoke-virtual {{v0}}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    return-void
.end method

# ---------------------------------------------------------------- 改 Signature
.method public static setSignature(Landroid/content/pm/Signature;[B)V
    .locals 2
    if-nez p0, :z
    if-nez p1, :z
    const-string v0, "mSignature"
    invoke-static {{p0, v0, p1}}, @DESC@->setField(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)Z
    move-result v0
    if-eqz v0, :z
    const-string v0, "Signature.mSignature 改写成功"
    invoke-static {{v0}}, @DESC@->log(Ljava/lang/String;)V
    :z
    return-void
.end method

# 通用字段改写：先 Unsafe.putObject（能写 final），失败退 Field.set
.method public static setField(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)Z
    .locals 11
    if-eqz p0, :false
    invoke-virtual {{p0}}, Ljava/lang/Object;->getClass()Ljava/lang/Class;
    move-result-object v1
    invoke-static {{v1, p1}}, @DESC@->findField(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Field;
    move-result-object v1
    if-eqz v1, :have_field
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {{v2}}, Ljava/lang/StringBuilder;-><init>()V
    const-string v3, "字段不存在: "
    invoke-virtual {{v2, v3}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {{v2, p1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {{v2}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-static {{v2}}, @DESC@->log(Ljava/lang/String;)V
    goto :false
    :have_field
    :try_start_0
    invoke-static {{}}, @DESC@->getUnsafe()Ljava/lang/Object;
    move-result-object v2
    if-eqz v2, :goto_fieldset
    # offset = unsafe.objectFieldOffset(field)
    const/4 v3, 0x1
    new-array v3, v3, [Ljava/lang/Class;
    const/4 v4, 0x0
    const-class v5, Ljava/lang/reflect/Field;
    aput-object v5, v3, v4
    const/4 v4, 0x1
    new-array v4, v4, [Ljava/lang/Object;
    const/4 v5, 0x0
    aput-object v1, v4, v5
    const-string v5, "objectFieldOffset"
    invoke-static {{v2, v5, v3, v4}}, @DESC@->o(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Class;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v3
    check-cast v3, Ljava/lang/Integer;
    invoke-virtual {{v3}}, Ljava/lang/Integer;->longValue()J
    move-result-wide v3
    # unsafe.putObject(target, offset, value)
    const/4 v5, 0x3
    new-array v5, v5, [Ljava/lang/Class;
    const/4 v6, 0x0
    const-class v7, Ljava/lang/Object;
    aput-object v7, v5, v6
    const/4 v6, 0x1
    sget-object v7, Ljava/lang/Long;->TYPE:Ljava/lang/Class;
    aput-object v7, v5, v6
    const/4 v6, 0x2
    const-class v7, Ljava/lang/Object;
    aput-object v7, v5, v6
    const/4 v6, 0x3
    new-array v6, v6, [Ljava/lang/Object;
    const/4 v7, 0x0
    aput-object p0, v6, v7
    const/4 v7, 0x1
    invoke-static {{v3, v4}}, Ljava/lang/Long;->valueOf(J)Ljava/lang/Long;
    move-result-object v8
    aput-object v8, v6, v7
    const/4 v7, 0x2
    aput-object p2, v6, v7
    const-string v7, "putObject"
    invoke-static {{v2, v7, v5, v6}}, @DESC@->o(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Class;[Ljava/lang/Object;)Ljava/lang/Object;
    const-string v2, "Unsafe.putObject 改写成功"
    invoke-static {{v2}}, @DESC@->log(Ljava/lang/String;)V
    const/4 v0, 0x1
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_safe
    return v0
    :catch_safe
    move-exception v2
    :goto_fieldset
    :try_start_1
    invoke-virtual {{v1, p0, p2}}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    const-string v2, "Field.set 兜底改写成功"
    invoke-static {{v2}}, @DESC@->log(Ljava/lang/String;)V
    const/4 v0, 0x1
    :try_end_1
    .catch Ljava/lang/Throwable; {{:try_start_1 .. :try_end_1}} :catch_field
    return v0
    :catch_field
    move-exception v2
    invoke-virtual {{v2}}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-static {{v2}}, @DESC@->log(Ljava/lang/String;)V
    :false
    const/4 v0, 0x0
    return v0
.end method

# 找字段：沿父类往上找
.method public static findField(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Field;
    .locals 4
    :goto_cls
    if-eqz p0, :ret_null
    :try_start_0
    invoke-virtual {{p0, p1}}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;
    move-result-object v0
    const/4 v1, 0x1
    invoke-virtual {{v0, v1}}, Ljava/lang/reflect/Field;->setAccessible(Z)V
    return-object v0
    :try_end_0
    .catch Ljava/lang/NoSuchFieldException; {{:try_start_0 .. :try_end_0}} :catch_nf
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_bad
    :catch_nf
    invoke-virtual {{p0}}, Ljava/lang/Class;->getSuperclass()Ljava/lang/Class;
    move-result-object p0
    goto :goto_cls
    :ret_null
    const/4 v0, 0x0
    return-object v0
    :catch_bad
    move-exception v0
    const/4 v0, 0x0
    return-object v0
.end method

# 反射拿 sun.misc.Unsafe.theUnsafe（拿不到返回 null）
.method public static getUnsafe()Ljava/lang/Object;
    .locals 3
    :try_start_0
    const-string v0, "sun.misc.Unsafe"
    invoke-static {{v0}}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    const-string v1, "theUnsafe"
    invoke-virtual {{v0, v1}}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;
    move-result-object v1
    const/4 v2, 0x1
    invoke-virtual {{v1, v2}}, Ljava/lang/reflect/Field;->setAccessible(Z)V
    const/4 v2, 0x0
    invoke-virtual {{v1, v2}}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-object v0
    :catch_0
    move-exception v0
    const-string v1, "Unsafe 不可用，改走 Field.set 兜底"
    invoke-static {{v1}}, @DESC@->log(Ljava/lang/String;)V
    const/4 v0, 0x0
    return-object v0
.end method

# 反射取方法：obj.getClass().getMethod(name, types)
.method public static m(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    .locals 2
    :try_start_0
    invoke-virtual {{p0}}, Ljava/lang/Object;->getClass()Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {{v0, p1, p2}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-object v0
    :catch_0
    move-exception v0
    const/4 v0, 0x0
    return-object v0
.end method

# 反射调用：m(obj,name,types).invoke(obj,args)
.method public static o(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Class;[Ljava/lang/Object;)Ljava/lang/Object;
    .locals 2
    invoke-static {{p0, p1, p2}}, @DESC@->m(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v0
    if-nez v0, :z
    invoke-virtual {{v0, p0, p3}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v0
    return-object v0
    :z
    const/4 v0, 0x0
    return-object v0
.end method

# ---------------------------------------------------------------- 候选证书
.method public static candidatesB64()[Ljava/lang/String;
    .locals 3
{cert_body}
.end method

# ---------------------------------------------------------------- 日志
.method public static log(Ljava/lang/String;)V
    .locals 5
    if-nez p0, :ret_void
    :try_start_0
    const-string v0, "{tag}"
    invoke-static {{v0, p0}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    sget-object v0, @DESC@->CTX:Landroid/content/Context;
    if-nez v0, :ret_void
    invoke-virtual {{v0}}, Landroid/content/Context;->getFilesDir()Ljava/io/File;
    move-result-object v1
    new-instance v2, Ljava/io/File;
    const-string v3, "{logfile}"
    invoke-direct {{v2, v1, v3}}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v1, Ljava/io/FileOutputStream;
    const/4 v3, 0x1
    invoke-direct {{v1, v2, v3}}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;Z)V
    invoke-virtual {{p0}}, Ljava/lang/String;->getBytes()[B
    move-result-object v2
    invoke-virtual {{v1, v2}}, Ljava/io/FileOutputStream;->write([B)V
    const/16 v2, 0xa
    invoke-virtual {{v1, v2}}, Ljava/io/FileOutputStream;->write(I)V
    invoke-virtual {{v1}}, Ljava/io/FileOutputStream;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :ret_void
    return-void
    :catch_0
    move-exception v0
    return-void
.end method

.method public static hex([B)Ljava/lang/String;
    .locals 5
    if-nez p0, :ret_empty
    :try_start_0
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {{v0}}, Ljava/lang/StringBuilder;-><init>()V
    array-length v1, p0
    const/4 v2, 0x0
    :goto_hex
    if-ge v2, v1, :done_hex
    aget-byte v3, p0, v2
    and-int/lit16 v3, v3, 0xff
    const/16 v4, 0x10
    if-ge v3, v4, :pad
    const-string v4, "0"
    invoke-virtual {{v0, v4}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    :pad
    invoke-static {{v3}}, Ljava/lang/Integer;->toHexString(I)Ljava/lang/String;
    move-result-object v4
    invoke-virtual {{v0, v4}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    add-int/lit8 v2, v2, 0x1
    goto :goto_hex
    :done_hex
    invoke-virtual {{v0}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-object v0
    :catch_0
    move-exception v0
    :ret_empty
    const-string v0, ""
    return-object v0
.end method
'''

# 只有 strategy='proxy' 时才追加进 Sig 类：把 IPackageManager 换成代理
_PROXY_INSTALL = '''
# ---------------------------------------------------------------- Proxy 档
# 挂点：ApplicationPackageManager.mPM（IPackageManager）。PackageManager 本身是
# 抽象类，Proxy 只能代理接口，所以只能从 mPM 这层下手。
.method public static runProxy(Landroid/content/Context;)V
    .locals 8
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;
    move-result-object v1
    const-string v2, "mPM"
    invoke-static {v1, v2}, @DESC@->findField(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/reflect/Field;
    move-result-object v2
    const/4 v1, 0x0
    if-eqz v2, :got_field
    # 字段名被 OEM 改过：退回 AppGlobals.getPackageManager()
    const-string v3, "android.app.AppGlobals"
    invoke-static {v3}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v3
    const-string v4, "getPackageManager"
    const/4 v5, 0x0
    new-array v5, v5, [Ljava/lang/Class;
    invoke-virtual {v3, v4, v5}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v3
    const/4 v4, 0x0
    invoke-virtual {v3, v4, v4}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v1
    goto :have_real
    :got_field
    invoke-virtual {v2, v0}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v1
    :have_real
    if-eqz v1, :fail
    invoke-virtual {v1}, Ljava/lang/Object;->getClass()Ljava/lang/Class;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/Class;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v3
    invoke-virtual {v2}, Ljava/lang/Class;->getInterfaces()[Ljava/lang/Class;
    move-result-object v4
    new-instance v5, @PROXY@
    invoke-direct {v5, v1}, @PROXY@-><init>(Ljava/lang/Object;)V
    invoke-static {v3, v4, v5}, Ljava/lang/reflect/Proxy;->newProxyInstance(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;
    move-result-object v6
    const-string v3, "mPM"
    invoke-static {v0, v3, v6}, @DESC@->setField(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)Z
    move-result v3
    if-eqz v3, :ok
    const-string v3, "mPM 改写失败，代理档未生效（final 字段 + OEM 差异）"
    invoke-static {v3}, @DESC@->log(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0
    return-void
    :ok
    const-string v3, "IPackageManager 代理已挂上 mPM，getPackageInfo 会返回改写后的 PackageInfo"
    invoke-static {v3}, @DESC@->log(Ljava/lang/String;)V
    return-void
    :fail
    const-string v3, "拿不到 IPackageManager，代理档跳过"
    invoke-static {v3}, @DESC@->log(Ljava/lang/String;)V
    return-void
    :catch_0
    move-exception v0
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {v1}, @DESC@->log(Ljava/lang/String;)V
    return-void
.end method
'''

_PROXY_TEMPLATE = '''\
# 由 utils/SigHook.py 生成：PackageManager 代理档（opt-in，strategy='proxy'）
# 代理的是 IPackageManager（接口），PackageManager 是抽象类代理不了。
.class public final @PROXY@
.super Ljava/lang/Object;
.implements Ljava/lang/reflect/InvocationHandler;

.field private final real:Ljava/lang/Object;

.method public constructor <init>(Ljava/lang/Object;)V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    iput-object p1, p0, @PROXY@->real:Ljava/lang/Object;
    return-void
.end method

.method public invoke(Ljava/lang/Object;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;
    .locals 4
    :try_start_0
    invoke-virtual {p2}, Ljava/lang/reflect/Method;->getName()Ljava/lang/String;
    move-result-object v0
    iget-object v1, p0, @PROXY@->real:Ljava/lang/Object;
    invoke-virtual {p2, v1, p3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v1
    if-nez v0, :ret
    const-string v2, "getPackageInfo"
    invoke-virtual {v0, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v2
    if-nez v2, :ret
    if-nez v1, :ret
    instance-of v2, v1, Landroid/content/pm/PackageInfo;
    if-nez v2, :ret
    check-cast v1, Landroid/content/pm/PackageInfo;
    sget-object v2, @DESC@->CERT:[B
    invoke-static {v1, v2}, @DESC@->patchPi(Landroid/content/pm/PackageInfo;[B)V
    :ret
    return-object v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0
    :catch_0
    move-exception v0
    const/4 v0, 0x0
    return-object v0
.end method
'''


def _fill_proxy(text, common):
    """把 @DESC@/@PROXY@ 之类占位换成实际描述符。

    proxy 模板里全是 smali 花括号，走 str.format 会炸，所以单独用 @TOKEN@。
    """
    for key, token in (("@PROXY@", common.get("proxy_descriptor", "")),
                       ("@DESC@", common.get("descriptor", ""))):
        text = text.replace(key, token)
    return text


def _render_sig(common, cert_b64, want_proxy=False):
    if cert_b64:
        body = [
            '    const/4 v0, 0x%x' % len(cert_b64),
            '    new-array v0, v0, [Ljava/lang/String;',
        ]
        for idx, tok in enumerate(cert_b64):
            body.append('    const/4 v1, 0x%x' % idx)
            body.append('    const-string v2, "%s"' % tok)
            body.append('    aput-object v2, v0, v1')
        body.append('    return-object v0')
        cert_body = '\n'.join(body)
    else:
        cert_body = ('    # 没有 DER 候选：返回空数组，运行时只记录当前证书\n'
                     '    const/4 v0, 0x0\n'
                     '    new-array v0, v0, [Ljava/lang/String;\n'
                     '    return-object v0')

    fmt = dict(common)
    fmt['cert_body'] = cert_body
    fmt['proxy_call'] = ('    invoke-static {p0}, %s->runProxy(Landroid/content/Context;)V\n'
                         % common['descriptor']) if want_proxy else ''
    text = _fill_proxy(_SIG_TEMPLATE.format(**fmt), fmt)
    if want_proxy:
        text += _fill_proxy(_PROXY_INSTALL, fmt)
    return text


def _render_proxy(common):
    return _fill_proxy(_PROXY_TEMPLATE, common)


if __name__ == '__main__':
    import json
    import sys

    _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    exp = {}
    if len(sys.argv) > 2 and os.path.isdir(sys.argv[2]):
        from utils import SigScan  # type: ignore
        exp = SigScan.Scan(sys.argv[2])['expected_digests']
    res = Build(sys.argv[1] if len(sys.argv) > 1 else os.path.join(_root, 'out'),
                {'package': 'com.demo.hook'}, expected=exp, strategy='proxy')
    print(json.dumps(res, ensure_ascii=False, indent=2))
