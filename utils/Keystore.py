"""签名证书（keystore）管理。

520ApkHook 的产物必须签过名才能装，而「用哪把钥匙」决定了三件事：

* 能不能覆盖安装 —— 同一包名、签名不同 → ``INSTALL_FAILED_UPDATE_INCOMPATIBLE``；
* 会不会被拦 —— Android 7+ 需要 v2 签名，Android 11+ 对 targetSdk 30+ 还要求 v2/v3；
* 会不会翻车 —— 固定用一把全网公开的 keystore 等于把自己的重打包产物暴露给任何人。

所以这里给出四种 profile：

``random``
    默认。每次构建现生成一把新的 RSA 2048 / 10000 天的自签证书，CN 带 8 位随机串，
    文件名也是随机的，口令 24 位随机。同一进程/同一次构建内重复调用会命中缓存复用，
    这样主流程里每个阶段各调一次也不至于产出一堆互不相同的证书。

``play``
    Google Play 要求「上传密钥」有效期至少 25 年，且习惯上把 CN 写成 Android、OU 写成
    Google Play。这里只是**形似**（仍然是我们自签的），用来绕过某些 SDK 对证书
    subject 的软校验，并不是真的 Google 证书。

``self``
    调用方自己给的现成 keystore。v2 的老用户、企业内部分发、要做覆盖安装升级的，
    都走这条。文件不存在直接报错，绝不悄悄换成随机证书（那会导致覆盖安装失败）。

``legacy``
    v2 的老钥匙 ``libs/520.keystore`` + 口令 ``520ApkHook``，保持旧产物可升级。

几个踩过的坑（Windows / PKCS12）：

* ``keytool -genkeypair -storetype PKCS12`` 时如果 ``-keypass`` 与 ``-storepass`` 不同，
  keytool **不报错**（rc=0），只在 stderr 警告 ``Different store and key passwords not
  supported for PKCS12 KeyStores`` 然后忽略 ``-keypass``。结果是「口令看着设置成功、
  实际签名时报密码错」。所以 PKCS12 下我们强制 ``key_pass = ks_pass`` 并且不传
  ``-keypass``；``Tools.apksigner_sign`` 也只在两者不同时才追加 ``--key-pass``。
* keytool 报错文字是本地化的（中文 Windows 上是 GBK），用 ``-J-Duser.language=en``
  把它钉成英文，方便匹配 ``password was incorrect`` 这类关键字。
* 证书 DER 用 ``-exportcert -file`` 落盘再哈希，不要从 stdout 抓——keytool 会把
  提示信息混进 stdout，二进制还会被终端或管道改写行尾。
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time

try:  # 作为包被导入（import utils.Keystore）
    from . import config
    from .Tools import ToolError, resolve, which_java
except ImportError:  # 直接 python utils/Keystore.py 跑
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    from utils import config
    from utils.Tools import ToolError, resolve, which_java

__all__ = [
    'KeystoreError', 'PROFILES', 'Ensure', 'Verify', 'KeytoolCmd',
    'ExportCertSha256', 'DEFAULT_PROFILE',
]

DEFAULT_PROFILE = 'random'
DEFAULT_ALIAS = 'apkhook'
DEFAULT_VALIDITY = 10000
DEFAULT_KEYSIZE = 2048

# 口令字符集：避开 $ & | " ' ` \ 空格等会在 shell / 命令行里被解释的字符。
# 只用 keytool / apksigner 直接吃得到的安全字符。
_PASS_ALPHABET = string.ascii_letters + string.digits + '-_.+@#%='
_WORD_ALPHABET = string.ascii_uppercase + string.digits

# profile → 参数表。dn 里的 {cn} / {o} 会在生成时替换。
PROFILES = {
    'random': {
        'keysize': 2048,
        'validity': 10000,
        'dn': 'CN={cn},OU=ApkHook,O={o},L=Shanghai,ST=Shanghai,C=CN',
        'store_type': 'PKCS12',
    },
    'play': {
        'keysize': 4096,
        'validity': 9125,   # 25 年，Google Play 上传密钥的硬要求
        'dn': 'CN=Android,OU=Google Play,O=Google,L=Mountain View,ST=California,C=US',
        'store_type': 'PKCS12',
    },
    'self': {
        'keysize': None,    # 已有证书，不需要生成参数
        'validity': None,
        'dn': None,
        'store_type': None,
    },
    'legacy': {
        'keysize': None,
        'validity': None,
        'dn': None,
        'store_type': None,
    },
}

# 同一次构建内的复用表：cache_key → 结果 dict
_CACHE = {}


class KeystoreError(ValueError, RuntimeError):
    """keystore 生成/校验失败。

    同时是 ValueError 和 RuntimeError，这样 ``except ValueError``（契约里
    ``profile='self'`` 的用法）和 ``except RuntimeError``（工具链里的习惯写法）
    都能接住。
    """


# ---------------------------------------------------------------- 小工具

def _rand_pass(n=24):
    """生成 n 位随机强口令（secrets，非 random）。"""
    return ''.join(secrets.choice(_PASS_ALPHABET) for _ in range(n))


def _seeded(n, alphabet, seed, salt=''):
    """按 seed 派生固定字符串：同一个 seed 重复构建必须能重新打开同一张证书。

    用 sha256(seed|salt|counter) 逐字节取模，避免依赖 random 的全局状态。
    """
    import hashlib
    out = []
    counter = 0
    while len(out) < n:
        digest = hashlib.sha256(
            ('%s|%s|%d' % (seed, salt, counter)).encode('utf-8')).digest()
        for byte in digest:
            out.append(alphabet[byte % len(alphabet)])
            if len(out) >= n:
                break
        counter += 1
    return ''.join(out)


def _rand_word(n=8):
    return ''.join(secrets.choice(_WORD_ALPHABET) for _ in range(n))


def _run(args, timeout=300):
    """跑 keytool，返回 (rc, stdout, stderr)，任何异常都降级为空输出。"""
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout)
        return (p.returncode,
                p.stdout.decode('utf-8', 'replace'),
                p.stderr.decode('utf-8', 'replace'))
    except FileNotFoundError:
        raise KeystoreError('找不到 %s，请确认 JDK 已安装且 PATH 里有 keytool' % args[0])
    except subprocess.TimeoutExpired:
        return (124, '', 'keytool 超时（%ss）' % timeout)


def KeytoolCmd(java=None):
    """定位 keytool。

    优先级：``java`` 参数旁边的 bin/keytool → PATH 上的 keytool →
    ``Tools.which_java()`` 旁边的 keytool → ``JAVA_HOME/bin/keytool``。
    """
    exe = 'keytool.exe' if os.name == 'nt' else 'keytool'

    def _sibling(java_exe):
        if not java_exe:
            return None
        d = os.path.dirname(os.path.abspath(java_exe))
        cand = os.path.join(d, exe)
        return cand if os.path.isfile(cand) else None

    got = _sibling(java)
    if got:
        return got
    got = shutil.which('keytool')
    if got:
        return got
    try:
        got = _sibling(which_java(java))
        if got:
            return got
    except Exception:
        pass
    home = os.environ.get('JAVA_HOME')
    if home:
        cand = os.path.join(home, 'bin', exe)
        if os.path.isfile(cand):
            return cand
    raise KeystoreError('keytool 不在 PATH 上，也没有可用的 JAVA_HOME；'
                        '请安装 JDK 或在 --java 指定 java 路径')


def _lang_args():
    # keytool 的全部提示/错误都钉成英文，方便匹配关键字
    return ['-J-Duser.language=en', '-J-Duser.country=US']


def _work_dir(workdir=None):
    """keystore 落在哪：<workdir|config.TestDir>/keystore 。"""
    if workdir:
        base = os.path.abspath(workdir)
    else:
        test_dir = getattr(config, 'TestDir', 'WorkDir') or 'WorkDir'
        try:
            base = resolve(test_dir)
        except Exception:
            base = os.path.abspath(test_dir)
    path = os.path.join(base, 'keystore')
    os.makedirs(path, exist_ok=True)
    return path


def _first_alias(keystore, ks_pass, java=None, store_type=None):
    """从一个已有 keystore 里读出第一个别名（legacy 的 alias 是 appkeystore）。

    注意 ``keytool -list`` 不带 ``-v`` 时 PKCS12 的条目是
    ``appkeystore, Nov 7 2021, PrivateKeyEntry,`` 这种逗号格式，没有
    ``Alias name:`` 前缀，所以这里用 ``-v`` 并两种格式都兜一下。
    """
    kt = KeytoolCmd(java)
    args = [kt] + _lang_args() + ['-list', '-v', '-keystore', keystore,
                                  '-storepass', ks_pass]
    if store_type:
        args += ['-storetype', store_type]
    rc, out, err = _run(args)
    text = out + err
    if rc != 0:
        _raise_bad_pass(text, keystore)
        raise KeystoreError('读取 keystore 失败：%s\n%s' % (keystore, text.strip()[:400]))
    for line in text.splitlines():
        line = line.strip()
        low = line.lower()
        if low.startswith('alias name:'):
            return line.split(':', 1)[1].strip()
        # 非 -v 的逗号格式：<alias>, <date>, PrivateKeyEntry,
        if 'privatekeyentry' in low and ',' in line:
            cand = line.split(',', 1)[0].strip()
            if cand and ' ' not in cand:
                return cand
    return None


def _raise_bad_pass(text, keystore):
    low = text.lower()
    if 'password was incorrect' in low or 'keystore was tampered' in low \
            or 'cannot recover key' in low or 'failed to decrypt' in low:
        msg = next((l.strip() for l in text.splitlines()
                    if 'incorrect' in l.lower() or 'tampered' in l.lower()
                    or 'recover key' in l.lower() or 'decrypt' in l.lower()), '')
        raise KeystoreError('keystore 口令错误：%s（keytool: %s）'
                            % (keystore, msg or 'password was incorrect'))


# ---------------------------------------------------------------- 证书信息

def ExportCertSha256(keystore, alias, ks_pass, java=None, store_type=None):
    """导出证书 DER 并算 SHA-256，顺便带出 subject。

    返回 ``{'sha256','subject','issuer','serial','valid_from','valid_to','der'}``。
    DER 落在临时文件里再读，避免 stdout 混入提示文字 + Windows 行尾改写。
    """
    kt = KeytoolCmd(java)
    name = alias or _first_alias(keystore, ks_pass, java, store_type)
    if not name:
        raise KeystoreError('keystore 里没有可用别名：%s' % keystore)
    fd, der = tempfile.mkstemp(suffix='.der', prefix='apkhook_cert_')
    os.close(fd)
    try:
        args = [kt] + _lang_args() + [
            '-exportcert', '-keystore', keystore, '-alias', name,
            '-storepass', ks_pass, '-file', der,
        ]
        if store_type:
            args += ['-storetype', store_type]
        rc, out, err = _run(args)
        text = out + err
        if rc != 0:
            _raise_bad_pass(text, keystore)
            raise KeystoreError('导出证书失败：%s\n%s' % (keystore, text.strip()[:400]))
        with open(der, 'rb') as f:
            raw = f.read()
        digest = hashlib.sha256(raw).hexdigest()
    finally:
        try:
            os.remove(der)
        except OSError:
            pass

    info = {'sha256': digest, 'subject': None, 'issuer': None,
            'serial': None, 'valid_from': None, 'valid_to': None,
            'der_sha256': digest}
    args = [kt] + _lang_args() + ['-list', '-v', '-keystore', keystore,
                                  '-alias', name, '-storepass', ks_pass]
    if store_type:
        args += ['-storetype', store_type]
    rc, out, err = _run(args)
    for line in (out + err).splitlines():
        line = line.strip()
        for key, field in (('owner:', 'subject'), ('issuer:', 'issuer'),
                           ('serial number:', 'serial')):
            if line.lower().startswith(key):
                info[field] = line.split(':', 1)[1].strip()
        if line.lower().startswith('valid from:'):
            body = line.split(':', 1)[1].strip()
            if ' until: ' in body:
                a, b = body.split(' until: ', 1)
                info['valid_from'] = a.strip()
                info['valid_to'] = b.strip()
    info['alias'] = name
    return info


def Verify(path, ks_pass, alias=None, java=None, store_type=None):
    """校验 keystore 能用：能 list、有私钥、能导出证书。

    返回 ``{'ok':True,'alias','sha256','subject',...}``；口令错会抛 KeystoreError
    （不做静默降级——签名阶段发现口令错，比装不上再回头排查便宜得多）。
    """
    if not os.path.isfile(path):
        raise KeystoreError('keystore 不存在：%s' % path)
    info = ExportCertSha256(path, alias, ks_pass, java, store_type)
    info['ok'] = True
    info['keystore'] = os.path.abspath(path)
    return info


# ---------------------------------------------------------------- 生成

def _genkeypair(keystore, ks_pass, alias, keysize, validity, dn,
                java=None, store_type='PKCS12', timeout=300, startdate=None):
    kt = KeytoolCmd(java)
    args = [kt] + _lang_args() + [
        '-genkeypair', '-noprompt',
        '-keystore', keystore,
        '-alias', alias,
        '-keyalg', 'RSA',
        '-keysize', str(keysize),
        '-validity', str(validity),
        '-dname', dn,
        '-storepass', ks_pass,
    ]
    if startdate:
        # 固定 notBefore：否则同 seed 重建的证书 DER 也会随「现在」而变
        args += ['-startdate', startdate]
    if store_type:
        args += ['-storetype', store_type]
    # PKCS12 不支持独立 keypass：传了也会被忽略并告警，干脆不传，
    # key_pass 在返回值里直接等于 ks_pass。
    rc, out, err = _run(args, timeout=timeout)
    if rc != 0:
        text = ' '.join((out + err).split())
        raise KeystoreError('生成 keystore 失败（rc=%s）：%s' % (rc, text[:400]))
    if not os.path.isfile(keystore):
        raise KeystoreError('keytool 报告成功但文件不存在：%s' % keystore)


def _result(keystore, ks_pass, key_pass, alias, profile, dn, validity,
            created, info):
    abs_path = os.path.abspath(keystore)
    return {
        # 主键
        'keystore': abs_path,
        'ks_pass': ks_pass,
        'key_pass': key_pass,
        'alias': alias,
        'profile': profile,
        'dn': dn,
        'validity_days': validity,
        'created': bool(created),
        'sha256': info.get('sha256'),
        'subject': info.get('subject'),
        'issuer': info.get('issuer'),
        'serial': info.get('serial'),
        'valid_from': info.get('valid_from'),
        'valid_to': info.get('valid_to'),
        # 兼容别名：主流程（apkhook/pipeline.py）按 path/store_pass/valid_days 取值
        'ok': True,
        'path': abs_path,
        'store_pass': ks_pass,
        'valid_days': validity,
        'reason': None,
    }


def Ensure(path=None, profile=DEFAULT_PROFILE, seed=None, force=False,
           alias=DEFAULT_ALIAS, ks_pass=None, key_pass=None, java=None,
           workdir=None, dn=None, validity=None, keysize=None,
           timeout=300):
    """保证有一把可用的签名钥匙，返回统一的结果字典。

    参数
    ----
    path : str|None
        ``self`` 必填（既有 keystore）；``random`` 下给出则是「复用这个路径」。
    profile : {'random','play','self','legacy'}
        见模块说明。默认 ``random``。
    seed : str|None
        ``random`` 的缓存键。同一个 seed 在一次进程内只生成一次。
        ``random`` 不给 seed 时按「整进程一把」处理（键为 ``random:__default__``），
        这样一次构建里多个阶段调用不会各造一把证书。
    force : bool
        忽略缓存与已存在文件，强制重新生成（``self``/``legacy`` 下无效）。
    alias : str
        证书别名，默认 ``apkhook``；``legacy``/``self`` 找不到时会自动改用
        keystore 里真实存在的第一个别名（老文件是 ``appkeystore``）。
    ks_pass / key_pass : str|None
        口令。``random``/``play`` 下不给就自动生成 24 位随机口令；
        ``self`` 下必须给（PKCS12 时 key_pass 会被强制等于 ks_pass）。
    workdir : str|None
        随机证书的落盘根目录，默认 ``<config.TestDir>/keystore/``。

    返回
    ----
    dict: ``keystore, ks_pass, key_pass, alias, profile, dn, validity_days,
    created, sha256, subject, issuer, serial, valid_from, valid_to``
    """
    profile = (profile or DEFAULT_PROFILE).lower()
    if profile not in PROFILES:
        raise KeystoreError('未知 profile: %s（可选 %s）'
                            % (profile, '/'.join(sorted(PROFILES))))
    spec = PROFILES[profile]

    # ---- self / legacy：用既有的文件，不生成
    if profile in ('self', 'legacy'):
        if profile == 'legacy':
            if not path:
                path = getattr(config, 'Keystorefile', 'libs/520.keystore')
                try:
                    path = resolve(path)
                except Exception:
                    path = os.path.abspath(path)
            if ks_pass is None:
                ks_pass = getattr(config, 'KeystorePass', '520ApkHook')
            if key_pass is None:
                key_pass = getattr(config, 'KeyPass', '520ApkHook')
            if not os.path.isfile(path):
                raise KeystoreError('legacy keystore 不存在：%s' % path)
        else:
            if not path:
                raise KeystoreError("profile='self' 必须用 path 指定既有 keystore")
            if not os.path.isfile(path):
                raise KeystoreError('keystore 不存在：%s' % path)
            if ks_pass is None:
                raise KeystoreError("profile='self' 必须同时给出 ks_pass")

        cache_key = ('self', os.path.abspath(path), alias, ks_pass)
        if cache_key in _CACHE and not force:
            hit = dict(_CACHE[cache_key])
            hit['created'] = False
            return hit

        name = alias
        try:
            info = ExportCertSha256(path, name, ks_pass, java, spec['store_type'])
        except KeystoreError as e:
            # 只有「别名不存在」才自动纠正（老文件是 appkeystore）；口令错直接上抛
            if 'alias' not in str(e).lower():
                raise
            real = _first_alias(path, ks_pass, java, spec['store_type'])
            if not real or real == name:
                raise
            name = real
            info = ExportCertSha256(path, name, ks_pass, java, spec['store_type'])
        res = _result(path, ks_pass, key_pass, name, profile, info.get('subject'),
                      None, False, info)
        _CACHE[cache_key] = dict(res)
        return res

    # ---- random / play：生成或复用
    cache_key = (profile, seed if seed is not None else '__default__')
    if path:
        cache_key = (profile, os.path.abspath(path), seed)
    if not force and cache_key in _CACHE:
        hit = dict(_CACHE[cache_key])
        hit['created'] = False           # 复用 → 不是本次新建的
        return hit

    keysize = int(keysize or spec['keysize'])
    validity = int(validity or spec['validity'])
    if ks_pass is None:
        ks_pass = (_seeded(24, _PASS_ALPHABET, seed, 'pass') if seed
                   else _rand_pass(24))
    key_pass = ks_pass                    # PKCS12：单口令

    if path:
        target = os.path.abspath(path)
        os.makedirs(os.path.dirname(target) or '.', exist_ok=True)
    else:
        tag = _rand_word(8).lower()
        root = _work_dir(workdir)
        target = os.path.join(root, '%s_%s.jks' % (profile, tag))

    if dn:
        pass
    elif seed:
        dn = spec['dn'].format(
            cn='ApkHook-%s' % _seeded(8, _WORD_ALPHABET, seed, 'cn'),
            o=_seeded(6, _WORD_ALPHABET, seed, 'o'))
    else:
        dn = spec['dn'].format(cn='ApkHook-%s' % _rand_word(8), o=_rand_word(6))

    if os.path.isfile(target) and not force:
        # 文件已在（同 seed 的第二次进程，或用户给了固定 path）→ 复用并验口令
        info = ExportCertSha256(target, alias, ks_pass, java, spec['store_type'])
        res = _result(target, ks_pass, key_pass, alias, profile, dn, validity,
                      False, info)
        res['dn'] = info.get('subject') or dn
        _CACHE[cache_key] = dict(res)
        return res

    if os.path.isfile(target) and force:
        try:
            os.remove(target)
        except OSError as e:
            raise KeystoreError('无法覆盖已有 keystore：%s（%s）' % (target, e))

    _genkeypair(target, ks_pass, alias, keysize, validity, dn, java,
                spec['store_type'], timeout=timeout,
                startdate=('2020/01/01 00:00:00' if seed else None))
    info = ExportCertSha256(target, alias, ks_pass, java, spec['store_type'])
    res = _result(target, ks_pass, key_pass, alias, profile, dn, validity,
                  True, info)
    _CACHE[cache_key] = dict(res)
    return res


def Forget(seed=None, profile=None):
    """清缓存（测试用）。不给参数就清空全部。"""
    global _CACHE
    if seed is None and profile is None:
        _CACHE = {}
        return
    for k in list(_CACHE):
        if profile is not None and k[0] != profile:
            continue
        if seed is not None and seed not in k:
            continue
        _CACHE.pop(k, None)


def __main__():
    import argparse
    import json

    ap = argparse.ArgumentParser(
        prog='Keystore.py',
        description='520ApkHook 3.0 —— 签名证书生成/校验')
    ap.add_argument('--profile', default=DEFAULT_PROFILE,
                    choices=sorted(PROFILES))
    ap.add_argument('--path', help='既有 keystore（self/legacy 用）')
    ap.add_argument('--pass', dest='ks_pass', help='keystore 口令')
    ap.add_argument('--alias', default=DEFAULT_ALIAS)
    ap.add_argument('--seed', help='random 的缓存键')
    ap.add_argument('--force', action='store_true')
    ap.add_argument('--java', help='java 路径（用来定位 keytool）')
    ap.add_argument('--workdir', help='随机证书落盘根目录')
    ap.add_argument('--json', action='store_true', help='只输出 JSON')
    a = ap.parse_args()

    try:
        res = Ensure(path=a.path, profile=a.profile, seed=a.seed, force=a.force,
                     alias=a.alias, ks_pass=a.ks_pass, java=a.java,
                     workdir=a.workdir)
    except KeystoreError as e:
        print('[!] %s' % e)
        return 2

    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print('profile  : %s' % res['profile'])
        print('keystore : %s' % res['keystore'])
        print('alias    : %s' % res['alias'])
        print('KS pass  : %s' % res['ks_pass'])
        print('KEY pass : %s%s' % (res['key_pass'],
                                   '' if res['key_pass'] == res['ks_pass']
                                   else '  (与 KS 口令不同)'))
        print('subject  : %s' % res['subject'])
        print('validity : %s 天' % (res['validity_days'] or '-'))
        print('sha256   : %s' % res['sha256'])
        print('created  : %s' % ('新建' if res['created'] else '复用'))
    return 0


if __name__ == '__main__':
    sys.exit(__main__())
