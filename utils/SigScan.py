#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
SigScan —— 宿主自带签名校验的静态扫描（3.0 新增）

`ApkVerifier` 只回答「这个 APK 的签名合法吗」，回答不了「这个 App 自己会不会
发现签名变了」。重打包后真正杀进程的是宿主自己的校验代码，典型三种写法：

  1. `getPackageInfo(pkg, GET_SIGNATURES).signatures[0].toByteArray()` 再和
     内置的证书字节 / hash / base64 比对；
  2. `MessageDigest.getInstance("SHA-256")` 把某个 class 文件的 hash 和常量比；
  3. `PackageInfo.signatures[0].hashCode()` 直接比 int（省掉字节比较）。

本模块干两件事，都是纯 Python、不依赖 baksmali 就能跑：

  * `Scan()` 逐个 dex 解析字符串池 + class_defs + class_data + code_item，
    把命中关键词的字符串常量**按「哪个类的方法里真的 const-string 引用了它」
    归位**——这是引用关系，不是寄存器级数据流，别当数据流用；
  * 顺带把字符串池里像「摘要/证书」的常量捞出来，作为运行时 hook 的
    `expected_digests` 候选（`SigHook.Build(expected=...)` 直接用）。

解析到的东西（全部按 dex 规范手写，见 `https://source.android.com/docs/core/runtime/dex-format`）：

  header(0x70) -> string_ids -> string_data / type_ids -> class_defs
  -> class_data_item -> encoded_method -> code_item -> insns

性能：单 dex 上限 200MB；字符串池一次性 mmap 读取，关键词用预编译正则；
指令扫描只在「本 dex 确有命中字符串」时进行，且超过 `WALK_MAX` 的巨 dex 会
跳过指令级归属、退回「只报字符串 + 类名就近归属」，并在 notes 里写明。
"""
import base64
import hashlib
import json
import mmap
import os
import re
import struct
import sys

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
MAX_DEX = 200 * 1024 * 1024      # 单 dex 上限（超过直接跳过，防 O(n^2) 卡死）
WALK_MAX = 64 * 1024 * 1024      # 超过此大小不做指令级归属（纯 Python 太慢）
BAKSMALI_MAX = 12 * 1024 * 1024  # 超过此大小不调 baksmali（可选增强，仅小 dex）
MAX_STRINGS = 3_000_000          # 字符串池上限（畸形/巨 dex 保护）
MAX_METHODS = 1_000_000          # method_ids/field_ids 表上限（同理）
DIGEST_CAP = 64                  # 每类候选值最多保留多少条

# 关键词 -> kind。**顺序即优先级**：同一个方法里同时出现 signatures 和
# getPackageInfo 时，这个方法本质是「读签名」，所以 signatures 排在前面。
KEYWORD_KIND = (
    ('signinginfo', 'signinginfo'),
    ('getapkcontentssigners', 'signinginfo'),
    ('signatures', 'signatures'),
    ('getpackagesignatures', 'signatures'),
    ('getpackageinfo', 'getPackageInfo'),
    ('x509certificate', 'certificate'),
    ('checksignature', 'certificate'),
    ('verifysignature', 'certificate'),
    ('certificate', 'certificate'),
    ('messagedigest', 'digest'),
    ('sha-256', 'digest'),
    ('sha256', 'digest'),
    ('sha1', 'digest'),
    ('md5', 'digest'),
)

# 字符串池里「像摘要/证书」的常量：40+ 的 base64 字母表连续串，两侧做边界约束，
# 避免把长标识符切一半当成候选。
RE_BLOB = re.compile(rb'(?<![0-9A-Za-z+/])[0-9A-Za-z+/]{40,}={0,2}(?![0-9A-Za-z+/=])')
RE_HEX = re.compile(rb'^[0-9A-Fa-f]+$')
HEXDIGITS = b'0123456789abcdefABCDEF'

# dex 指令宽度表（单位：16-bit code unit）。只影响「跳过多少条指令」，
# 不解析操作数，所以不需要区分同 opcode 的不同格式。
_WIDTH = [1] * 256


def _build_width_table():
    w = _WIDTH
    for op, size in (
        (0x02, 2), (0x03, 3), (0x05, 2), (0x06, 3), (0x08, 2), (0x09, 3),
        (0x13, 2), (0x14, 3), (0x15, 2), (0x16, 2), (0x17, 3), (0x18, 5),
        (0x19, 2), (0x1a, 2), (0x1b, 3), (0x1c, 2), (0x1f, 2), (0x20, 2),
        (0x22, 2), (0x23, 2), (0x24, 3), (0x25, 3), (0x26, 3), (0x29, 2),
        (0x2a, 3), (0x2b, 3), (0x2c, 3), (0x2d, 2), (0x2e, 2), (0x2f, 2),
        (0x30, 2), (0x31, 2), (0xfa, 4), (0xfb, 4), (0xfc, 3), (0xfd, 3),
        (0xfe, 2), (0xff, 2),
    ):
        w[op] = size
    for op in range(0x32, 0x3e):    # if-* 系列
        w[op] = 2
    for op in range(0x44, 0x6e):    # aget/aput/iget/iput/sget/sput
        w[op] = 2
    for op in range(0x6e, 0x73):    # invoke-*
        w[op] = 3
    for op in range(0x74, 0x79):    # invoke-*/range
        w[op] = 3
    for op in range(0x90, 0xb0):    # 二元运算
        w[op] = 2
    for op in range(0xd0, 0xe3):    # lit16 / lit8
        w[op] = 2


_build_width_table()


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _uleb(data, pos):
    """读 uleb128，返回 (值, 新偏移)。"""
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError('uleb128 越界')
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 35:
            raise ValueError('uleb128 过长')


def _mutf8(raw):
    """解码 dex 的 MUTF-8。只处理最常见的补充平面代理对失败情况（用 replace 兜底）。"""
    if b'\xc0\x80' in raw:
        raw = raw.replace(b'\xc0\x80', b'\x00')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('utf-8', 'replace')
    return text.replace('\x00', '')


def _read_strings(data, string_ids_off, string_ids_size):
    """按 string_ids 表解出全部字符串。mmap 切片 + bytes.find 找终止符，避免 O(n^2)。"""
    out = []
    total = min(string_ids_size, MAX_STRINGS)
    for idx in range(total):
        pos = string_ids_off + idx * 4
        if pos + 4 > len(data):
            break
        off = struct.unpack_from('<I', data, pos)[0]
        if off >= len(data):
            out.append('')
            continue
        # 跳过 uleb128 的 utf16 长度
        p = off
        while p < len(data) and data[p] & 0x80:
            p += 1
        p += 1
        end = data.find(b'\x00', p)
        if end < 0:
            end = len(data)
        out.append(_mutf8(data[p:end]))
    return out


class _Dex(object):
    """一个 dex 的最小结构视图：字符串池 + 类/方法/指令里的字符串引用。"""

    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        self.size = os.path.getsize(path)
        self.strings = []
        self.type_descriptors = []
        self.class_defs = []      # [(descriptor, class_data_off, methods...)]
        self.notes = []

    # -- 头部 ---------------------------------------------------------------
    def load(self):
        """mmap 整个 dex 并解析各表。

        注意：mmap 必须活到「类/方法/指令」都读完为止，所以这里**不**关闭，
        由调用方用完显式 `close()`（或 with 语句）。曾经在这里 close 过，
        结果 `methods()` 全空——因为读 mmap 抛 ValueError 被兜底异常吞掉了。
        """
        with open(self.path, 'rb') as fp:
            self._map = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        self._parse(self._map)

    def close(self):
        data = getattr(self, '_map', None)
        if data is not None:
            try:
                data.close()
            except (BufferError, ValueError):
                pass
            self._map = None

    def _parse(self, data):
        if len(data) < 0x70:
            raise ValueError('文件太短，不是 dex')
        magic = bytes(data[:8])
        if magic[:4] != b'dex\n' or magic[7:8] != b'\x00':
            raise ValueError('不是 dex（magic=%r，可能被加固/加密）' % magic[:8])
        self.version = magic[4:7].decode('ascii', 'replace')   # 035/037/038/039
        endian = struct.unpack_from('<I', data, 0x28)[0]
        if endian != 0x12345678:
            raise ValueError('不支持的 dex 字节序 0x%08x' % endian)
        header_size = struct.unpack_from('<I', data, 0x24)[0]
        if header_size < 0x70:
            raise ValueError('dex header_size=0x%x 异常' % header_size)

        str_size, str_off = struct.unpack_from('<II', data, 0x38)
        type_size, type_off = struct.unpack_from('<II', data, 0x40)
        cd_size, cd_off = struct.unpack_from('<II', data, 0x60)

        if str_off + str_size * 4 > len(data) or cd_off + cd_size * 32 > len(data):
            raise ValueError('dex 表偏移越界（截断的 dex？）')

        self.strings = _read_strings(data, str_off, str_size)

        # type_ids: 每个 4 字节，指向 string_ids 下标
        types = []
        self._type_str_idx = []
        for idx in range(type_size):
            pos = type_off + idx * 4
            sidx = struct.unpack_from('<I', data, pos)[0]
            self._type_str_idx.append(sidx)
            types.append(self.strings[sidx] if sidx < len(self.strings) else '')
        self.type_descriptors = types

        # class_defs: 每个 32 字节，第一个 u32 是 class_idx -> type_ids -> string_ids
        for idx in range(cd_size):
            pos = cd_off + idx * 32
            class_idx, _access, _super, _ifaces, _src, _anno, cdata_off, _sv = \
                struct.unpack_from('<IIIIIIII', data, pos)
            desc = types[class_idx] if class_idx < len(types) else ''
            self.class_defs.append((desc, cdata_off))

        self._data = data  # 指令扫描时还需要用；由调用方在 close 前用完

    # -- 类方法 -------------------------------------------------------------
    def methods(self):
        """生成 (类描述符, 方法名, code_off)。解析 class_data_item。"""
        data = self._data
        for desc, cdata_off in self.class_defs:
            if not cdata_off:
                continue
            try:
                pos = cdata_off
                sf, pos = _uleb(data, pos)
                inf, pos = _uleb(data, pos)
                dm, pos = _uleb(data, pos)
                vm, pos = _uleb(data, pos)
                for _ in range(sf + inf):        # 跳过 encoded_field
                    _, pos = _uleb(data, pos)
                    _, pos = _uleb(data, pos)
                total = dm + vm
                method_idx = 0
                for _ in range(total):
                    # method_idx 是「与上一个方法的差」，要累加，别拿 diff 当索引
                    midx_diff, pos = _uleb(data, pos)
                    method_idx += midx_diff
                    _flags, pos = _uleb(data, pos)
                    code_off, pos = _uleb(data, pos)
                    yield desc, self._method_name(method_idx), code_off
            except (ValueError, IndexError, struct.error):
                continue

    def _method_name(self, method_idx):
        if not hasattr(self, '_method_names'):
            self._method_names = self._read_method_names()
        names = self._method_names
        return names[method_idx] if method_idx < len(names) else '?'

    def _read_method_names(self):
        data = self._data
        size, off = struct.unpack_from('<II', data, 0x58)
        names = []
        for idx in range(min(size, MAX_STRINGS)):
            pos = off + idx * 8
            if pos + 8 > len(data):
                break
            _cls, _proto, name_idx = struct.unpack_from('<HHI', data, pos)
            names.append(self.strings[name_idx] if name_idx < len(self.strings) else '?')
        return names

    # -- 指令 ---------------------------------------------------------------
    # -- id 表：把 type/method/field 引用还原成字符串池下标 -------------------
    def _id_table(self, header_off, size_hint):
        """读 method_ids(0x58) / field_ids(0x50) 表，返回 [(类 type_idx, 名字 str_idx)]。"""
        data = self._map
        size, off = struct.unpack_from('<II', data, header_off)
        size = min(size, MAX_STRINGS, size_hint)
        rows = []
        for idx in range(size):
            pos = off + idx * 8
            if pos + 8 > len(data):
                break
            cls_type, _mid, name_idx = struct.unpack_from('<HHI', data, pos)
            rows.append((cls_type, name_idx))
        return rows

    def _method_ids(self):
        if not hasattr(self, '_midx_rows'):
            self._midx_rows = self._id_table(0x58, MAX_METHODS)
        return self._midx_rows

    def _field_ids(self):
        if not hasattr(self, '_fidx_rows'):
            self._fidx_rows = self._id_table(0x50, MAX_METHODS)
        return self._fidx_rows

    def type_string_idx(self, type_idx):
        """type_ids[type_idx] -> string_ids 下标（越界返回 None）。"""
        if type_idx < len(self._type_str_idx):
            return self._type_str_idx[type_idx]
        return None

    def id_string_idxs(self, rows, row_idx):
        """method_id/field_id 一行 -> [名字字符串下标, 所属类描述符字符串下标]。"""
        if row_idx >= len(rows):
            return ()
        out = []
        cls_type, name_idx = rows[row_idx]
        if name_idx < len(self.strings):
            out.append(name_idx)
        tsidx = self.type_string_idx(cls_type)
        if tsidx is not None and tsidx != name_idx:
            out.append(tsidx)
        return out

    def code_insns(self, code_off):
        """读 code_item 的 insns（u16 列表）。越界返回 None。"""
        data = self._data
        if not code_off or code_off + 16 > len(data):
            return None
        try:
            insns_size = struct.unpack_from('<I', data, code_off + 12)[0]
        except struct.error:
            return None
        start = code_off + 16
        end = start + insns_size * 2
        if insns_size == 0 or end > len(data):
            return None
        return struct.unpack_from('<%dH' % insns_size, data, start)


def _iter_refs(dex, insns):
    """收集一条方法里「引用了哪些字符串池条目」的下标。

    覆盖三类引用，都是 dex 里真实存在的引用关系（不是数据流）：
      * ``const-string`` / ``const-string/jumbo`` 的字面量
      * ``invoke-*`` 的 method_id -> 方法名 + 声明类描述符
      * ``iget/iput/sget/sput`` 的 field_id -> 字段名 + 所属类描述符
      * ``const-class/new-instance/check-cast/instance-of/new-array/filled-new-array``
        的 type_id -> 类型描述符
    所以「方法里调了 getPackageInfo」或「方法里 cast 了 X509Certificate」都能归到它头上。
    没有寄存器传播、没有常量折叠——别当数据流。
    """
    n = len(insns)
    i = 0
    width = _WIDTH
    while i < n:
        unit = insns[i]
        op = unit & 0xFF
        if op == 0x1a:                       # const-string
            if i + 1 < n:
                yield insns[i + 1]
            i += 2
            continue
        if op == 0x1b:                       # const-string/jumbo
            if i + 2 < n:
                yield insns[i + 1] | (insns[i + 2] << 16)
            i += 3
            continue
        if unit == 0x0100:                   # packed-switch-payload
            size = insns[i + 1] if i + 1 < n else 0
            i += 4 + size * 2
            continue
        if unit == 0x0200:                   # sparse-switch-payload
            size = insns[i + 1] if i + 1 < n else 0
            i += 2 + size * 4
            continue
        if unit == 0x0300:                   # fill-array-data-payload
            width_ = insns[i + 1] if i + 1 < n else 1
            size = 0
            if i + 3 < n:
                size = insns[i + 2] | (insns[i + 3] << 16)
            i += 4 + (size * width_ + 1) // 2
            continue
        if 0x6e <= op <= 0x72 or 0x74 <= op <= 0x78 or op in (0xfa, 0xfb):
            if i + 1 < n:                    # invoke-*
                for sidx in dex.id_string_idxs(dex._method_ids(), insns[i + 1]):
                    yield sidx
        elif 0x52 <= op <= 0x58 or 0x60 <= op <= 0x6d:
            if i + 1 < n:                    # iget/iput/sget/sput
                for sidx in dex.id_string_idxs(dex._field_ids(), insns[i + 1]):
                    yield sidx
        elif op in (0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25):
            if i + 1 < n:                    # 类型引用
                sidx = dex.type_string_idx(insns[i + 1])
                if sidx is not None:
                    yield sidx
        i += width[op]


# ---------------------------------------------------------------------------
# 归属：关键词命中的字符串 -> 类/方法
# ---------------------------------------------------------------------------
def _kind_of(text_lower):
    for key, kind in KEYWORD_KIND:
        if key in text_lower:
            return kind
    return None


def _attribute_by_insns(dex, hit_map):
    """返回 {(class_desc, method): [keyword 字符串...]}；靠指令里的 const-string 引用。"""
    found = {}
    for desc, name, code_off in dex.methods():
        insns = dex.code_insns(code_off)
        if not insns:
            continue
        for sidx in _iter_refs(dex, insns):
            if sidx in hit_map:
                key = (desc, name)
                bucket = found.setdefault(key, [])
                text = hit_map[sidx]
                if text not in bucket:
                    bucket.append(text)
    return found


def _attribute_by_baksmali(path, java):
    """可选增强：baksmali 反汇编后按 .class/.method 上下文抓 const-string。"""
    import tempfile
    import shutil
    try:
        from utils import Tools  # type: ignore
    except Exception:  # noqa: BLE001
        try:
            import Tools  # type: ignore
        except Exception:  # noqa: BLE001
            return None, 'baksmali 不可用（Tools 导入失败）'
    tmp = tempfile.mkdtemp(prefix='sigscan_')
    try:
        Tools.dex2smali(path, tmp, java=java, timeout=900)
        found = {}
        for root, _dirs, files in os.walk(tmp):
            for fname in files:
                if not fname.endswith('.smali'):
                    continue
                cls = None
                method = None
                try:
                    with open(os.path.join(root, fname), 'r', encoding='utf-8',
                              errors='replace') as fp:
                        for line in fp:
                            if line.startswith('.class '):
                                cls = line.split()[-1]
                            elif line.startswith('.method '):
                                method = line.split()[-1].split('(')[0]
                            elif 'const-string' in line:
                                quot = line.find('"')
                                if quot > 0 and line.rstrip().endswith('"'):
                                    text = line[quot + 1:-2].strip()
                                    if _kind_of(text.lower()):
                                        found.setdefault((cls, method), []).append(text)
                except OSError:
                    continue
        return found, ''
    except Exception as exc:  # noqa: BLE001
        return None, 'baksmali 归属失败: %s' % exc
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# expected_digests
# ---------------------------------------------------------------------------
# PKCS#7（META-INF/*.RSA|DSA|EC）里内嵌的 X.509 证书：找「包头是 SEQUENCE、
# 且带 sha256WithRSA / sha1WithRSA / ecdsa-with-SHA256 OID」的那一段。够用，不引 ASN.1 库。
_OID_SIGS = (
    b'\x06\x09*\x86H\x86\xf7\x0d\x01\x01\x0b',
    b'\x06\x09*\x86H\x86\xf7\x0d\x01\x01\x05',
    b'\x06\x08*\x86H\xce\x3d\x04\x03\x02',
)


def _der_seq_len(data, pos):
    """返回 (内容起点, 总长度)；不是合法 DER 就 (None, 0)。"""
    if pos + 4 > len(data) or data[pos] != 0x30:
        return None, 0
    b1 = data[pos + 1]
    if b1 & 0x80:
        n = b1 & 0x7f
        if n == 0 or n > 3 or pos + 2 + n > len(data):
            return None, 0
        length = int.from_bytes(data[pos + 2:pos + 2 + n], 'big')
        head = 2 + n
    else:
        length = b1
        head = 2
    total = head + length
    if total <= head or pos + total > len(data):
        return None, 0
    return pos + head, total


def cert_from_meta(apkdir):
    """从解包目录 META-INF/*.RSA|DSA|EC 里抠签名证书 DER，找不到返回 None。"""
    if not apkdir:
        return None
    meta = os.path.join(apkdir, 'META-INF')
    if not os.path.isdir(meta):
        return None
    try:
        names = [n for n in os.listdir(meta)
                 if n.lower().endswith(('.rsa', '.dsa', '.ec'))]
    except OSError:
        return None
    for name in sorted(names):
        try:
            with open(os.path.join(meta, name), 'rb') as fp:
                blob = fp.read(8 << 20)
        except OSError:
            continue
        pos = blob.find(b'\x30\x82')
        while pos >= 0:
            body, total = _der_seq_len(blob, pos)
            cand = blob[pos:pos + total]
            if (body is not None and total > 64
                    and cand[body - pos:body - pos + 2] == b'\x30\x82'
                    and any(oid in cand for oid in _OID_SIGS)):
                return cand
            pos = blob.find(b'\x30\x82', pos + 1)
    return None


def _digests_from_strings(strings, notes):
    """从 dex 字符串池里捞「宿主期望值」候选。

    规则（都要求两侧是边界，避免把长标识符切一半）：
      * 64 位 hex        -> sha256_hex（最常见：MessageDigest 结果转 hex 比对）
      * 40 位 hex        -> sha1_hex
      * 43 字符 + '='    -> base64（32 字节摘要的 base64 形态）
      * >=60 字符 base64 且解码后以 0x30 开头 -> base64（DER 证书本体）
      * >=96 位 hex      -> raw_hex_prefix（DER 证书的 hex 形态）
    """
    out = {'sha256_hex': [], 'sha1_hex': [], 'base64': [], 'raw_hex_prefix': []}
    seen = set()
    for text in strings:
        if len(text) < 40:
            continue
        try:
            blob = text.encode('utf-8', 'replace')
        except Exception:  # noqa: BLE001
            continue
        for match in RE_BLOB.finditer(blob):
            tok = match.group(0)
            low = tok.lower()
            if low in seen:
                continue
            if RE_HEX.match(tok):
                n = len(tok)
                if n == 64:
                    bucket = 'sha256_hex'
                elif n == 40:
                    bucket = 'sha1_hex'
                elif n >= 96:
                    bucket = 'raw_hex_prefix'
                else:
                    continue
                if len(out[bucket]) < DIGEST_CAP:
                    out[bucket].append(low.decode('ascii'))
                    seen.add(low)
                continue
            # base64：44 字符（32 字节摘要，常带一个 '='）、43 字符无 padding，
            # 或者更长的 DER 证书（0x30 开头 = ASN.1 SEQUENCE）
            if len(tok) % 4 == 1:          # mod 4 == 1 不是合法 base64 长度
                continue
            if len(tok) < 40:
                continue
            try:
                import base64 as _b64
                raw = _b64.b64decode(tok + b'=' * (-len(tok) % 4), validate=False)
            except Exception:  # noqa: BLE001
                continue
            if not raw:
                continue
            if len(raw) == 32:
                bucket = 'base64'
            elif raw[:1] == b'\x30' and len(raw) >= 32:
                # DER 证书本体，或只嵌了 DER 前缀（MIIB... = 0x30 0x82 ...）
                bucket = 'base64'
            else:
                continue
            if len(out[bucket]) < DIGEST_CAP:
                out[bucket].append(tok.decode('ascii'))
                seen.add(tok)
    if not any(out.values()):
        notes.append('字符串池里没有发现 64/40 位 hex、32 字节 base64 或 DER 形态常量')
    return out


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------
def _dex_sort_key(name):
    base = os.path.basename(name).lower()
    m = re.match(r'^classes(\d*)\.dex$', base)
    if m:
        return (0, int(m.group(1) or 1), base)
    return (1, 0, base)


def Scan(apkdir, java=None):
    """扫描已解包 APK 目录，找宿主的签名校验点。

    :param apkdir: 解包目录（含 AndroidManifest.xml、classes*.dex）；也可以直接给 .apk，内部走 ApkZipper.safe_extract 解到临时目录
    :param java: 可选，java 可执行路径；给了就用 baksmali 做归属增强（小 dex）
    :return: dict(sites/expected_digests/count/scanned_dexes/ok/notes)
    """
    result = {
        'sites': [],
        'expected_digests': {'sha256_hex': [], 'sha1_hex': [],
                             'base64': [], 'raw_hex_prefix': []},
        'count': 0,
        'scanned_dexes': [],
        'ok': False,
        'notes': [],
    }
    notes = result['notes']

    if apkdir and os.path.isfile(str(apkdir)):
        # 方便直接喂 .apk：解到临时目录再扫，扫完删掉
        import shutil
        import tempfile
        tmpdir = tempfile.mkdtemp(prefix='sigscan_apk_')
        try:
            try:
                from .ApkZipper import safe_extract
            except ImportError:
                from ApkZipper import safe_extract  # type: ignore
            safe_extract(apkdir, tmpdir)
            notes.append('已把 %s 解包到临时目录扫描' % os.path.basename(str(apkdir)))
            inner = Scan(tmpdir, java=java)
            inner['notes'] = notes + inner['notes']
            return inner
        except Exception as exc:  # noqa: BLE001 - 解包失败也只写 notes
            notes.append('解包 APK 失败: %s' % exc)
            return result
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    if not apkdir or not os.path.isdir(apkdir):
        notes.append('目录不存在: %r' % (apkdir,))
        return result
    if not os.path.isfile(os.path.join(apkdir, 'AndroidManifest.xml')):
        notes.append('目录里没有 AndroidManifest.xml（可能不是解包后的 APK 根目录）')

    dex_paths = []
    try:
        for fname in os.listdir(apkdir):
            if fname.lower().endswith('.dex'):
                dex_paths.append(os.path.join(apkdir, fname))
    except OSError as exc:
        notes.append('列目录失败: %s' % exc)
        return result
    dex_paths.sort(key=lambda p: _dex_sort_key(os.path.basename(p)))

    if not dex_paths:
        notes.append('没有找到 dex：dex 可能被加固/加密（assets 里的 .bin），'
                     '本模块只扫明文 dex')
        return result

    all_strings = []
    sites = []
    dex_ok = 0
    dex_bad = 0

    for path in dex_paths:
        name = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_DEX:
                notes.append('%s 超过 %dMB 上限，已跳过' % (name, MAX_DEX >> 20))
                dex_bad += 1
                continue
            dex = _Dex(path)
            dex.load()
        except Exception as exc:  # noqa: BLE001
            notes.append('%s 解析失败: %s' % (name, exc))
            dex_bad += 1
            continue

        dex_ok += 1
        result['scanned_dexes'].append(name)
        strings = dex.strings
        all_strings.extend(strings)
        notes.append('%s: 版本=%s, 字符串=%d, 类=%d' % (
            name, dex.version, len(strings), len(dex.class_defs)))

        # 1) 关键词命中
        hit_map = {}
        for idx, text in enumerate(strings):
            if len(text) < 6:
                continue
            low = text.lower()
            kind = _kind_of(low)
            if kind:
                hit_map[idx] = (text, kind)
        if not hit_map:
            continue

        # 2) 归属：纯 Python 指令扫描优先（含 method/field/type 引用），
        #    baksmali 只当指令扫描归不出来时的兜底
        attrib = None
        attrib_source = 'insns'
        if dex.size > WALK_MAX:
            notes.append('%s: %.1fMB 超过指令扫描上限，只做字符串级报告，'
                         '不做类/方法归属' % (name, dex.size / 1048576.0))
            attrib = {}
        else:
            attrib = _attribute_by_insns(dex, {k: v[0] for k, v in hit_map.items()})
        # 指令扫描一个都没归上（code_item 被裁/加固壳的畸形 dex）时，才退 baksmali
        if not attrib and java and dex.size <= BAKSMALI_MAX:
            attrib, err = _attribute_by_baksmali(path, java)
            if attrib is not None:
                attrib_source = 'baksmali'
                if err:
                    notes.append(err)
        notes.append('%s: 关键词命中 %d 条字符串，归属方式=%s' % (
            name, len(hit_map), attrib_source))

        # 3) 生成 sites
        emitted = 0
        for (cls, method), texts in sorted(attrib.items(), key=lambda kv: str(kv[0])):
            for text in texts:
                kind = _kind_of(text.lower())
                if not kind:
                    continue
                sites.append({
                    'dex': name,
                    'class': (cls or '').strip('L;'),
                    'method': method,
                    'kind': kind,
                    'evidence': text[:120],
                })
                emitted += 1
        if hit_map and not emitted:
            # 命中了字符串但没有任何方法 const-string 引用它（可能来自注解/静态值）
            for idx, (text, kind) in list(hit_map.items())[:20]:
                sites.append({
                    'dex': name,
                    'class': '',
                    'method': None,
                    'kind': kind,
                    'evidence': text[:120],
                })
            notes.append('%s: 有命中字符串但无法归到方法（静态近似，'
                         '未做指令级数据流），class 留空' % name)

        # 4) 候选摘要
        dig = _digests_from_strings(strings, notes)
        for key in result['expected_digests']:
            for value in dig[key]:
                if value not in result['expected_digests'][key]:
                    result['expected_digests'][key].append(value)

        dex.close()

    # 去重（同一站点可能在多个 dex 里重复出现，保留 dex 区分，故只删完全相同的）
    seen = set()
    uniq = []
    for site in sites:
        key = (site['dex'], site['class'], site['method'], site['kind'], site['evidence'])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(site)
    result['sites'] = uniq
    result['count'] = len(uniq)

    # 5) 本 APK 自己的签名证书指纹（= SigHook 里 cert_sha256 的来源）
    try:
        der = cert_from_meta(apkdir)
        if der:
            result['expected_digests']['apk'] = hashlib.sha256(der).hexdigest()
            result['expected_digests']['apk_sha1'] = hashlib.sha1(der).hexdigest()
            result['expected_digests']['apk_der'] = base64.b64encode(der).decode()
            notes.append('META-INF 里取出 APK 证书 DER %dB，sha256=%s…'
                         % (len(der), result['expected_digests']['apk'][:16]))
        else:
            notes.append('没在 META-INF 找到签名证书（未签名或只 v2/v3 签名）')
    except Exception as exc:  # noqa: BLE001
        notes.append('取 APK 证书指纹失败: %s' % exc)
    result['ok'] = dex_ok > 0 and dex_bad == 0
    if dex_ok == 0:
        result['ok'] = False
        notes.append('没有任何 dex 解析成功：dex 大概率被加固/加密，需先脱壳')
    elif not uniq:
        notes.append('未发现签名校验特征代码（不排除在 native 层或动态加载的 dex 里）')
    return result


def PrintReport(result):
    """人话版输出，方便接进 main.py 的 rich 打印。"""
    print('签名校验扫描: %s' % ('OK' if result['ok'] else 'FAIL'))
    print('  扫描 dex : %s' % (', '.join(result['scanned_dexes']) or '(无)'))
    print('  校验点   : %d' % result['count'])
    for site in result['sites'][:40]:
        print('    [%s] %s->%s (%s) %s' % (
            site['dex'], site['class'] or '?', site['method'] or '?',
            site['kind'], site['evidence']))
    dig = result['expected_digests']
    for key in ('sha256_hex', 'sha1_hex', 'base64', 'raw_hex_prefix'):
        values = dig.get(key) or []
        if values:
            print('  %-14s: %d 条, 例 %s' % (key, len(values), values[0][:72]))
    for note in result['notes']:
        print('  说明     : %s' % note)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('usage: SigScan.py <已解包目录 | apk>  [--java <java 路径>]')
        raise SystemExit(0)
    _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _root not in sys.path:
        sys.path.insert(0, _root)   # 让 `from utils import ApkZipper` 可用
    target = sys.argv[1]
    java_bin = None
    if '--java' in sys.argv:
        java_bin = sys.argv[sys.argv.index('--java') + 1]
    tmp = None
    if os.path.isfile(target) and target.lower().endswith('.apk'):
        import tempfile
        import shutil
        try:
            try:
                from utils import ApkZipper  # type: ignore
            except Exception:  # noqa: BLE001
                import ApkZipper  # type: ignore
            tmp = tempfile.mkdtemp(prefix='sigscan_apk_')
            ApkZipper.safe_extract(target, tmp)
            target = tmp
        except Exception as exc:  # noqa: BLE001
            print(json.dumps({'ok': False, 'notes': ['解包 APK 失败: %s' % exc]},
                             ensure_ascii=False, indent=2))
            raise SystemExit(1)
    try:
        report = Scan(target, java=java_bin)
        print(json.dumps(report, ensure_ascii=False, indent=2))
    finally:
        if tmp:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)
