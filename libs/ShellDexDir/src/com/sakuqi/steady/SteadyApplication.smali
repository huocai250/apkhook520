.class public Lcom/sakuqi/steady/SteadyApplication;
.super Landroid/app/Application;
.source "SteadyApplication.java"


# static fields
.field public static final TAG:Ljava/lang/String; = "steady"

# static 字段：hidden API 豁免只做一次（失败也只做一次，避免反复触发异常）
.field private static hiddenApiExempted:Z

# v3：落地路径（DexClassLoader / InMemoryDexClassLoader）建出的宿主 ClassLoader。
# 非空表示宿主 dex 没有进 PathClassLoader，bindRealApplication 必须用它加载 app_name，
# 否则 Class.forName 只在系统 ClassLoader 里找，必然 ClassNotFoundException。
.field public static hostLoader:Ljava/lang/ClassLoader;


# instance fields
.field public app_name:Ljava/lang/String;

# 模式 1：payload 的启动类（点号全名，来自 meta-data apkhook_payload）
.field public payload_name:Ljava/lang/String;

.field public keep_name:Ljava/lang/String;

.field delegate:Landroid/app/Application;

.field isBindReal:Z


# direct methods
.method static constructor <clinit>()V
    .locals 3

    :try_start_0
    const-string v0, "steady-lib"

    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    return-void

    :catch_0
    move-exception v0

    const-string v1, "clinit: loadLibrary steady-lib failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method

.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Landroid/app/Application;-><init>()V

    return-void
.end method

# JNI 按名绑定 libsteady-lib.so：方法名与签名不可改
.method public native decrypt([B)[B
.end method


# ------------------------------------------------------------------
# hidden API 豁免：Android 9+ 反射 hidden 成员会被拦，先申请全豁免。
# 任何失败只 log，不抛。静态方法 invoke 时 obj 传 null。
# ------------------------------------------------------------------
.method private static exemptHiddenApi()V
    .locals 9

    sget-boolean v0, Lcom/sakuqi/steady/SteadyApplication;->hiddenApiExempted:Z

    # 已经豁免过（true）才返回；null 首次进来必须继续往下走。
    # 原写法 if-eqz 会在「未豁免」时直接 return，等于豁免永远不生效。
    if-nez v0, :ret

    const/4 v0, 0x1

    sput-boolean v0, Lcom/sakuqi/steady/SteadyApplication;->hiddenApiExempted:Z

    :try_start_0
    const-string v0, "dalvik.system.VMRuntime"

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    const-string v1, "getRuntime"

    const/4 v2, 0x0

    new-array v2, v2, [Ljava/lang/Class;

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1

    const/4 v2, 0x1

    invoke-virtual {v1, v2}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    const/4 v2, 0x0

    new-array v2, v2, [Ljava/lang/Object;

    const/4 v3, 0x0

    invoke-virtual {v1, v3, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1

    if-eqz v1, :ret

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Class;

    const/4 v3, 0x0

    const-class v4, [Ljava/lang/String;

    aput-object v4, v2, v3

    const-string v3, "setHiddenApiExemptions"

    invoke-virtual {v0, v3, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    const/4 v2, 0x1

    invoke-virtual {v0, v2}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Object;

    const/4 v3, 0x1

    new-array v3, v3, [Ljava/lang/String;

    const/4 v4, 0x0

    const-string v5, "L"

    aput-object v5, v3, v4

    const/4 v4, 0x0

    aput-object v3, v2, v4

    invoke-virtual {v0, v1, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :ret
    return-void

    :catch_0
    move-exception v6

    const-string v7, "exemptHiddenApi failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method


# ------------------------------------------------------------------
# 读取 app_name：PackageManager(带 GET_META_DATA) -> getApplicationInfo().metaData
# -> getApplicationInfo().className 兜底（且不能等于壳自己）。
# ------------------------------------------------------------------
.method private readAppName()V
    .locals 8

    const/4 v4, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object v0

    invoke-super {p0}, Landroid/content/ContextWrapper;->getPackageName()Ljava/lang/String;

    move-result-object v1

    const/16 v2, 0x80

    invoke-virtual {v0, v1, v2}, Landroid/content/pm/PackageManager;->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    if-eqz v0, :s1

    iget-object v1, v0, Landroid/content/pm/ApplicationInfo;->metaData:Landroid/os/Bundle;

    if-eqz v1, :s1

    const-string v2, "app_name"

    invoke-virtual {v1, v2}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v2

    invoke-static {v2}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :s1

    move-object v4, v2
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :s1
    if-nez v4, :store

    :try_start_1
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    if-eqz v0, :s2

    iget-object v1, v0, Landroid/content/pm/ApplicationInfo;->metaData:Landroid/os/Bundle;

    if-eqz v1, :s2

    const-string v2, "app_name"

    invoke-virtual {v1, v2}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v2

    invoke-static {v2}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :s2

    move-object v4, v2
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :s2
    if-nez v4, :store

    :try_start_2
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    if-eqz v0, :s3

    iget-object v1, v0, Landroid/content/pm/ApplicationInfo;->className:Ljava/lang/String;

    invoke-static {v1}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :s3

    move-object v4, v1
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :s3

    :store
    invoke-static {v4}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v0

    if-nez v0, :ret

    const-string v0, "com.sakuqi.steady.SteadyApplication"

    invoke-virtual {v0, v4}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-nez v0, :ret

    iput-object v4, p0, Lcom/sakuqi/steady/SteadyApplication;->app_name:Ljava/lang/String;

    :ret
    return-void

    :catch_0
    move-exception v6

    const-string v7, "readAppName: pm meta-data failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s1

    :catch_1
    move-exception v6

    const-string v7, "readAppName: applicationInfo meta-data failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s2

    :catch_2
    move-exception v6

    const-string v7, "readAppName: className fallback failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s3
.end method


# ------------------------------------------------------------------
# 解压 / 解密 / 加载，任何一步失败都只 log。
# ------------------------------------------------------------------
.method private static isCacheValid(Ljava/io/File;Ljava/io/File;Ljava/io/File;)Z
    .locals 6
    .param p0, "apk"    # Ljava/io/File;
    .param p1, "appDir"    # Ljava/io/File;
    .param p2, "dexDir"    # Ljava/io/File;

    :try_start_0
    invoke-virtual {p2}, Ljava/io/File;->exists()Z

    move-result v0

    if-eqz v0, :no

    invoke-virtual {p2}, Ljava/io/File;->list()[Ljava/lang/String;

    move-result-object v0

    if-eqz v0, :no

    array-length v0, v0

    if-eqz v0, :no

    new-instance v0, Ljava/io/File;

    const-string v1, ".stamp"

    invoke-direct {v0, p1, v1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->getBytes(Ljava/io/File;)[B

    move-result-object v0

    new-instance v1, Ljava/lang/String;

    invoke-direct {v1, v0}, Ljava/lang/String;-><init>([B)V

    invoke-static {p0}, Lcom/sakuqi/steady/SteadyApplication;->buildStamp(Ljava/io/File;)Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v2, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    return v0

    :no
    const/4 v0, 0x0

    return v0

    :catch_0
    move-exception v3

    const-string v4, "isCacheValid failed"

    invoke-static {v4, v3}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    return v0
.end method

.method private static buildStamp(Ljava/io/File;)Ljava/lang/String;
    .locals 3
    .param p0, "apk"    # Ljava/io/File;

    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {p0}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, "|"

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {p0}, Ljava/io/File;->length()J

    move-result-wide v1

    invoke-virtual {v0, v1, v2}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, "|"

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {p0}, Ljava/io/File;->lastModified()J

    move-result-wide v1

    invoke-virtual {v0, v1, v2}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    return-object v0
.end method

.method private static writeStamp(Ljava/io/File;Ljava/io/File;)V
    .locals 6
    .param p0, "apk"    # Ljava/io/File;
    .param p1, "appDir"    # Ljava/io/File;

    :try_start_0
    new-instance v0, Ljava/io/File;

    const-string v1, ".stamp"

    invoke-direct {v0, p1, v1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-static {p0}, Lcom/sakuqi/steady/SteadyApplication;->buildStamp(Ljava/io/File;)Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/String;->getBytes()[B

    move-result-object v1

    new-instance v2, Ljava/io/FileOutputStream;

    invoke-direct {v2, v0}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V

    invoke-virtual {v2, v1}, Ljava/io/FileOutputStream;->write([B)V

    invoke-virtual {v2}, Ljava/io/FileOutputStream;->flush()V

    invoke-virtual {v2}, Ljava/io/FileOutputStream;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    return-void

    :catch_0
    move-exception v3

    const-string v4, "writeStamp failed"

    invoke-static {v4, v3}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method

# 遍历 classes2..classes199，跳过 classes.dex（壳自身）
.method private decryptDexes(Ljava/io/File;Ljava/io/File;)V
    .locals 12
    .param p1, "appDir"    # Ljava/io/File;
    .param p2, "dexDir"    # Ljava/io/File;

    # 先清空 dexDir：版本升级后 dex 数量可能变少，残留的旧 classesN.dex
    # 会被 addDexFiles 一并加载，导致新旧混淆。
    invoke-static {p2}, Lcom/sakuqi/steady/Zip;->deleteFile(Ljava/io/File;)V

    invoke-virtual {p2}, Ljava/io/File;->mkdirs()Z

    move-result v1

    const/4 v0, 0x2

    :loop
    const/16 v1, 0xc8

    if-ge v0, v1, :done

    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "classes"

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v1

    # 源文件：appDir/classesN.bin（unZip 解出来的密文，不是 .dex 后缀）
    const-string v2, ".bin"

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    # 目标文件名：dexDir/classesN.dex
    new-instance v9, Ljava/lang/StringBuilder;

    invoke-direct {v9}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "classes"

    invoke-virtual {v9, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v9, v0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v9

    const-string v2, ".dex"

    invoke-virtual {v9, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v9

    invoke-virtual {v9}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v9

    new-instance v2, Ljava/io/File;

    invoke-direct {v2, p1, v1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/io/File;->exists()Z

    move-result v3

    if-eqz v3, :next

    :try_start_0
    invoke-static {v2}, Lcom/sakuqi/steady/ProxyUtils;->getBytes(Ljava/io/File;)[B

    move-result-object v4

    # 解密抽成 decryptOne：Java AES → （仅 kdf=0 时）native decrypt 兜底，
    # 并把成败写进 apkhook_stage.log，方便无电脑时定位是哪一档挂了。
    invoke-direct {p0, v2}, Lcom/sakuqi/steady/SteadyApplication;->decryptOne(Ljava/io/File;)[B

    move-result-object v5

    if-nez v5, :have5

    const-string v6, "decryptDexes: decrypt returned null"

    invoke-static {v6}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    goto :next

    :have5
    if-eqz v5, :next

    # 目标目录可能还不存在（首次启动），mkdirs() 幂等：存在时返回 false，不会抛异常。
    # 原写法 `if-nez v8, :mkdir` 会把「目录不存在」直接跳到 mkdirs 之后，
    # 导致 FileOutputStream 抛 FileNotFoundException、整只 dex 解密失败。
    invoke-virtual {p2}, Ljava/io/File;->mkdirs()Z

    move-result v8
    new-instance v6, Ljava/io/File;

    invoke-direct {v6, p2, v9}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    new-instance v7, Ljava/io/FileOutputStream;

    invoke-direct {v7, v6}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V

    invoke-virtual {v7, v5}, Ljava/io/FileOutputStream;->write([B)V

    invoke-virtual {v7}, Ljava/io/FileOutputStream;->flush()V

    invoke-virtual {v7}, Ljava/io/FileOutputStream;->close()V

    # 落地路径（DexClassLoader / makePathElements）要求 dex 只读，
    # 否则 Android 10+ 会报 "dex file is not read-only" 或直接判定不可信。
    # setReadOnly 幂等，老路（Step2 缓存）也一起受益。
    invoke-virtual {v6}, Ljava/io/File;->setReadOnly()Z

    move-result v8
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :next
    add-int/lit8 v0, v0, 0x1

    goto :loop

    :done
    return-void

    :catch_0
    move-exception v10

    const-string v11, "decryptDexes: one dex failed"

    invoke-static {v11, v10}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :next
.end method

# ------------------------------------------------------------------
# 老路（v2 行为）：解压 assets/<assets>/dex/*.bin → 解密 → dexElements 注入
# 依赖隐藏 API（DexPathList.makePathElements / dexElements 字段），
# Android 10+ 默认 denied，所以 v3 只把它当阶梯的第一档。
# ------------------------------------------------------------------
.method private installDexLegacy()V
    .locals 8

    const/4 v0, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v2

    if-eqz v2, :s1

    iget-object v2, v2, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    new-instance v0, Ljava/io/File;

    invoke-direct {v0, v2}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/io/File;->exists()Z

    move-result v2

    if-nez v2, :s1

    const/4 v0, 0x0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :s1
    if-nez v0, :s2

    const-string v2, "installDex: apk not found"

    invoke-static {v2}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    return-void

    :s2
    const/4 v1, 0x0

    :try_start_1
    const-string v2, "SteadyDir"

    const/4 v3, 0x0

    invoke-virtual {p0, v2, v3}, Landroid/content/Context;->getDir(Ljava/lang/String;I)Ljava/io/File;

    move-result-object v1
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :s3
    if-nez v1, :fbdir

    goto :dirok

    # 部分机型（MIUI/ColorOS）在 attachBaseContext 阶段 getDir() 会返回 null，
    # 原来直接 return-void 等于"静默不加载"，宿主类找不到就闪退，且日志看不到原因。
    # 这里退回 <dataDir>/files/SteadyDir 并主动建目录。
    :fbdir
    :try_start_fb
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v2

    iget-object v2, v2, Landroid/content/pm/ApplicationInfo;->dataDir:Ljava/lang/String;

    new-instance v3, Ljava/io/File;

    const-string v4, "files"

    invoke-direct {v3, v2, v4}, Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V

    new-instance v1, Ljava/io/File;

    const-string v4, "SteadyDir"

    invoke-direct {v1, v3, v4}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v1}, Ljava/io/File;->mkdirs()Z

    move-result v2
    :try_end_fb
    .catch Ljava/lang/Throwable; {:try_start_fb .. :try_end_fb} :catch_1

    :dirok
    if-eqz v1, :ret

    new-instance v2, Ljava/io/File;

    const-string v3, "app"

    invoke-direct {v2, v1, v3}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    new-instance v3, Ljava/io/File;

    const-string v4, "dexDir"

    invoke-direct {v3, v2, v4}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    new-instance v4, Ljava/util/ArrayList;

    invoke-direct {v4}, Ljava/util/ArrayList;-><init>()V

    invoke-static {v0, v2, v3}, Lcom/sakuqi/steady/SteadyApplication;->isCacheValid(Ljava/io/File;Ljava/io/File;Ljava/io/File;)Z

    move-result v5

    if-eqz v5, :fresh
    const-string v6, "installDex: step1 unzip start"

    invoke-static {v6}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V


    invoke-static {v3, v4}, Lcom/sakuqi/steady/ClassLoaderUtils;->addDexFiles(Ljava/io/File;Ljava/util/List;)V

    goto :load

    :fresh
    :try_start_2
    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getAssets()Ljava/lang/String;

    move-result-object v6

    invoke-static {v0, v2, v6}, Lcom/sakuqi/steady/Zip;->unZipWithAssets(Ljava/io/File;Ljava/io/File;Ljava/lang/String;)V
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :s4
    const-string v6, "installDex: step2 decrypt start"

    invoke-static {v6}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    invoke-direct {p0, v2, v3}, Lcom/sakuqi/steady/SteadyApplication;->decryptDexes(Ljava/io/File;Ljava/io/File;)V

    const-string v6, "installDex: step2 decrypt done"

    invoke-static {v6}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    invoke-static {v0, v2}, Lcom/sakuqi/steady/SteadyApplication;->writeStamp(Ljava/io/File;Ljava/io/File;)V

    const-string v6, "installDex: step3 addDexFiles"

    invoke-static {v6}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    invoke-static {v3, v4}, Lcom/sakuqi/steady/ClassLoaderUtils;->addDexFiles(Ljava/io/File;Ljava/util/List;)V

    :load
    invoke-interface {v4}, Ljava/util/List;->isEmpty()Z

    move-result v5

    # isEmpty() 为 true(1) 表示没有任何 dex 可加载 → 直接返回；
    # 为 false(0) 表示有待加载 dex → 跳到 :have 调 loadDex。
    if-eqz v5, :have

    const-string v5, "installDex: nothing to load"

    invoke-static {v5}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    return-void

    :have
    :try_start_3
    invoke-static {p0, v4, v3}, Lcom/sakuqi/steady/ClassLoaderUtils;->loadDex(Landroid/app/Application;Ljava/util/List;Ljava/io/File;)V
    :try_end_3
    .catch Ljava/lang/Throwable; {:try_start_3 .. :try_end_3} :catch_3

    const-string v6, "installDex: step4 loadDex done"

    invoke-static {v6}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    :ret
    return-void

    :catch_0
    move-exception v6

    const-string v7, "installDex: resolve apk failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void

    :catch_1
    move-exception v6

    const-string v7, "installDex: getDir failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void

    :catch_2
    move-exception v6

    const-string v7, "installDex: unzip failed, fall back to dex cache"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    # 解压失败也要尽力加载上次留下的 dex（老版本升级上来时通常是有效的）
    invoke-static {v3, v4}, Lcom/sakuqi/steady/ClassLoaderUtils;->addDexFiles(Ljava/io/File;Ljava/util/List;)V

    goto :load

    :catch_3
    move-exception v6

    const-string v7, "installDex: loadDex failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :ret
.end method


# ------------------------------------------------------------------
# v3 编排器（installDex 的真身）
#
# 阶梯（任何一档失败都只写日志并继续下一档，绝不中断启动）：
#   0) 读 meta-data（ShellConfig.load）
#   1) HiddenApi.apply：auto 时 <29 走 direct，>=29 走 unsafe；off/inmemory 跳过
#   2) 老路 installDexLegacy：unzip → 解密 → dexElements 注入（依赖隐藏 API）
#   3) installDexInMemory（API>=26）：解密后的 dex 直接进 InMemoryDexClassLoader
#   4) installDexLanding：落地 filesDir/apkhook/host_<pid>/dex + DexClassLoader
#      —— 全程不碰隐藏 API，Android 10~15 实测路径，v3 的最终兜底
# 只要 3/4 成功，hostLoader 非空，bindRealApplication 就会用它加载宿主 Application。
# ------------------------------------------------------------------
.method private installDex()V
    .locals 6

    :try_start_cfg
    invoke-virtual {p0}, Landroid/content/ContextWrapper;->getBaseContext()Landroid/content/Context;

    move-result-object v0

    # getBaseContext() 为空时退回 p0（两者都是 Context，ShellConfig 只用来读 meta-data）
    if-nez v0, :cfg

    move-object v0, p0

    :cfg
    invoke-static {v0}, Lcom/sakuqi/steady/ShellConfig;->load(Landroid/content/Context;)V
    :try_end_cfg
    .catch Ljava/lang/Throwable; {:try_start_cfg .. :try_end_cfg} :catch_cfg

    :cfg_ok
    const-string v0, "installDex: config loaded"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    # 没有 assets/<assets>/dex/ 就说明宿主 dex 是明文 classesN.dex（3.x 默认），
    # 由 ART 自己加载，这里不需要改 ClassLoader，也就不必碰隐藏 API。
    invoke-virtual {p0}, Landroid/content/ContextWrapper;->getAssets()Landroid/content/res/AssetManager;

    move-result-object v2

    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getAssets()Ljava/lang/String;

    move-result-object v4

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v4, "/dex"

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v2, v3}, Landroid/content/res/AssetManager;->list(Ljava/lang/String;)[Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :check_len

    goto :skip_all

    :check_len
    array-length v3, v2

    if-eqz v3, :run_ladder

    :skip_all
    const-string v0, "installDex: no dex assets, host dex is plaintext"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    return-void

    :run_ladder

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getHiddenApi()Ljava/lang/String;

    move-result-object v0

    # 诊断：把 meta 里读到的 hiddenapi 原值打出来（排障时最关键的一行）
    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    # 注意：比较的是 "off"，不是 "auto"。if-eqz 在「不相等」时跳到 :not_off，
    # 落到 fall-through 才是真正选了 off，语义和下面的 "inmemory" 分支保持一致。
    const-string v1, "off"

    invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-eqz v1, :not_off

    const-string v0, "installDex: hiddenapi=off, skip legacy"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    goto :mem_start

    :not_off
    const-string v1, "inmemory"

    invoke-virtual {v1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-eqz v1, :do_legacy

    const-string v0, "installDex: hiddenapi=inmemory"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    goto :mem_start

    :do_legacy
    # auto 的版本分支在 HiddenApi 内部决定（direct / unsafe）
    invoke-static {p0}, Lcom/sakuqi/steady/HiddenApi;->apply(Landroid/content/Context;)Z

    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->installDexLegacy()V

    invoke-static {}, Lcom/sakuqi/steady/ClassLoaderUtils;->isInjected()Z

    move-result v1

    if-nez v1, :injected

    const-string v1, "installDex: legacy inject failed, next stage"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    :mem_start
    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->installDexInMemory()V

    sget-object v1, Lcom/sakuqi/steady/SteadyApplication;->hostLoader:Ljava/lang/ClassLoader;

    if-eqz v1, :ret

    const-string v1, "installDex: inmemory unavailable, landing"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->installDexLanding()V

    :ret
    return-void

    :injected
    const-string v1, "installDex: legacy inject ok"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    return-void

    :catch_cfg
    move-exception v0

    const-string v1, "installDex: config load failed, use defaults"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :cfg_ok
.end method


# ------------------------------------------------------------------
# 内存版：解密后的 dex 直接进 InMemoryDexClassLoader（API 26+）
# 不落盘、不碰隐藏 API，是模式 6 loader 的同款手法，只是这里的 parent
# 是壳自己的 ClassLoader，宿主 Application 随后由 hostLoader 加载。
# ------------------------------------------------------------------
.method private installDexInMemory()V
    .locals 14

    :try_start_0
    sget v0, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v1, 0x1a

    if-ge v0, v1, :skip

    invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;

    move-result-object v1

    if-nez v1, :skip

    new-instance v2, Ljava/io/File;

    const-string v0, "apkhook"

    invoke-direct {v2, v1, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/io/File;->mkdirs()Z

    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "mem_"

    invoke-virtual {v3, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-static {}, Landroid/os/Process;->myPid()I

    move-result v0

    invoke-virtual {v3, v0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    new-instance v3, Ljava/io/File;

    invoke-direct {v3, v2, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-static {v3}, Lcom/sakuqi/steady/Zip;->deleteFile(Ljava/io/File;)V

    invoke-virtual {v3}, Ljava/io/File;->mkdirs()Z

    const-string v0, "app"

    new-instance v4, Ljava/io/File;

    invoke-direct {v4, v3, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v4}, Ljava/io/File;->mkdirs()Z

    const-string v0, "dex"

    new-instance v5, Ljava/io/File;

    invoke-direct {v5, v3, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v5}, Ljava/io/File;->mkdirs()Z

    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    if-eqz v0, :no_apk

    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    new-instance v6, Ljava/io/File;

    invoke-direct {v6, v0}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    goto :have_apk

    :no_apk
    const/4 v6, 0x0

    :have_apk
    if-nez v6, :skip

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getAssets()Ljava/lang/String;

    move-result-object v0

    invoke-static {v6, v4, v0}, Lcom/sakuqi/steady/Zip;->unZipWithAssets(Ljava/io/File;Ljava/io/File;Ljava/lang/String;)V

    invoke-direct {p0, v4, v5}, Lcom/sakuqi/steady/SteadyApplication;->decryptDexes(Ljava/io/File;Ljava/io/File;)V

    # 收集 classesN.dex → ByteBuffer[]（必须是 direct buffer，
    # ByteBuffer.wrap 出来的是 heap buffer，InMemoryDexClassLoader 会 Bad range）
    new-instance v11, Ljava/util/ArrayList;

    invoke-direct {v11}, Ljava/util/ArrayList;-><init>()V

    const/4 v7, 0x2

    const/4 v8, 0x0

    const/4 v9, 0x0

    const/4 v10, 0x0

    const/4 v12, 0x0

    const/4 v13, 0x0

    :loop
    const/16 v0, 0xc8

    if-ge v7, v0, :build

    new-instance v9, Ljava/lang/StringBuilder;

    invoke-direct {v9}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "classes"

    invoke-virtual {v9, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v9

    invoke-virtual {v9, v7}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v9

    const-string v0, ".dex"

    invoke-virtual {v9, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v9

    invoke-virtual {v9}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v8

    new-instance v10, Ljava/io/File;

    invoke-direct {v10, v5, v8}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v10}, Ljava/io/File;->exists()Z

    move-result v0

    if-eqz v0, :next

    invoke-static {v10}, Lcom/sakuqi/steady/ProxyUtils;->getBytes(Ljava/io/File;)[B

    move-result-object v12

    if-eqz v12, :next

    array-length v0, v12

    invoke-static {v0}, Ljava/nio/ByteBuffer;->allocateDirect(I)Ljava/nio/ByteBuffer;

    move-result-object v13

    invoke-virtual {v13, v12}, Ljava/nio/ByteBuffer;->put([B)Ljava/nio/ByteBuffer;

    move-result-object v13

    const/4 v0, 0x0

    invoke-virtual {v13, v0}, Ljava/nio/ByteBuffer;->position(I)Ljava/nio/ByteBuffer;

    move-result-object v13

    invoke-virtual {v11, v13}, Ljava/util/ArrayList;->add(Ljava/lang/Object;)Z

    :next
    add-int/lit8 v7, v7, 0x1

    goto :loop

    :build
    invoke-virtual {v11}, Ljava/util/ArrayList;->size()I

    move-result v7

    if-nez v7, :skip

    new-array v8, v7, [Ljava/nio/ByteBuffer;

    const/4 v9, 0x0

    :fill
    if-ge v9, v7, :mk

    invoke-virtual {v11, v9}, Ljava/util/ArrayList;->get(I)Ljava/lang/Object;

    move-result-object v10

    check-cast v10, Ljava/nio/ByteBuffer;

    aput-object v10, v8, v9

    add-int/lit8 v9, v9, 0x1

    goto :fill

    :mk
    new-instance v10, Ldalvik/system/InMemoryDexClassLoader;

    invoke-virtual {p0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;

    move-result-object v12

    invoke-direct {v10, v8, v12}, Ldalvik/system/InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V

    sput-object v10, Lcom/sakuqi/steady/SteadyApplication;->hostLoader:Ljava/lang/ClassLoader;

    const-string v0, "installDexInMemory: ok"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :skip
    return-void

    :catch_0
    move-exception v0

    const-string v1, "installDexInMemory: failed, fall back to landing"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    sput-object v0, Lcom/sakuqi/steady/SteadyApplication;->hostLoader:Ljava/lang/ClassLoader;

    return-void
.end method


# ------------------------------------------------------------------
# 落地版：解密后的 dex 写到 filesDir/apkhook/host_<pid>/dex，
# 再 new DexClassLoader(dir, filesDir, null, shellClassLoader)。
# 全程只用公开 API，不需要隐藏 API 豁免，是 v3 的最终兜底。
# ------------------------------------------------------------------
.method private installDexLanding()V
    .locals 10

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    if-eqz v0, :no_apk

    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    new-instance v1, Ljava/io/File;

    invoke-direct {v1, v0}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    goto :have_apk

    :no_apk
    const/4 v1, 0x0

    :have_apk
    invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;

    move-result-object v2

    if-eqz v1, :skip

    if-nez v2, :skip

    const-string v0, "apkhook"

    new-instance v3, Ljava/io/File;

    invoke-direct {v3, v2, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v3}, Ljava/io/File;->mkdirs()Z

    new-instance v4, Ljava/lang/StringBuilder;

    invoke-direct {v4}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "host_"

    invoke-virtual {v4, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v4

    invoke-static {}, Landroid/os/Process;->myPid()I

    move-result v0

    invoke-virtual {v4, v0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v4

    invoke-virtual {v4}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    new-instance v4, Ljava/io/File;

    invoke-direct {v4, v3, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-static {v4}, Lcom/sakuqi/steady/Zip;->deleteFile(Ljava/io/File;)V

    invoke-virtual {v4}, Ljava/io/File;->mkdirs()Z

    const-string v0, "app"

    new-instance v5, Ljava/io/File;

    invoke-direct {v5, v4, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v5}, Ljava/io/File;->mkdirs()Z

    # 注意：decryptDexes 会先清空 dexDir，所以密文目录(app)与产物目录(dex)必须分开
    const-string v0, "dex"

    new-instance v6, Ljava/io/File;

    invoke-direct {v6, v4, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v6}, Ljava/io/File;->mkdirs()Z

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getAssets()Ljava/lang/String;

    move-result-object v0

    invoke-static {v1, v5, v0}, Lcom/sakuqi/steady/Zip;->unZipWithAssets(Ljava/io/File;Ljava/io/File;Ljava/lang/String;)V

    invoke-direct {p0, v5, v6}, Lcom/sakuqi/steady/SteadyApplication;->decryptDexes(Ljava/io/File;Ljava/io/File;)V

    new-instance v7, Ldalvik/system/DexClassLoader;

    invoke-virtual {v6}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v8

    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v9

    const/4 v3, 0x0

    invoke-virtual {p0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;

    move-result-object v0

    invoke-direct {v7, v8, v9, v3, v0}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V

    sput-object v7, Lcom/sakuqi/steady/SteadyApplication;->hostLoader:Ljava/lang/ClassLoader;

    const-string v0, "installDexLanding: ok"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :skip
    return-void

    :catch_0
    move-exception v0

    const-string v1, "installDexLanding: failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    sput-object v0, Lcom/sakuqi/steady/SteadyApplication;->hostLoader:Ljava/lang/ClassLoader;

    return-void
.end method


# ------------------------------------------------------------------
# 单个 classesN.bin → 解密后的 dex 字节
# kdf=2 时 native decrypt([B)[B 用的是 .so 里写死的静态 key（不是派生 key），
# 对它来说密文一定解错，所以只有 kdf=0 才让它兜底。
# ------------------------------------------------------------------
.method private decryptOne(Ljava/io/File;)[B
    .locals 4
    .param p1, "src"    # Ljava/io/File;

    const/4 v0, 0x0

    :try_start_0
    invoke-static {p1}, Lcom/sakuqi/steady/ProxyUtils;->getBytes(Ljava/io/File;)[B

    move-result-object v1

    if-nez v1, :ret

    invoke-static {v1}, Lcom/sakuqi/steady/CryptoUtils;->decryptAes([B)[B

    move-result-object v0

    if-nez v0, :have

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getKdf()I

    move-result v2

    if-nez v2, :have

    invoke-virtual {p0, v1}, Lcom/sakuqi/steady/SteadyApplication;->decrypt([B)[B

    move-result-object v0

    :have
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :ret
    return-object v0

    :catch_0
    move-exception v1

    const-string v2, "decryptOne: failed, skip this dex"

    invoke-static {v2, v1}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    return-object v0
.end method


# ------------------------------------------------------------------
# 宿主 Application 的加载点：hostLoader 非空时必须用它，
# 否则 Class.forName 只在系统 ClassLoader 链里找，必然找不到。
# ------------------------------------------------------------------
.method private static loadHostClass(Ljava/lang/String;)Ljava/lang/Class;
    .locals 2
    .param p0, "name"    # Ljava/lang/String;

    sget-object v0, Lcom/sakuqi/steady/SteadyApplication;->hostLoader:Ljava/lang/ClassLoader;

    # hostLoader == null 说明宿主 dex 已由 ART 正常加载，直接走默认 Class.forName；
    # 原来写成 if-nez，等于「有 hostLoader 才走默认分支」，null 时反而去
    # Class.forName(name, true, null)（bootstrap loader）→ 必然 ClassNotFoundException。
    if-eqz v0, :plain

    :try_start_0
    const/4 v1, 0x1

    invoke-static {p0, v1, v0}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;

    move-result-object v0

    return-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :plain
    invoke-static {p0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    return-object v0

    :catch_0
    move-exception v0

    const-string v1, "loadHostClass: hostLoader miss, retry default"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :plain
.end method


# ------------------------------------------------------------------
# attachBaseContext：super 最前，随后每一步独立 try/catch(Throwable)
# ------------------------------------------------------------------
# ------------------------------------------------------------------
# 模式 1：不注入宿主 dex，改为由壳自己反射启动 payload。
# 宿主 dex 一旦过 baksmali/smali 往返就会被改坏（实测 ktor 的接口调用
# 会变成 ART 认为 class/interface 不匹配，抛 IncompatibleClassChangeError），
# 所以启动点必须在壳里，而不是插进宿主 Application。
# ------------------------------------------------------------------
# ------------------------------------------------------------------
# 保活：读 meta-data apkhook_keep，起前台服务（2.0）
# ------------------------------------------------------------------
.method private readKeepName()V
    .locals 6

    const/4 v0, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object v1

    invoke-super {p0}, Landroid/content/ContextWrapper;->getPackageName()Ljava/lang/String;

    move-result-object v2

    const/16 v3, 0x80

    invoke-virtual {v1, v2, v3}, Landroid/content/pm/PackageManager;->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;

    move-result-object v1

    if-eqz v1, :done

    iget-object v1, v1, Landroid/content/pm/ApplicationInfo;->metaData:Landroid/os/Bundle;

    if-eqz v1, :done

    const-string v2, "apkhook_keep"

    invoke-virtual {v1, v2}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :done
    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v1

    if-nez v1, :ret

    iput-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->keep_name:Ljava/lang/String;

    :ret
    return-void

    :catch_0
    move-exception v1

    const-string v2, "readKeepName: meta-data failed"

    invoke-static {v2, v1}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method


.method private startKeep(Landroid/content/Context;)V
    .locals 5

    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->keep_name:Ljava/lang/String;

    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v1

    if-nez v1, :ret

    :try_start_0
    new-instance v1, Landroid/content/Intent;

    invoke-direct {v1}, Landroid/content/Intent;-><init>()V

    invoke-virtual {v1, p0, v0}, Landroid/content/Intent;->setClassName(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;

    sget v2, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v3, 0x1a

    if-lt v2, v3, :legacy

    invoke-virtual {p0, v1}, Landroid/content/Context;->startForegroundService(Landroid/content/Intent;)Landroid/content/ComponentName;

    goto :ok

    :legacy
    invoke-virtual {p0, v1}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;

    :ok
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    const-string v2, "startKeep: foreground service started"

    invoke-static {v2}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V

    return-void

    :catch_0
    move-exception v0

    const-string v1, "startKeep: failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    :ret
    return-void
.end method


.method private readPayloadName()V
    .locals 6

    const/4 v0, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object v1

    invoke-super {p0}, Landroid/content/ContextWrapper;->getPackageName()Ljava/lang/String;

    move-result-object v2

    const/16 v3, 0x80

    invoke-virtual {v1, v2, v3}, Landroid/content/pm/PackageManager;->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;

    move-result-object v1

    if-eqz v1, :done

    iget-object v1, v1, Landroid/content/pm/ApplicationInfo;->metaData:Landroid/os/Bundle;

    if-eqz v1, :done

    const-string v2, "apkhook_payload"

    invoke-virtual {v1, v2}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :done
    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v1

    if-nez v1, :ret

    iput-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->payload_name:Ljava/lang/String;

    :ret
    return-void

    :catch_0
    move-exception v1

    const-string v2, "readPayloadName: meta-data failed"

    invoke-static {v2, v1}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method


.method private static startPayload(Landroid/content/Context;Ljava/lang/String;)V
    .locals 6

    invoke-static {p1}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v0

    if-nez v0, :ret

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;

    move-result-object v0

    const/4 v1, 0x1

    invoke-static {p1, v1, v0}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;

    move-result-object v0

    const-string v1, "start"

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Class;

    const/4 v3, 0x0

    const-string v4, "android.content.Context"

    invoke-static {v4}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v4

    aput-object v4, v2, v3

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    const/4 v1, 0x0

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Object;

    const/4 v3, 0x0

    aput-object p0, v2, v3

    invoke-virtual {v0, v1, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    const-string v0, "startPayload: payload started"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :ret
    return-void

    :catch_0
    move-exception v1

    const-string v2, "startPayload: payload start failed"

    invoke-static {v2, v1}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method


.method protected attachBaseContext(Landroid/content/Context;)V
    .locals 4
    .param p1, "base"    # Landroid/content/Context;

    # 最先做：把 Context 交给 ProxyUtils，之后所有日志都会同时落到
    # Android/data/<包名>/files/steady.log（没电脑也能取证）。
    :try_start_ctx
    invoke-static {p1}, Lcom/sakuqi/steady/ProxyUtils;->setContext(Landroid/content/Context;)V

    const-string v0, "attachBaseContext: enter"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->logI(Ljava/lang/String;)V
    :try_end_ctx
    .catch Ljava/lang/Throwable; {:try_start_ctx .. :try_end_ctx} :catch_ctx

    :ctx_ok
    invoke-super {p0, p1}, Landroid/app/Application;->attachBaseContext(Landroid/content/Context;)V

    :try_start_0
    # 隐藏 API 豁免统一交给 installDex → HiddenApi.apply 按 meta-data
    # apkhook_hiddenapi 决策（auto/direct/unsafe/inmemory/off）；
    # 这里只留一条阶段日志，off 模式下不再无条件豁免。
    const-string v0, "attachBaseContext: shell attach start"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :s1
    :try_start_1
    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->readAppName()V
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :s2
    :try_start_2
    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->installDex()V
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :s3
    return-void

    :catch_0
    move-exception v2

    const-string v3, "attachBaseContext: exemptHiddenApi failed"

    invoke-static {v3, v2}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s1

    :catch_1
    move-exception v2

    const-string v3, "attachBaseContext: readAppName failed"

    invoke-static {v3, v2}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s2

    :catch_2
    move-exception v2

    const-string v3, "attachBaseContext: installDex failed"

    invoke-static {v3, v2}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void

    :catch_ctx
    move-exception v0

    goto :ctx_ok
.end method

.method public onCreate()V
    .locals 2

    invoke-super {p0}, Landroid/app/Application;->onCreate()V

    :try_start_0

    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->bindRealApplication()V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :try_start_1
    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->readPayloadName()V

    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->payload_name:Ljava/lang/String;

    invoke-static {p0, v0}, Lcom/sakuqi/steady/SteadyApplication;->startPayload(Landroid/content/Context;Ljava/lang/String;)V
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :try_start_2
    invoke-direct {p0}, Lcom/sakuqi/steady/SteadyApplication;->readKeepName()V

    invoke-direct {p0, p0}, Lcom/sakuqi/steady/SteadyApplication;->startKeep(Landroid/content/Context;)V
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    return-void

    :catch_1
    move-exception v0

    const-string v1, "onCreate: startPayload failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void

    :catch_2
    move-exception v0

    const-string v1, "onCreate: startKeep failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void

    :catch_0
    move-exception v0

    const-string v1, "onCreate: bindRealApplication failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    return-void
.end method


# ------------------------------------------------------------------
# 委派绑定：每一步单独 try/catch，失败不中断后续步骤
# ------------------------------------------------------------------
.method private attachDelegate(Landroid/app/Application;Landroid/content/Context;)V
    .locals 8
    .param p1, "app"    # Landroid/app/Application;
    .param p2, "base"    # Landroid/content/Context;

    # 1) Application.attach(Context)：填 mBase / mLoadedApk / mResources 等
    :try_start_0
    const-class v0, Landroid/app/Application;

    const-string v1, "attach"

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Class;

    const/4 v3, 0x0

    const-class v4, Landroid/content/Context;

    aput-object v4, v2, v3

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    const/4 v1, 0x1

    new-array v1, v1, [Ljava/lang/Object;

    const/4 v2, 0x0

    aput-object p2, v1, v2

    invoke-virtual {v0, p1, v1}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :s0
    # 2) 落地/内存 ClassLoader 路径下，宿主 Application 是 newInstance 出来的，
    #    没经过 ActivityThread，base Context 还是空的（Tinker/加固壳的 ApplicationLike
    #    就在 attachBaseContext 里建），所以这里必须显式补一次。
    #    已 attach（getBaseContext() 非空）则跳过，避免二次初始化。
    :try_start_1
    # getBaseContext 定义在 ContextWrapper 上，Context 里没有这个方法（真机报 NoSuchMethodError）
    invoke-virtual {p1}, Landroid/content/ContextWrapper;->getBaseContext()Landroid/content/Context;

    move-result-object v0

    # 已经 attach 过（getBaseContext 非空）就跳过，避免二次初始化。
    # 原来写成 if-eqz，语义反了：非空反而往下走，重复跑一遍 attachBaseContext。
    if-nez v0, :s1

    # attachBaseContext 声明在 ContextWrapper 上，Application 里没有这个方法
    # （Android 15 真机：NoSuchMethodException android.app.Application.attachBaseContext）
    const-class v0, Landroid/content/ContextWrapper;

    const-string v1, "attachBaseContext"

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Class;

    const/4 v3, 0x0

    const-class v4, Landroid/content/Context;

    aput-object v4, v2, v3

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    const/4 v1, 0x1

    new-array v1, v1, [Ljava/lang/Object;

    const/4 v2, 0x0

    aput-object p2, v1, v2

    invoke-virtual {v0, p1, v1}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    const-string v0, "attachDelegate: attachBaseContext() invoked"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    # 3) 说明：Application.attach(Context) 内部会 `attachBaseContext(context)`，
    #    所以被代理 Application 的 attachBaseContext 已经执行过了（Tinker 的
    #    ApplicationLike 就是在那里面建的）。这里**不能**再调一次，否则 Tinker
    #    会二次初始化 ApplicationLike。
    :s1
    # 3) 兜底：attach(Context) 走不通时 mLoadedApk 还是空，很多 SDK 会 NPE
    :try_start_2
    invoke-static {p2}, Lcom/sakuqi/steady/SteadyApplication;->getPackageInfo(Landroid/content/Context;)Ljava/lang/Object;

    move-result-object v0

    if-eqz v0, :s2

    const-string v1, "mLoadedApk"

    invoke-static {p1, v1}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v1

    invoke-virtual {v1, p1, v0}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :s2
    return-void

    :catch_0
    move-exception v6

    const-string v7, "attachDelegate: attach(Context) failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s0

    :catch_1
    move-exception v6

    const-string v7, "attachDelegate: attachBaseContext failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s1

    :catch_2
    move-exception v6

    const-string v7, "attachDelegate: mLoadedApk fixup failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s2
.end method


.method private static getMainThread(Landroid/content/Context;)Ljava/lang/Object;
    .locals 8
    .param p0, "base"    # Landroid/content/Context;

    const/4 v1, 0x0

    :try_start_0
    const-string v0, "mMainThread"

    invoke-static {p0, v0}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    invoke-virtual {v0, p0}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :s1
    if-nez v1, :ret

    :try_start_1
    const-string v0, "android.app.ActivityThread"

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    const-string v2, "currentActivityThread"

    const/4 v3, 0x0

    new-array v3, v3, [Ljava/lang/Class;

    invoke-virtual {v0, v2, v3}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    const/4 v2, 0x1

    invoke-virtual {v0, v2}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    const/4 v2, 0x0

    new-array v2, v2, [Ljava/lang/Object;

    const/4 v3, 0x0

    invoke-virtual {v0, v3, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :ret
    return-object v1

    :catch_0
    move-exception v6

    const-string v7, "getMainThread: mMainThread failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s1

    :catch_1
    move-exception v6

    const-string v7, "getMainThread: currentActivityThread failed"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :ret
.end method

.method private static getPackageInfo(Landroid/content/Context;)Ljava/lang/Object;
    .locals 8
    .param p0, "base"    # Landroid/content/Context;

    const/4 v1, 0x0

    # Android 10 之前 ContextImpl 用 mPackageInfo；
    # 新版部分分支改用 mLoadedApk，两个都试，取到即返回
    :try_start_0
    const-string v0, "mPackageInfo"

    invoke-static {p0, v0}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    invoke-virtual {v0, p0}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    if-nez v1, :ret

    :mloaded
    :try_start_1
    const-string v0, "mLoadedApk"

    invoke-static {p0, v0}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    invoke-virtual {v0, p0}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :ret
    return-object v1

    :catch_0
    move-exception v6

    const-string v7, "getPackageInfo: mPackageInfo missing, try mLoadedApk"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :mloaded

    :catch_1
    move-exception v6

    const-string v7, "getPackageInfo: mLoadedApk missing"

    invoke-static {v7, v6}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :ret
.end method

.method private bindRealApplication()V
    .locals 12

    iget-boolean v0, p0, Lcom/sakuqi/steady/SteadyApplication;->isBindReal:Z

    # 已经绑定过（true）才返回；false 是首次，必须往下执行。
    if-nez v0, :ret

    const/4 v0, 0x1

    iput-boolean v0, p0, Lcom/sakuqi/steady/SteadyApplication;->isBindReal:Z

    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->app_name:Ljava/lang/String;

    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v0

    # app_name 为空（isEmpty==true）才放弃绑定。
    if-nez v0, :ret

    const/4 v1, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/ContextWrapper;->getBaseContext()Landroid/content/Context;

    move-result-object v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :s1
    if-nez v1, :s2

    move-object v1, p0

    :s2
    const/4 v0, 0x0

    :try_start_1
    iget-object v2, p0, Lcom/sakuqi/steady/SteadyApplication;->app_name:Ljava/lang/String;

    # hostLoader 非空（落地/内存路径）时必须用它加载宿主类
    invoke-static {v2}, Lcom/sakuqi/steady/SteadyApplication;->loadHostClass(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;

    move-result-object v2

    check-cast v2, Landroid/app/Application;

    move-object v0, v2

    iput-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->delegate:Landroid/app/Application;
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :s3
    if-eqz v0, :ret

    :try_start_2
    invoke-direct {p0, v0, v1}, Lcom/sakuqi/steady/SteadyApplication;->attachDelegate(Landroid/app/Application;Landroid/content/Context;)V
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :s4
    :try_start_3
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v2

    if-eqz v2, :s5

    iget-object v3, p0, Lcom/sakuqi/steady/SteadyApplication;->app_name:Ljava/lang/String;

    iput-object v3, v2, Landroid/content/pm/ApplicationInfo;->className:Ljava/lang/String;
    :try_end_3
    .catch Ljava/lang/Throwable; {:try_start_3 .. :try_end_3} :catch_3

    :s5
    :try_start_4
    const-string v2, "mOuterContext"

    invoke-static {v1, v2}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v2

    invoke-virtual {v2, v1, v0}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_4
    .catch Ljava/lang/Throwable; {:try_start_4 .. :try_end_4} :catch_4

    :s6
    const/4 v6, 0x0

    :try_start_5
    invoke-static {v1}, Lcom/sakuqi/steady/SteadyApplication;->getMainThread(Landroid/content/Context;)Ljava/lang/Object;

    move-result-object v6
    :try_end_5
    .catch Ljava/lang/Throwable; {:try_start_5 .. :try_end_5} :catch_5

    :s7
    :try_start_6
    if-eqz v6, :s8

    const-string v2, "mInitialApplication"

    invoke-static {v6, v2}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v2

    invoke-virtual {v2, v6, v0}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_6
    .catch Ljava/lang/Throwable; {:try_start_6 .. :try_end_6} :catch_6

    :s8
    :try_start_7
    if-eqz v6, :s9

    const-string v2, "mAllApplications"

    invoke-static {v6, v2}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v2

    invoke-virtual {v2, v6}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v3

    check-cast v3, Ljava/util/ArrayList;

    if-eqz v3, :s9

    invoke-virtual {v3, p0}, Ljava/util/ArrayList;->remove(Ljava/lang/Object;)Z

    invoke-virtual {v3, v0}, Ljava/util/ArrayList;->add(Ljava/lang/Object;)Z
    :try_end_7
    .catch Ljava/lang/Throwable; {:try_start_7 .. :try_end_7} :catch_7

    :s9
    :try_start_8
    invoke-static {v1}, Lcom/sakuqi/steady/SteadyApplication;->getPackageInfo(Landroid/content/Context;)Ljava/lang/Object;

    move-result-object v7

    if-eqz v7, :s10

    const-string v2, "mApplication"

    invoke-static {v7, v2}, Lcom/sakuqi/steady/ProxyUtils;->findField(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v2

    invoke-virtual {v2, v7, v0}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_8
    .catch Ljava/lang/Throwable; {:try_start_8 .. :try_end_8} :catch_8

    :s10
    :try_start_9
    invoke-virtual {v0}, Landroid/app/Application;->onCreate()V
    :try_end_9
    .catch Ljava/lang/Throwable; {:try_start_9 .. :try_end_9} :catch_9

    # 真机验收锚点：宿主 Application 已经创建并跑完 onCreate
    const-string v9, "bindRealApplication: delegate ok"

    invoke-static {v9}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    :ret
    return-void

    :catch_0
    move-exception v8

    const-string v9, "bindRealApplication: getBaseContext failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s1

    :catch_1
    move-exception v8

    const-string v9, "bindRealApplication: newInstance failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s3

    :catch_2
    move-exception v8

    const-string v9, "bindRealApplication: attach failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s4

    :catch_3
    move-exception v8

    const-string v9, "bindRealApplication: set ApplicationInfo.className failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s5

    :catch_4
    move-exception v8

    const-string v9, "bindRealApplication: ContextImpl.mOuterContext failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s6

    :catch_5
    move-exception v8

    const-string v9, "bindRealApplication: getMainThread failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s7

    :catch_6
    move-exception v8

    const-string v9, "bindRealApplication: mInitialApplication failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s8

    :catch_7
    move-exception v8

    const-string v9, "bindRealApplication: mAllApplications failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s9

    :catch_8
    move-exception v8

    const-string v9, "bindRealApplication: LoadedApk.mApplication failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :s10

    :catch_9
    move-exception v8

    const-string v9, "bindRealApplication: delegate onCreate failed"

    invoke-static {v9, v8}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :ret
.end method


# ------------------------------------------------------------------
# 公共方法：有 delegate 就委托，否则走真实实现（不再返回空串）
# ------------------------------------------------------------------
.method public getPackageName()Ljava/lang/String;
    .locals 1

    :try_start_0
    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->delegate:Landroid/app/Application;

    # delegate 为空（还没绑定）才回退到 super。
    if-eqz v0, :super

    invoke-virtual {v0}, Landroid/app/Application;->getPackageName()Ljava/lang/String;

    move-result-object v0

    if-eqz v0, :super

    return-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :super
    invoke-super {p0}, Landroid/app/Application;->getPackageName()Ljava/lang/String;

    move-result-object v0

    return-object v0

    :catch_0
    move-exception v0

    invoke-super {p0}, Landroid/app/Application;->getPackageName()Ljava/lang/String;

    move-result-object v0

    return-object v0
.end method

# ------------------------------------------------------------------
# getApplication / getApplicationContext 委派
# 现代 App（尤其 Tinker 系）会写 (MyApplication) getApplication()，
# 而 framework 的 ContextImpl.mOuterContext 指向本壳，隐藏 API 被拦时改不动，
# 于是这里直接重写这两个公开方法返回 delegate，避免 ClassCastException。
# ------------------------------------------------------------------
.method public getApplication()Landroid/content/Context;
    .locals 1

    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->delegate:Landroid/app/Application;

    if-eqz v0, :super

    return-object v0

    :super
    invoke-super {p0}, Landroid/content/ContextWrapper;->getApplication()Landroid/content/Context;

    move-result-object v0

    return-object v0
.end method

.method public getApplicationContext()Landroid/content/Context;
    .locals 1

    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->delegate:Landroid/app/Application;

    if-eqz v0, :super

    return-object v0

    :super
    invoke-super {p0}, Landroid/content/ContextWrapper;->getApplicationContext()Landroid/content/Context;

    move-result-object v0

    return-object v0
.end method

.method public createPackageContext(Ljava/lang/String;I)Landroid/content/Context;
    .locals 1
    .param p1, "packageName"    # Ljava/lang/String;
    .param p2, "flags"    # I

    :try_start_0
    iget-object v0, p0, Lcom/sakuqi/steady/SteadyApplication;->delegate:Landroid/app/Application;

    # delegate 为空（还没绑定）才回退到 super。
    if-eqz v0, :super

    invoke-virtual {v0, p1, p2}, Landroid/content/Context;->createPackageContext(Ljava/lang/String;I)Landroid/content/Context;

    move-result-object v0

    if-eqz v0, :super

    return-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :super
    invoke-super {p0, p1, p2}, Landroid/content/ContextWrapper;->createPackageContext(Ljava/lang/String;I)Landroid/content/Context;

    move-result-object v0

    return-object v0

    :catch_0
    move-exception v0

    invoke-super {p0, p1, p2}, Landroid/content/ContextWrapper;->createPackageContext(Ljava/lang/String;I)Landroid/content/Context;

    move-result-object v0

    return-object v0
.end method
