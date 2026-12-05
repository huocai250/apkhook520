# 壳的运行时配置：全部来自 AndroidManifest 的 <meta-data>。
#
# v3 起把原来写死在 smali 里的常量（assets 子目录、AES key 来源）抽成可配置项，
# stealth/马甲包场景下每只包可以给不同的 salt / 签名摘要 / 资产目录名。
#
# 铁律：**任何键缺失、类型不对、meta-data 读不到，都必须回落到 v2 的默认值**，
# 行为与 2.x 逐字节一致（assets=apkhook、kdf=0 静态 key、hiddenapi=auto）。
# 因此本类所有读取都包在 try/catch 里，绝不向调用方抛异常。
.class public final Lcom/sakuqi/steady/ShellConfig;
.super Ljava/lang/Object;
.source "ShellConfig.java"

# 缺省值（与 v2 行为对齐）
.field public static final DEFAULT_ASSETS:Ljava/lang/String; = "apkhook"

.field public static final DEFAULT_HIDDENAPI:Ljava/lang/String; = "auto"

# meta-data 键名表
.field private static final KEY_ASSETS:Ljava/lang/String; = "apkhook_assets"

.field private static final KEY_HIDDENAPI:Ljava/lang/String; = "apkhook_hiddenapi"

.field private static final KEY_KDF:Ljava/lang/String; = "apkhook_kdf"

.field private static final KEY_SALT:Ljava/lang/String; = "apkhook_salt"

.field private static final KEY_SIGSHA:Ljava/lang/String; = "apkhook_sigsha"

# 缓存：Bundle 与解析后的值（attachBaseContext 里只读一次）
.field private static bundle:Landroid/os/Bundle;

.field private static assets:Ljava/lang/String;

.field private static kdf:I

.field private static salt:Ljava/lang/String;

.field private static sigsha:Ljava/lang/String;

.field private static hiddenapi:Ljava/lang/String;

.field private static pkg:Ljava/lang/String;


.method static constructor <clinit>()V
    .locals 1

    const-string v0, "apkhook"

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->assets:Ljava/lang/String;

    const-string v0, "auto"

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->hiddenapi:Ljava/lang/String;

    const-string v0, ""

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->salt:Ljava/lang/String;

    const-string v0, ""

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->sigsha:Ljava/lang/String;

    const-string v0, ""

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->pkg:Ljava/lang/String;

    const/4 v0, 0x0

    sput v0, Lcom/sakuqi/steady/ShellConfig;->kdf:I

    return-void
.end method

.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

# 读一次 meta-data：PackageManager(GET_META_DATA) -> ApplicationInfo.metaData。
# 失败只记日志，保留 clinit 的缺省值。
.method public static load(Landroid/content/Context;)V
    .locals 4
    .param p0, "context"    # Landroid/content/Context;

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;

    move-result-object v0

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->pkg:Ljava/lang/String;

    # 第一条路：Context.getApplicationInfo()，这是 LoadedApk 里那份，可能是完整解析过的
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v1

    if-eqz v1, :pm

    iget-object v2, v1, Landroid/content/pm/ApplicationInfo;->metaData:Landroid/os/Bundle;

    if-eqz v2, :pm

    invoke-virtual {v2}, Landroid/os/Bundle;->isEmpty()Z

    move-result v3

    if-eqz v3, :pm

    sput-object v2, Lcom/sakuqi/steady/ShellConfig;->bundle:Landroid/os/Bundle;

    const-string v1, "load: metaData ok (context)"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    goto :reload

    :pm
    # 第二条路：PackageManager，Android 17 在 attach 阶段这里可能给空 Bundle
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object v1

    const/16 v2, 0x80

    invoke-virtual {v1, v0, v2}, Landroid/content/pm/PackageManager;->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;

    move-result-object v1

    if-eqz v1, :nul

    iget-object v2, v1, Landroid/content/pm/ApplicationInfo;->metaData:Landroid/os/Bundle;

    if-eqz v2, :nul

    sput-object v2, Lcom/sakuqi/steady/ShellConfig;->bundle:Landroid/os/Bundle;

    invoke-virtual {v2}, Landroid/os/Bundle;->isEmpty()Z

    move-result v3

    if-eqz v3, :empty

    const-string v1, "load: metaData ok (pm)"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    goto :reload

    :empty
    const-string v1, "load: metaData empty (attach 阶段读不到，onCreate 再读)"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    goto :reload

    :nul
    const-string v1, "load: appInfo/metaData null"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :reload
    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->reload()V

    return-void

    :catch_0
    move-exception v0

    const-string v1, "ShellConfig: read meta-data failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->reload()V

    return-void
.end method

# 把 meta-data 解析成静态字段。全部键都可缺省。
.method private static reload()V
    .locals 4

    :try_start_0
    # apkhook_assets：资产子目录名（壳按 assets/<值>/dex/classesN.bin 找）
    const-string v0, "apkhook_assets"

    invoke-static {v0}, Lcom/sakuqi/steady/ShellConfig;->read(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    if-nez v1, :a1

    const-string v0, "apkhook"

    :a1
    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->assets:Ljava/lang/String;

    :try_start_1
    # apkhook_hiddenapi：auto|direct|unsafe|inmemory|off
    const-string v0, "apkhook_hiddenapi"

    invoke-static {v0}, Lcom/sakuqi/steady/ShellConfig;->read(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z

    move-result v1
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    if-nez v1, :h1

    const-string v0, "auto"

    :h1
    invoke-virtual {v0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v0

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->hiddenapi:Ljava/lang/String;

    :try_start_2
    # apkhook_kdf：0=静态 key（v2），2=SHA-256 派生 key（L2）
    const-string v0, "apkhook_kdf"

    const/4 v1, 0x0

    invoke-static {v0, v1}, Lcom/sakuqi/steady/ShellConfig;->readInt(Ljava/lang/String;I)I

    move-result v0

    sput v0, Lcom/sakuqi/steady/ShellConfig;->kdf:I

    # apkhook_salt：L2 派生的 16 字节 hex salt（按字符串原样参与摘要）
    const-string v0, "apkhook_salt"

    invoke-static {v0}, Lcom/sakuqi/steady/ShellConfig;->read(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->salt:Ljava/lang/String;

    # apkhook_sigsha：签名证书 SHA-256 的 hex（L2 派生输入）
    const-string v0, "apkhook_sigsha"

    invoke-static {v0}, Lcom/sakuqi/steady/ShellConfig;->read(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    sput-object v0, Lcom/sakuqi/steady/ShellConfig;->sigsha:Ljava/lang/String;
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :ret
    return-void

    # 注意：ART 的校验器会做类型合并。异常边跳回 :a1/:h1 时，若 v0 里放的是
    # Throwable，而正常边 v0 是 String，:a1 处的 sput-object(v0 -> String 字段)
    # 就会被判成 "register v0 has type Object but expected String" → VerifyError。
    # 所以异常处理里必须把 v0 显式恢复成字符串，Throwable 另存别的寄存器。
    :catch_0
    move-exception v3

    const-string v0, "apkhook"

    goto :a1

    :catch_1
    move-exception v3

    const-string v0, "auto"

    goto :h1

    :catch_2
    move-exception v0

    const-string v1, "ShellConfig: parse kdf/salt failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    goto :ret
.end method

# Bundle.getString，拿不到一律给空串（调用方再套缺省值）
.method private static read(Ljava/lang/String;)Ljava/lang/String;
    .locals 2
    .param p0, "key"    # Ljava/lang/String;

    const-string v0, ""

    :try_start_0
    sget-object v1, Lcom/sakuqi/steady/ShellConfig;->bundle:Landroid/os/Bundle;

    if-eqz v1, :null

    invoke-virtual {v1, p0}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    if-eqz v0, :null

    return-object v0

    :null
    const-string v0, ""

    return-object v0

    :catch_0
    move-exception v1

    const-string v0, ""

    return-object v0
.end method

# Bundle.getInt；manifest 里写成字符串 "2" 也认。
.method private static readInt(Ljava/lang/String;I)I
    .locals 2
    .param p0, "key"    # Ljava/lang/String;
    .param p1, "def"    # I

    :try_start_0
    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->bundle:Landroid/os/Bundle;

    if-eqz v0, :def

    invoke-virtual {v0, p0, p1}, Landroid/os/Bundle;->getInt(Ljava/lang/String;I)I

    move-result p1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :def
    return p1

    :catch_0
    move-exception v0

    :try_start_1
    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->bundle:Landroid/os/Bundle;

    if-eqz v0, :keep

    invoke-virtual {v0, p0}, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    if-eqz v0, :keep

    invoke-virtual {v0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v0

    invoke-static {v0}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I

    move-result p1
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :keep
    return p1

    :catch_1
    move-exception v0

    return p1
.end method

.method public static getAssets()Ljava/lang/String;
    .locals 1

    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->assets:Ljava/lang/String;

    return-object v0
.end method

.method public static getHiddenApi()Ljava/lang/String;
    .locals 1

    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->hiddenapi:Ljava/lang/String;

    return-object v0
.end method

.method public static getKdf()I
    .locals 1

    sget v0, Lcom/sakuqi/steady/ShellConfig;->kdf:I

    return v0
.end method

.method public static getSalt()Ljava/lang/String;
    .locals 1

    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->salt:Ljava/lang/String;

    return-object v0
.end method

.method public static getSigSha()Ljava/lang/String;
    .locals 1

    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->sigsha:Ljava/lang/String;

    return-object v0
.end method

.method public static getPkg()Ljava/lang/String;
    .locals 1

    sget-object v0, Lcom/sakuqi/steady/ShellConfig;->pkg:Ljava/lang/String;

    return-object v0
.end method
