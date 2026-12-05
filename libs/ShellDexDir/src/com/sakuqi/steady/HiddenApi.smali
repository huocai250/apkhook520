# 隐藏 API 豁免阶梯（v3 核心）。
#
# 背景：v2 只有一条路——反射 VMRuntime.setHiddenApiExemptions + DexPathList.makePathElements
# 把解密后的宿主 dex 塞进 BaseDexClassLoader。Android 10+ 对隐藏 API 全面 deny，
# 这条路在真机上必崩（VerifyError/NoSuchMethodException → 白屏）。
#
# v3 改成阶梯，按 meta-data apkhook_hiddenapi 选择，一档失败就下一档，全程 try/catch：
#   direct   老路（getDeclaredMethod + setAccessible），Android <= 9 可靠
#   unsafe   getDeclaredMethod 被拦时改用 getDeclaredMethods() 全量枚举，
#            按名字 + 参数个数匹配，setAccessible 失败也照样拿 Method 去 invoke
#   auto     SDK_INT < 29 → direct；>= 29 → unsafe；都失败由调用方走落地 DexClassLoader
#   off      完全不碰隐藏 API，直接走落地路径
#   inmemory 不走豁免，由调用方用 InMemoryDexClassLoader（API 26+）
#
# 每一档的结果都会通过 ProxyUtils.stage() 落 logcat(tag=steady) 与 apkhook_stage.log，
# 现场排障不需要连 adb 也能拿到证据。
.class public final Lcom/sakuqi/steady/HiddenApi;
.super Ljava/lang/Object;
.source "HiddenApi.java"

.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

# 返回 true 表示隐藏 API 豁免已生效（调用方可以继续用 v2 的 dexElements 注入）。
# 返回 false 表示这一轮没打通，调用方必须换路（落地 DexClassLoader），不得直接放弃。
.method public static apply(Landroid/content/Context;)Z
    .locals 5
    .param p0, "context"    # Landroid/content/Context;

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getHiddenApi()Ljava/lang/String;

    move-result-object v0

    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I

    # ---- 显式档位 ----
    const-string v2, "direct"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :a1

    invoke-static {}, Lcom/sakuqi/steady/HiddenApi;->direct()Z

    move-result v0

    return v0

    :a1
    const-string v2, "unsafe"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :a2

    invoke-static {}, Lcom/sakuqi/steady/HiddenApi;->unsafe()Z

    move-result v0

    return v0

    :a2
    const-string v2, "off"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :a3

    const-string v0, "hiddenapi:off"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/4 v0, 0x0

    return v0

    :a3
    const-string v2, "inmemory"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :auto

    const-string v0, "hiddenapi:inmemory"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/4 v0, 0x0

    return v0

    # ---- auto：API 29 是分水岭（10 起隐藏 API 名单强制生效）----
    :auto
    const-string v2, "hiddenapi:auto"

    invoke-static {v2}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/16 v2, 0x1d

    if-ge v1, v2, :auto_unsafe

    invoke-static {}, Lcom/sakuqi/steady/HiddenApi;->direct()Z

    move-result v0

    return v0

    :auto_unsafe
    invoke-static {}, Lcom/sakuqi/steady/HiddenApi;->unsafe()Z

    move-result v0

    return v0
.end method

# 老路：反射拿 VMRuntime 单例，再 setHiddenApiExemptions(["L"])。
.method private static direct()Z
    .locals 7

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

    if-eqz v1, :s_fail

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

    const-string v0, "hiddenapi:direct:ok"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/4 v0, 0x1

    return v0

    :s_fail
    const-string v0, "hiddenapi:direct:null"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/4 v0, 0x0

    return v0

    :catch_0
    move-exception v0

    const-string v1, "hiddenapi:direct:fail"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    return v0
.end method

# 准老路：getDeclaredMethod 被名字检查拦住时，改用 getDeclaredMethods() 全量枚举，
# 按（方法名, 参数个数）匹配；setAccessible 被拦也照样拿着 Method 去 invoke。
.method private static unsafe()Z
    .locals 7

    :try_start_0
    const-string v0, "dalvik.system.VMRuntime"

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    const-string v1, "getRuntime"

    const/4 v2, 0x0

    invoke-static {v0, v1, v2}, Lcom/sakuqi/steady/HiddenApi;->find(Ljava/lang/Class;Ljava/lang/String;I)Ljava/lang/reflect/Method;

    move-result-object v1

    if-eqz v1, :u_fail

    const/4 v2, 0x0

    new-array v2, v2, [Ljava/lang/Object;

    const/4 v3, 0x0

    invoke-static {v1, v3, v2}, Lcom/sakuqi/steady/HiddenApi;->call(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1

    if-eqz v1, :u_fail

    const-string v2, "setHiddenApiExemptions"

    const/4 v3, 0x1

    invoke-static {v0, v2, v3}, Lcom/sakuqi/steady/HiddenApi;->find(Ljava/lang/Class;Ljava/lang/String;I)Ljava/lang/reflect/Method;

    move-result-object v0

    if-eqz v0, :u_fail

    const/4 v2, 0x1

    new-array v2, v2, [Ljava/lang/Object;

    const/4 v3, 0x1

    new-array v3, v3, [Ljava/lang/String;

    const/4 v4, 0x0

    const-string v5, "L"

    aput-object v5, v3, v4

    const/4 v4, 0x0

    aput-object v3, v2, v4

    invoke-static {v0, v1, v2}, Lcom/sakuqi/steady/HiddenApi;->run(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Z

    move-result v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    if-eqz v0, :u_fail

    const-string v0, "hiddenapi:unsafe:ok"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/4 v0, 0x1

    return v0

    :u_fail
    const-string v0, "hiddenapi:unsafe:fail"

    invoke-static {v0}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    const/4 v0, 0x0

    return v0

    :catch_0
    move-exception v0

    const-string v1, "hiddenapi:unsafe:exception"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    return v0
.end method

# 找方法：先 getDeclaredMethod（能过就用），被拦则全量枚举。
# p2 = 参数个数（本阶梯只需要 0 参和 1 参两种，1 参固定是 String[]）。
.method private static find(Ljava/lang/Class;Ljava/lang/String;I)Ljava/lang/reflect/Method;
    .locals 9
    .param p0, "cls"    # Ljava/lang/Class;
    .param p1, "name"    # Ljava/lang/String;
    .param p2, "params"    # I

    const/4 v0, 0x0

    :try_start_0
    if-nez p2, :one

    const/4 v1, 0x0

    new-array v1, v1, [Ljava/lang/Class;

    goto :lookup

    :one
    const/4 v1, 0x1

    new-array v1, v1, [Ljava/lang/Class;

    const/4 v2, 0x0

    const-class v3, [Ljava/lang/String;

    aput-object v3, v1, v2

    :lookup
    invoke-virtual {p0, p1, v1}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    if-eqz v1, :enum

    const/4 v2, 0x1

    :try_start_1
    invoke-virtual {v1, v2}, Ljava/lang/reflect/Method;->setAccessible(Z)V
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    :acc
    move-object v0, v1

    return-object v0

    :enum
    :try_start_2
    invoke-virtual {p0}, Ljava/lang/Class;->getDeclaredMethods()[Ljava/lang/reflect/Method;

    move-result-object v1
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    if-eqz v1, :none

    array-length v2, v1

    const/4 v3, 0x0

    :loop
    if-ge v3, v2, :none

    aget-object v4, v1, v3

    invoke-virtual {v4}, Ljava/lang/reflect/Method;->getName()Ljava/lang/String;

    move-result-object v5

    invoke-virtual {p1, v5}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v5

    # 名字不相等就要跳过（v5=0）。原来写成 if-nez，等于「相等就跳过」，
    # 结果 find() 返回的是第一个名字不匹配的方法（真机表现为
    # IllegalArgumentException: method VMRuntime.getInstructionSet argument 1 ...）。
    if-eqz v5, :next

    invoke-virtual {v4}, Ljava/lang/reflect/Method;->getParameterTypes()[Ljava/lang/Class;

    move-result-object v5

    array-length v5, v5

    if-ne v5, p2, :next

    const/4 v6, 0x1

    :try_start_3
    invoke-virtual {v4, v6}, Ljava/lang/reflect/Method;->setAccessible(Z)V
    :try_end_3
    .catch Ljava/lang/Throwable; {:try_start_3 .. :try_end_3} :catch_3

    :acc2
    move-object v0, v4

    return-object v0

    :next
    add-int/lit8 v3, v3, 0x1

    goto :loop

    :none
    const/4 v0, 0x0

    return-object v0

    :catch_0
    move-exception v2

    goto :enum

    :catch_1
    move-exception v2

    goto :acc

    :catch_2
    move-exception v2

    const/4 v0, 0x0

    return-object v0

    :catch_3
    move-exception v6

    goto :acc2
.end method

# 反射调用并返回结果；异常吞掉返回 null。
.method private static call(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    .locals 2

    :try_start_0
    invoke-virtual {p0, p1, p2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    return-object v0

    :catch_0
    move-exception v0

    const-string v1, "hiddenapi:call failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    return-object v0
.end method

# 反射调用，只关心"有没有抛"，用于 void 方法。
.method private static run(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Z
    .locals 2

    :try_start_0
    invoke-virtual {p0, p1, p2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    const/4 v0, 0x1

    return v0

    :catch_0
    move-exception v0

    const-string v1, "hiddenapi:run failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    const/4 v0, 0x0

    return v0
.end method
