# 纯 Java 的 AES/ECB/PKCS5 解密，和打包端 utils/EncryptFile.py 完全一致。
#
# 为什么需要它：原壳解密只走 native（libsteady-lib.so 的 JNI 方法）。
# 一旦 .so 在设备上加载失败（ABI 不匹配、16KB 页、抽走 so 的加固方案），
# 壳就彻底没法解密 dex，宿主类全部找不到 → 打开即闪退，而且日志里只有
# 一条 loadLibrary 失败。改成「先 Java、失败再 native」，壳就不再依赖 so。
.class public final Lcom/sakuqi/steady/CryptoUtils;
.super Ljava/lang/Object;

# v3：解密用的 AES-128 key 缓存（kdf=2 时是派生 key，kdf=0 时是静态 key）
.field private static key:[B


# key 的取法（meta-data apkhook_kdf 决定）：
#   kdf=0（缺省，v2 行为）→ "huangdh'l,.AMWK;" 的 UTF-8 字节
#   kdf=2              → SHA-256("apkhook|v3|" + pkg + "|" + sigsha + "|" + salt) 前 16 字节
# 结果缓存在静态字段 key 里，避免每次解密都算一遍摘要。
# 注意：native decrypt([B)[B 里那把 key 与静态值同源（strings libsteady-lib.so 可见），
# 所以 kdf=2 时**只能**用它解；native 在 kdf=2 下不做兜底（见 SteadyApplication.decryptOne）。
.method public static dexKey()[B
    .locals 6

    sget-object v0, Lcom/sakuqi/steady/CryptoUtils;->key:[B

    if-eqz v0, :ret

    const/4 v0, 0x0

    :try_start_0
    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getKdf()I

    move-result v1

    const/4 v2, 0x2

    if-ne v1, v2, :static_key

    # ---- L2 派生 ----
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "apkhook|v3|"

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getPkg()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    const-string v2, "|"

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getSigSha()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    const-string v2, "|"

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-static {}, Lcom/sakuqi/steady/ShellConfig;->getSalt()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    const-string v2, "SHA-256"

    invoke-static {v2}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;

    move-result-object v2

    const-string v3, "UTF-8"

    invoke-virtual {v1, v3}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object v1

    invoke-virtual {v2, v1}, Ljava/security/MessageDigest;->digest([B)[B

    move-result-object v1

    # 取前 16 字节当 AES-128 key
    const/16 v2, 0x10

    new-array v0, v2, [B

    const/4 v2, 0x0

    const/4 v3, 0x0

    const/16 v4, 0x10

    invoke-static {v1, v2, v0, v3, v4}, Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V

    sput-object v0, Lcom/sakuqi/steady/CryptoUtils;->key:[B

    const-string v1, "CryptoUtils: kdf=2 derived key"

    invoke-static {v1}, Lcom/sakuqi/steady/ProxyUtils;->stage(Ljava/lang/String;)V

    goto :ret

    # ---- 静态 key（v2 行为）----
    :static_key
    const-string v1, "huangdh'l,.AMWK;"

    const-string v2, "UTF-8"

    invoke-virtual {v1, v2}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object v0

    sput-object v0, Lcom/sakuqi/steady/CryptoUtils;->key:[B
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :ret
    return-object v0

    :catch_0
    move-exception v0

    const-string v1, "CryptoUtils: derive key failed, use static key"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    :try_start_1
    const-string v1, "huangdh'l,.AMWK;"

    const-string v2, "UTF-8"

    invoke-virtual {v1, v2}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object v0

    sput-object v0, Lcom/sakuqi/steady/CryptoUtils;->key:[B
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    return-object v0

    :catch_1
    move-exception v0

    const/4 v0, 0x0

    return-object v0
.end method


# 与 utils/config.py 的 AESCryptKey 保持同步；kdf=2 时改用派生 key
.method public static decryptAes([B)[B
    .locals 4

    if-nez p0, :null

    :try_start_0
    const-string v0, "AES/ECB/PKCS5Padding"

    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;

    move-result-object v0

    invoke-static {}, Lcom/sakuqi/steady/CryptoUtils;->dexKey()[B

    move-result-object v1

    if-eqz v1, :null

    new-instance v2, Ljavax/crypto/spec/SecretKeySpec;

    const-string v3, "AES"

    invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V

    # 2 = Cipher.DECRYPT_MODE
    const/4 v1, 0x2

    invoke-virtual {v0, v1, v2}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V

    invoke-virtual {v0, p0}, Ljavax/crypto/Cipher;->doFinal([B)[B

    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    return-object v0

    :catch_0
    move-exception v0

    const-string v1, "CryptoUtils: aes decrypt failed"

    invoke-static {v1, v0}, Lcom/sakuqi/steady/ProxyUtils;->logE(Ljava/lang/String;Ljava/lang/Throwable;)V

    :null
    const/4 v0, 0x0

    return-object v0
.end method
