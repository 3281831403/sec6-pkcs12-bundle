sec6-pkcs12-bundle
====================

证书迁移服务要从 PKCS#12 的 PFX 文件里读出密钥袋与证书袋，但线上既出现过被篡改的旧备份仍然导入成功，也出现过带中文别名的证书在解析后名字变成乱码。契约要求：输入是严格 DER 的 PFX，最外层必须是 SEQUENCE 且前后不得有多余字节，version 必须是 3；authSafe 是 ContentInfo，contentType 必须是 data（1.2.840.113549.1.7.1），其 [0] 显式标签内必须恰好是一个非空 OCTET STRING，内容字节就是 AuthenticatedSafe；AuthenticatedSafe 是 SEQUENCE OF ContentInfo，每一项的 contentType 同样必须是 data，同样按 [0] 加 OCTET STRING 取出 SafeContents；SafeContents 是 SEQUENCE OF SafeBag，袋子的顺序必须保持；SafeBag 是 SEQUENCE，bagId 是 OID 且只允许 keyBag、pkcs8ShroudedKeyBag、certBag、crlBag、secretBag、safeContentsBag 六种，遇到未登记的 OID 必须拒绝，bagValue 必须由 [0] 显式标签包裹且内部恰好是一个完整的 DER 值，keyBag 的值必须是 SEQUENCE；certBag 的值必须是 SEQUENCE {类型 OID 为 x509Certificate（1.2.840.113549.1.9.22.1），[0] 内 OCTET STRING}；safeContentsBag 的值按同样规则递归解析，嵌套深度不得超过 4；属性集合只允许出现在第三项，必须是 SET OF Attribute，每个 Attribute 是 SEQUENCE {OID, SET OF 单值}，同一 OID 不得重复出现，friendlyName（1.2.840.113549.1.9.20）的值必须是 BMPString 并按 UTF-16 大端解码，localKeyId（1.2.840.113549.1.9.21）的值必须是 OCTET STRING；macData 可以缺省，出现时必须是 SEQUENCE {DigestInfo, macSalt, iterations}，DigestInfo 的算法只允许 SHA-256（2.16.840.1.101.3.4.2.1），参数只允许缺省或 NULL，且摘要长度为 32，macSalt 非空，iterations 缺省为 1 且必须是 1 到 100000 之间的整数，MAC 用 PKCS#12 附录 B.2 的 KDF（SHA-256，D 取 3 的重复，密码按 UTF-16 大端加两个零字节）导出 32 字节密钥后对 AuthenticatedSafe 的字节做 HMAC-SHA256，并做常量时间比较；MAC 不符必须报错。不变量：同一输入重复解析得到相同的袋顺序与属性值；任何标签、长度、类型或 MAC 异常统一抛出取值错误。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |