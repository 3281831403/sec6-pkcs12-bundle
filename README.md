sec6-pkcs12-bundle
====================

09:12 一份 macData 对不上的旧备份仍被导入；09:16 中文别名的证书读出来 friendlyName 是乱码；09:21 未登记的 bagId 被静默跳过。三件事都指向同一处待改行为：PFX 须严格 DER，外层 SEQUENCE 前后无多余字节，version 为 3；authSafe 为 ContentInfo，contentType 须为 data（1.2.840.113549.1.7.1），[0] 内恰好一个非空 OCTET STRING 即 AuthenticatedSafe；后者是 SEQUENCE OF ContentInfo，每项同为 data，按 [0] 加 OCTET STRING 取 SafeContents；SafeContents 为 SEQUENCE OF SafeBag 且袋子顺序保持；SafeBag 的 bagId 仅 keyBag、pkcs8ShroudedKeyBag、certBag、crlBag、secretBag、safeContentsBag 六种，未登记 OID 拒绝，bagValue 由 [0] 显式标签包裹且内部恰为一个完整 DER 值，keyBag 之值为 SEQUENCE；certBag 之值为 SEQUENCE{类型 OID 为 x509Certificate（1.2.840.113549.1.9.22.1），[0] 内 OCTET STRING}；safeContentsBag 递归解析，嵌套深度不超过 4；属性集仅第三项可有，为 SET OF Attribute，每项 SEQUENCE{OID, SET OF 单值}，同 OID 不重复，friendlyName（1.2.840.113549.1.9.20）为 BMPString 按 UTF-16 大端解码，localKeyId（1.2.840.113549.1.9.21）为 OCTET STRING；macData 可缺省，出现即 SEQUENCE{DigestInfo, macSalt, iterations}，算法仅 SHA-256（2.16.840.1.101.3.4.2.1），参数缺省或 NULL，摘要 32 字节，macSalt 非空，iterations 缺省 1 且限 1 至 100000；MAC 用 PKCS#12 附录 B.2 的 KDF（SHA-256，D 取 3 的重复，密码 UTF-16 大端加两个零字节）导出 32 字节密钥，再对 AuthenticatedSafe 字节做 HMAC-SHA256 并常量时间比较，不符即报错。同一输入袋序与属性值恒定，任何异常抛取值错误。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |