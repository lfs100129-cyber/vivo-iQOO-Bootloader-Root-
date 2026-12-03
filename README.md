# vivo-iQOO-Bootloader-Root-
说明: 本报告旨在系统记录 vivo/iQOO 高通平台 BL 与 AVB 信任链的逆向结论, 供社区复核与延续; 正文分析大部分由 AI agent辅助完成, 经研究者本人把关。   由于纯文本原因可能在不同机型出现换行问题，请多多见谅。
================================================================
vivo iQOO Z10 Turbo Pro (PD2453 / SM8735) Bootloader 与 Root机制研究报告
================================================================

研究时间: 2026-11 ~ 2026-12
设备: iQOO Z10 Turbo Pro (V2453A / PD2453)
SoC:  高通骁龙 8s Gen 4 (SM8735, 代号 pakala)
固件: PD2453C_A_15.0.8.15.W10.V000L1 (OriginOS 5 / Android 15)
内核: 6.6.57-android15-8-gda7e4eafe109-abogki418618663-4k (GKI)
研究性质: 自有设备安全研究, 全程纯静态分析, 未修改任何分区。
说明: 本报告旨在系统记录 vivo/iQOO 高通平台 BL 与 AVB 信任链的逆向结论, 供社区复核与延续; 正文分析大部分由 AI agent辅助完成, 经研究者本人把关。
  由于纯文本原因可能在不同机型出现换行问题，请多多见谅。
----------------------------------------------------------------
0. 摘要 (TL;DR)
----------------------------------------------------------------

1. PD2453 免拆机解锁 BL 的全部公开路径均不可行:
   - devinfo 解锁位判定被 vivo 改版: 真实判定位在 devinfo+0x124,
     旧 Neo8 式 +0x0D/+0x0E 不再参与判定;
   - 解锁仍需通过 secure 分区 RSA 票据校验 (绑定 emmcid);
   - vbmeta 顶层验签
   (validate_vbmeta_public_key) 只信任存储在
     vsecdata 分区证书库内的 OEM 根公钥, devinfo 用户公钥位
     (+0x94/+0x98) 在本 build 是"只写不读"的死字段;
   - 9008 无 vivo 签名 firehose; bbk_unlock_vivo 存在假 OKAY。

2. 核心新发现: OEM 信任根存储在普通 GPT 分区 "vsecdata"
   (约 4.5 MB, 前 4KB 为配置区)。其唯一完整性措施——内嵌
   SHA256 digest——实为"自愈"机制: ABL 每次加载都会重算并写回,
   match 与 not match 走同一出口, 因此不构成防篡改 (详见 §4.4)。

3. 由此得出一条理论闭环的编程器路线 (详见 §5):
   替换 vsecdata 内根公钥条目 + 用自签 key 重签整条 vbmeta 链
   = 绿锁通过 patched init_boot = 永久 root。
   锁状态位与 RPMB 全程不动, Tee 环境不变, 保数据。
   该路线未做工程验证, 执行前还有两项静态分析未完成,
   对应 §9 未决问题 1/2。

4. 不解锁条件下的实用路线维持现状: 临时 root (DirtyFrag 新版
   自带去 vr.ko + BTF 偏移自动计算) + 开机自动重跑准持久化。

5. 方法论修正: 此前社区(含本研究早期)普遍认为 ABL 内
   "GetUserKey"函数疑似 validate_vbmeta_public_key, 经完整逆向
   证实该函数实为 libavb persistent value 存储的底层读写
   (8 槽 name/value 表, 存于 devinfo+0x9A0, 每槽 94 字节),
   与 vbmeta 信任链无关。

本报告所有结论均可在 LinuxLoader.efi 静态副本上用 capstone
复现 (锚点见 §10), 原始镜像全程零改动。

----------------------------------------------------------------
1. 研究背景与动机
----------------------------------------------------------------

vivo 自 OriginOS 4 时代起对高通旗舰全面收紧 BL 解锁: 官方通道
关闭, fastboot flashing unlock 被 ABL 拒绝, 9008 (EDL) 需要
vivo 私钥签名的 firehose。社区转向两条路:

  a) 免解 BL 临时 root: 利用内核漏洞 (DirtyFrag / GhostLock 等)
     从用户态提权并加载 LKM, 重启失效, 需重跑;
  b) 解 BL / 永久 root: 需要让 ABL 接受非官方签名的镜像。

本研究围绕 (b) 展开, 目标是弄清三个问题:
  Q1: ABL 到底在哪里、以什么方式判定解锁状态?
  Q2: vbmeta 顶层验签 (AVB) 的信任根存放在哪里, 机制是什么?
  Q3: 在不改 bootloader 本体的前提下, 是否存在结构性突破口?

----------------------------------------------------------------
2. 方法论
----------------------------------------------------------------

2.1 样本与解包链

  abl_b.img (SHA256 536d56a7..., ELF32 ARM loader 封装)
    -> LZMA 压缩段 @0x1078
    -> UEFI Firmware Volume (0x9DCE08 字节)
    -> LinuxLoader.efi (AArch64 PE32+, 0xCC000 字节)

  偏移基准约定: 本文所有偏移为 LinuxLoader.efi 内偏移 (PE RVA)。
  早期社区帖使用的偏移 = FD 偏移 = PE 偏移 + 0xB8, 换算时注意。

2.2 工具

  python3 + capstone (CS_ARCH_ARM64) 自写反汇编与交叉引用脚本;
  自研 FFS/PE 解析器提取模块; 未使用手机, 全程只读副本。

2.3 验证纪律

  - 每个结论给出函数级锚点 (字符串 xref / ADRP+ADD 数据引用 /
    控制流汇合点), 供社区独立复核;
  - 区分「已验证 / 推断 / 未决」三档置信度;
  - 结论修正时明确记录 (如研究中期"digest 防篡改"的判断, 最终
    在 §4.4 被自愈机制结论推翻)。

----------------------------------------------------------------
3. 解 BL 各路径判决
----------------------------------------------------------------

3.1 devinfo 解锁位 (Neo8 式路线) — 不可行

  devinfo 分区 (4KB) 被 ABL 以 1:1 映射缓存在内存 0xBB000 处,
  读写都走缓存。关键字段:

    +0x000  头部 (magic "ANDROID-BOOT!" 字符串 @0x7BC51)
    +0x00D  标准 unlocked 位      — 仅在初始化/重置时被写,
    +0x00E  标准 critical 位        判定根本不读它
    +0x090  Neo8 式用户公钥区       — 只写不读 = 死字段
    +0x094  用户公钥长度
    +0x098  用户公钥数据
    +0x120  persistent 表初始化标志
    +0x124  [真实] unlock 判定位    — AvbOps.read_is_device_unlocked
    +0x125  [真实] critical 位        (0x1DD64) 读这两字节
    +0x1BC  证书指纹长度 (GetCertFingerPrint 家族)
    +0x1C0  证书指纹数据
    +0x9A0  persistent value 表 (8 槽 x 94B, 见 §4.2)
    +0xCA0  设备 ID 标志 / +0xCA4 长度(0x20) / +0xCA8..CC7 数据
    +0xE90  emmcid/UFS 绑定材料 (128B)

  结论: 改 +0x0D/+0x0E 无效 (判定位不读); 直接改 +0x124 也无效,
  因为解锁标志仍需通过 secure 分区 RSA 票据校验链。

3.2 secure 分区票据 — 不可伪造

  ABL 解锁流程: 读 secure 分区 -> 长度校验 [0x200, 0x402] ->
  0x463A8 参与 -> 与 "unlock2" 机制关联 (分区/模式名, 字符串
  @0x7A947, 与酷安 unlock1/unlock2 区分帖对应) -> 失败则打印
  "verify fail! rebooting the device to bootloader" 并重启回
  fastboot。票据绑定 emmcid (实现于 0x45284, 材料存 devinfo
  +0xE90 的 128B UFS 数据), 需 vivo 私钥签发。

  本机 secure 分区当前全零 (已验证), 无票据。

3.3 9008 / 商业工具 — 不可行

  SM8735 无公开的 vivo 签名 firehose; 商业工具对 PD2453 仅提供
  FRP/EDL/Relock。iQOO Neo9 (PD2338) 的社区逆向报告另证实
  bbk_unlock_vivo 存在"假 OKAY" (返回 OKAY 但底层无持久化提交),
  且标准 flashing unlock 不在其 ABL 的 37 项命令表中。

3.4 锁态自签 (YELLOW) — 本机不可行, 机制已还原

  iQOO 13 (PD2408) 有社区成功案例, 但那是该机型 ABL 保留了读取
  devinfo 用户 key 的分支。PD2453 本 build:
  - validate_vbmeta_public_key (0x463A8) 对 devinfo 缓存
    (0xBB000) 的引用数 = 0 (全量交叉引用扫描);
  - 同机型 PD2453 在 16.1.13.0 固件上做过 Stage B 的案例以
    "Your device is corrupt" 重启循环送售后告终。
  结论: 单改 vbmeta/init_boot (不动 vsecdata) 必失败。

----------------------------------------------------------------
4. ABL 逆向核心发现
----------------------------------------------------------------

4.1 解包链与模块布局

  LinuxLoader.efi 含完整 libavb (AvbSlotVerify/AvbOps) 与
  BoringSSL (crypto/fipsmodule/digest)。AvbOps 结构在 0x484B0
  处填充 (malloc 0x78), 关键槽位:

    +0x18  validate_vbmeta_public_key      = 0x463A8
    +0x38  read_rollback_index             = 0x47AB4 (32 slot)
    +0x40  write_rollback_index            = 0x47B98
    +0x48  read_is_device_unlocked         = 0x47CEC -> 0x1DD64
    +0x50  read_permanent_attributes       = 0x47D80
    +0x58  read_permanent_attributes_hash  = 0x4819C
    +0x60  read_persistent_value           = 0x482B4 -> 0x1EB74
    +0x68  write_persistent_value          = 0x483AC -> 0x1ECE4
    +0x70  validate_public_key_for_partition (8 参数) = 0x47810

4.2 persistent value 机制 (GetUserKey 的真实身份)

  函数 0x1EB74 (早期被误判为 validate_vbmeta_public_key) 实为
  persistent value 查询底层。存储在 devinfo 偏移 0x9A0 起,
  8 槽 x 94 字节 (总 0x2F0, 恰为社区早期观察到的"步长 0x5e/
  总长 0x2f0"现象), 每槽布局:

    +0x00 u16 active     (1=有效; 满槽报 "No more slot available")
    +0x02 u16 name_len   (name <= 0x38 = 56 字节)
    +0x04 u16 value_len  (value <= 0x20 = 32 字节)
    +0x06 char name[56]
    +0x3E u8   value[32]

  配套 API: GetUserKey (0x1EB74) / WritePersistentValue (0x1ECE4,
  成功后经 0x1F1C0 路径持久化) / EraseUserKey。devinfo+0x120 为
  表初始化标志。这套机制与 iQOO Neo9 报告观察到的"0xC90 配置区
  提交"完全吻合 (0x9A0 + 0x2F0 = 0xC90), 说明两代平台 devinfo
  布局同源。

4.3 validate_vbmeta_public_key 与 vsecdata 证书库

  0x463A8 数据链:

    0x463A8 (AvbOps+0x18)
      -> bl 0x46BC4  LoadPermanentAttr(name, out)
           -> bl 0xB5CC(w0=0x20E)   通用分区/文件读取服务
                -> gBS LocateProtocol (BlockIo2/BlockIo GUID)
                -> DevicePath 匹配 -> blr [协议+0x18] ReadBlocks
                -> 失败串 "Unable to get Filesystem" @0x7D30B
           -> TLV 解析组装 (device_id TLV: type=1/tag=4/len=0x14)
      -> bl 0x1663C  条目计数
      -> 取库内根公钥 (key size 为运行时字段, 位于子结构+0xC;
         块上限 +0x18)
      -> blr [证书结构+0x18]  RSA 运算: 用根公钥验 vbmeta 传入
         公钥的签名块 (metadata 块切分: udiv/msub + 块数上限)
      -> 成功: 输出缓冲游标累加, 信任成立

  即: validate_vbmeta_public_key 是 "从 vsecdata 证书库取 OEM
  根公钥 -> RSA 验签 vbmeta 公钥" 的 key rotation 式验证, 不是
  单一 key 的 memcmp 白名单。信任根 = vsecdata 库内容。

4.4 vsecdata 分区机制 (本研究最重要的发现)

  加载器 0x39658 完整控制流:

    1) bl 0xB5CC(w0=0x16, x4=vivo GUID @0x97F78) 打开/定位分区
    2) 状态字分派: 0=用缓存直接返回; 1=完整加载; 其他=错误
    3) 读 Media.BlockSize, 计算总容量
    4) 容量校验: 总块数 x 块大小 == 0x481000 (约 4.5 MB)
       —— vsecdata 实际大小约 4.5MB, 不是 4KB
    5) ReadBlocks 全分区读入内存
    6) 双读一致性校验 (memcmp 两次读取结果, 防读写竞争)
    7) 前 4KB 拷入全局缓存 0xBCF80, 释放大缓冲
    8) SHA256(缓存[0x000:0xFE0]) 与 缓存[0xFE0:0x1000] 的 32B
       digest 比对 (BoringSSL, update 长度 0xFE0 为立即数)
    9) match 与 not match 汇合同一出口 (0x39AE4) -> 0x398D8 ->
       bl 0x39B30: 重算 SHA256 并经 0xB5CC(w0=0x16) 写回分区
       not match 仅打印 "ERROR:%a secdata digest not match"
       (@0x87271, 引用于 0x39AD4), 之后照常接受数据

  判决:
    a) digest 是自愈/首次初始化机制, 不是防篡改机制。任何对
       vsecdata 数据的修改, ABL 下次加载时会自动重算 digest
       写回并无条件接受。完整性对抗 = 0。
    b) vivo 的威胁模型显然假定该分区无攻击者写入面 (锁态 fastboot
       拒写全部分区)。该假设对编程器/TEE 层攻击不成立。
    c) 诚实标注: 自愈结论来自静态控制流 (match/not match 汇合点
       + 写回调用), 未做运行时实证; TEE 侧是否存在二次校验未知。

----------------------------------------------------------------
5. 编程器路线: 理论闭环分析 (未工程验证)
----------------------------------------------------------------

基于 §4.4, 存在一条结构性路线 (为完整性和社区讨论价值记录于此;
本研究未执行, 也不构成操作建议):

  前提: 编程器 (UFS 离线读写), 拆机。全程锁状态位 (devinfo+0x124
  与 RPMB) 不动, Tee 环境不变, 保数据。

  1) 读出 vsecdata 原镜像并留 SHA256 (该分区不在常规备份清单内!)
  2) 生成自签 RSA key; avbtool 用新 key 重签整条 vbmeta 链
     (vbmeta / vbmeta_oem / vbmeta_system / vbmeta_vgc) 及
     patched init_boot 的 hash descriptor
  3) 以原镜像为底本, 仅替换前 4KB 内的根公钥 TLV 条目为自签公钥
     (device_id 等设备绑定字段保留); 依据 §4.4, 无需重算 digest
  4) 编程器离线写回 vsecdata + 重签 vbmeta 各分区 + init_boot_b
     (锁态 fastboot 拒写, 这是全程必须编程器的原因)
  5) ABL 加载 vsecdata -> digest 自愈 -> 根公钥=自签 key ->
     自签 vbmeta 验签通过 -> 绿锁 + patched init_boot -> 永久 root

  风险与边界:
  - 失败 (TLV 构造错/签名错/patch 坏) 的表现预期为拒启; 编程器
    回写原件即回到出厂态, 可恢复性等同"拆字库"兜底路线本身;
  - OTA 会重刷 vbmeta (官方 key) 使 root 失效, 需重走流程;
  - 与 16.1.13.0 翻车案例不冲突: 那是单腿 (只改 vbmeta), 本路线
    双腿同步 (vsecdata 换 key + 重签);
  - 与 MTK 平台 (Neo8 Pro 帖) 的 LK patch 路线不同: 高通平台的
    abl 本体被 QSEE 启动链签名保护, 无 cert bypass 缺口, 因此
    只能走"数据分区换信任根"而不是"patch bootloader 本体"。

----------------------------------------------------------------
6. vr.ko 对抗与临时 root 现状
----------------------------------------------------------------

6.1 vr.ko (vivo 千镜架构内核防护模块)

  - Kprobe 监控 commit_creds / do_execve / ptrace / 模块加载,
    加 2 秒周期 task_struct 全量扫描;
  - 代码段 CRC 自校验: 直接 patch 自身必触发 panic, 需先中和
    自校验入口;
  - 加载后从模块链表脱链隐藏;
  - 固有短板: 不保护 task_struct/cred 等数据结构, 纯内存瞬时
    改写 (pread64/pwrite64) 无法被钩子检测; 2 秒扫描窗口。

6.2 三级对抗体系 (Neo9 综述方法论)

  一级 身份形态规避: 提权不改 euid (保持 2000), 仅写 fsuid=0 +
       全 capabilities, 文件系统视角 root, detect 查 euid 不命中;
  二级 per-task 标记清理: 清除 vr.ko 打的进程标记;
  三级 检测函数文本中和: 定位 detect 函数入口 (Neo9 上为
       .text+0x2ecc), 前 8 字节 patch 为 mov w0,#0; ret
       (00 00 80 52 c0 03 5f d6); 须用 ksud insmod (kallsyms
       通道), 写前对账 build-id, 写后回读核验; 软重启存活,硬重启需重部署。

  同机型 (Z10 Turbo Pro) 的 vr.ko 偏移已有社区计算公开
  (见参考资料 [13])。

6.3 本机现状

  新版 DirtyFrag (CVE-2026-43284 + CVE-2026-43500, page-cache
  写 LKM) 自带去除 vr.ko 与 BTF 偏移自动计算, 冷启动重跑即可
  稳定拿到 root; SukiSU-Nova v3.0.0-r1 作管理器。准持久化可上
  RootMyVivo / DFReroot (开机自动重跑)。OTA 已从网络层封死
  (内核 6.6.57 低于 DirtyFrag 修复线 6.6.138 / GhostLock 6.6.140,漏洞面保持)。

----------------------------------------------------------------
7. 漏洞储备地图 (vivo 高通机型, 截至 2026-12)
----------------------------------------------------------------

  CVE-2026-43499 GhostLock (rtmutex/futex PI 竞态)
      修复线 6.6.140 > 本机 6.6.57, 可用; Neo9 上实测单轮约 43 秒
      稳定提权 + KSU LKM 直连常驻 + 全程 SELinux Enforcing。
  CVE-2026-46242 BadEpoll
      社区标注"内核 6.6 以上的 vivo 设备可尝试",本机命中, 待实测。
  CVE-2026-64560 Zombietick (POSIX CPU timer 竞态)
      Neo10 有成功案例, 命中概率低, 可作灾备。
  CVE-2025-21479 / CVE-2026-21385 (Adreno KGSL)
      OriginOS 4~5 系列参考; 本机 Adreno 代际未验证。
  CVE-2026-43049 FFWheel / CVE-2026-43503/43504 DirtyClone /
  CVE-2026-64468/64469 Frostbind / CVE-2026-93189 Joyride
      已失效或仅半成品, 存档。

----------------------------------------------------------------
8. 安全观察
----------------------------------------------------------------

  a) vsecdata 的 digest 自愈设计使"完整性保护"名存实亡: 它只能防意外损坏 (断电写坏), 不能防任何主动写入。若 vivo 的威胁模型包含"防拆机改写", 这里是结构性缺陷; 建议厂商将 digest改为 keyed hash (key 在 RPMB/eFuse) 或引入 RPMB 版本计数器。
  b) Neo8 式 devinfo 用户公钥位 (+0x94/+0x98) 在本 build 已是只写不读的死字段, 但仍被保留写入/清零——死字段的存在会持续误导社区逆向方向, 建议厂商清理或文档化。
  c) ABL 内嵌跨平台字符串比较分支 (如 "sun", SM8750 系代号) 是工具误报的来源, 社区脚本判定 SoC 代号时应以实际 DT/ socinfo为准。
  d) 防御性建议同样适用社区侧: locked 设备的攻击面评估应把"数据分区承载信任根" 的架构作为审计点。

----------------------------------------------------------------
9. 未决问题
----------------------------------------------------------------

  1) TLV -> 144B AvbPermanentAttributes 的完整组装映射
     (public_key_signature[64] 是否被独立校验及其 key) —
     编程器路线执行前必须完成;
  2) vsecdata 库内根公钥条目的字节布局 (RSA modulus/n0inv/rr
     序列化格式) — 同上;
  3) digest 自愈是否被 TEE 侧二次校验兜底 (需运行时验证);
  4) vsecdata 4.5MB 中 4KB 之外区域的用途 (备份槽?);
  5) vsecdata 的运行时写入者 ("certificate to partition" 流程,
     疑为产线/首次激活);
  6) logfs 分区用途;
  7) devinfo 写回 (Flush) 的完整触发链;
  8) BadEpoll 在本机 (6.6.57) 的实测可用性;
  9) 本机 vr.ko detect 函数是否读取 task flags。

----------------------------------------------------------------
10. 复现指南
----------------------------------------------------------------

  环境任意装有 python3 + capstone 的主机 (无需手机):

    1) 取得本机 abl_b.img (备份或 dd, SHA256 536d56a7...)
    2) ELF32: 提取 LZMA 段 (文件偏移 0x1078 起, FORMAT_ALONE
       解压) -> abl_fd.bin (0x9DCE08 B)
    3) FD 内第一个 FFS 文件 (0x80) 的 PE32 section (0xB4)
       即 LinuxLoader.efi (0xCC000 B), Machine=0xAA64
    4) 关键锚点 (PE 偏移):

       字符串:
         "vsecdata"                          0x777B4  (xref 0x3A19C)
         "ERROR:%a secdata digest not match" 0x87271  (xref 0x39AD4)
         "secdata digest match"              0x79CE3
         "Unable to get Filesystem..."       0x7D30B
         "certificate to partition"          0x85D43
         "GetUserKey DeviceInfo not initalized" 0x7675F
         "EraseUserKey DeviceInfo not..."    0x77396
         "Unable to Write Device Info: 0x%x" 0x7F81F
         "No more slot available"            0x8CB54
         "verify fail! rebooting the device to bootloader" 0x86611
         "do nothing in lock"                0x791E6
         "verify pass in unlock"             0x7F020
         "unlock2"                           0x7A947
         "emmcid"                            0x80907
         "getid"                             0x7B903
         "hedgehog"                          0x795E3
         "chocolate"                         0x8BC94
         "sun"                               0x7BC4D
         "ANDROID-BOOT!"                     0x7BC51
         "crypto/fipsmodule/digest/digest.c" 0x76E0F

       GUID (0x98000 段):
         BlockIo    964e5b21-6459-11d2-8e39-00a0c969723b
         DevicePath 09576e91-6d3f-11d2-8e39-00a0c969723b
         BlockIo2   964e5b22-6459-11d2-8e39-00a0c969723b
         vivo 自定义 fe2555be-d716-4686-b9d0-79db5921b70d

       函数:
         0x39658  vsecdata 加载器 (容量校验/digest 校验/自愈)
         0x39B30  digest 重算 + 分区写回
         0xB5CC   通用分区/文件读写服务 (w0=对象 ID)
         0x463A8  validate_vbmeta_public_key (RSA 验签链)
         0x46BC4  属性/证书库加载
         0x1EB74  GetUserKey (persistent value 查询)
         0x1ECE4  WritePersistentValue
         0x1DD64  read_is_device_unlocked (读 devinfo+0x124/125)
         0x1EAE4  GetCertFingerPrint 底层
         0x1F010  设备 ID 材料生成 (devinfo+0xCA0..CC7)

       数据:
         0xBB000  devinfo 4KB 内存缓存
         0xBCF80  vsecdata 前 4KB 缓存 (digest @+0xFE0)

----------------------------------------------------------------
11. 风险边界与免责声明
----------------------------------------------------------------

  - 本研究在研究者自有设备上完成, 全程未修改任何分区与系统状态,
    所有分析在只读副本上进行, 原始镜像 SHA256 前后一致;
  - §5 编程器路线为静态分析推导的理论闭环, 未工程验证, 不构成
    操作建议; 任何拆机/分区改写操作的风险由操作者自担;
  - 涉及解锁与 root 的操作可能失去保修、触发安全机制、导致数据
    或设备不可用;
  - 本报告仅供移动端安全研究与设备所有权研究使用。

----------------------------------------------------------------
12. 参考资料 (按价值排序)
----------------------------------------------------------------

直接相关 (vivo/iQOO 解锁与 root):

  [1]  iQOO Neo8 解锁工具 (分代结论)
       https://github.com/Qingizi7/iQOO_Neo8_bl-unlock
  [2]  X90 Pro+ (PD2227) devinfo 解锁 + 持久 root + vr.ko 修复
       https://github.com/nyako-cake/x90pro-plus-root-guide
  [3]  X Fold 2 (PD2266) 解锁
       https://github.com/Zircon10086/vivo-xfold-2-unlock
  [4]  iQOO Neo9 (PD2338) 解锁分析 (状态位与镜像互斥)
       https://www.coolapk.com/feed/75044053
  [5]  iQOO Neo9S Pro+ (PD2403) 失败逆向 (RSA 票据校验)
       https://www.coolapk.com/feed/75277354
  [6]  iQOO 13 (PD2408) 锁态自签思路 (Stage A/B)
       https://www.coolapk.com/feed/75372929
  [7]  iQOO 13 锁态自签闭环 (YELLOW + vr.ko 根治 + SukiSU-Nova)
       https://www.coolapk.com/feed/75390390
  [8]  PD2453 同机型 Stage B 失败记录 (16.1.13.0)
       https://www.coolapk.com/feed/75328801
  [9]  酷安 unlock1/unlock2 区分
       https://www.coolapk.com/feed/74942996
  [10] 逆向 lk 免解 iQOO Neo8 Pro 的 bl 锁 (MTK 路线)
       https://www.coolapk.com/feed/75217262
  [11] vivo iQOO ABL 逆向阶段性报告 (Neo9)
       https://www.coolapk.com/feed/75158173
  [12] vivo iQOO Neo9 (PD2338) Root 研究 (漏洞地图 + vr.ko
       三级对抗 + 文本中和方法论)
       https://www.coolapk.com/feed/74180094
  [13] 基于 vivo vr.ko 内核安全模块的临时 Root 对抗技术研究报告
       (Z10 Turbo Pro 同机型, 含 vrpatch 偏移)
       https://www.coolapk.com/feed/73627324
  [14] 酷安 iQOO Neo7 竞速版教程
       https://www.coolapk.com/feed/74900704

临时 root / vr.ko 工具:

  [15] DirtyFrag (CVE-2026-43284 + CVE-2026-43500)
       https://github.com/V4bel/dirtyfrag
  [16] DirtyFrag-vr (vivo 分支, W1c disarm)
       https://github.com/DONGDERS/DirtyFalg-vr
  [17] KSuRoot (GhostLock + KernelSU late-load)
       https://github.com/hmascs/KSuRoot
  [18] RootMyVivo (开机自动重跑)
       https://github.com/zenyxx-xd/RootMyVivo
  [19] iqoo-temp-root (PD2453 工具箱)
       https://github.com/hybLOVE/iqoo-temp-root
  [20] DFReroot (packages.xml 注入自动重跑)
       https://github.com/polygraphene/DFReroot

背景 / 研究:

  [21] Bootloader 解锁现状榜
       https://www.appinn.com/bootloader-unlock-list/
  [22] PentestPartners: SDM660 ABL 研究
https://www.pentestpartners.com/security-blog/breaking-the-android-bootloader-on-the-qualcomm-snapdragon-660/
  注: 个别长链接在手机端会软换行显示, 属显示行为; 所有 URL 均为完整原始地址, 可整段复制后正常访问。
  [23] 老 vivo 解锁脚本 (vivo_bsp unlock_vivo)
       https://github.com/h4ckm310n/Unlock-Vivo
  [24] 临时 root 资料库
       https://github.com/fynks/awesome-temporary-root
  [25] CVE-2026-43284 记录
       https://vulnerability.circl.lu/vuln/CVE-2026-43284

----------------------------------------------------------------
致谢
----------------------------------------------------------------

本研究建立在前述社区工作之上, 特别是酷安错弦序、Umarekawari、图灵和冯诺依曼老祖保佑我、清风南辞等作者的公开逆向成果, 以及V4bel / DONGDERS / hmascs / zenyxx-xd / hybLOVE / polygraphene等开发者的工具链。所有基于其他社区工作判断错误由本研究自行负责, 欢迎指正。

(完)
