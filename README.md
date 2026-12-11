# SlewBox Archive 回转排土试车匣离线编解码与台阶堆存验签系统

`SlewBox Archive` 面向无稳定外网的露天矿大型全回转排土机联调试车场景，提供车载闪存监测卡带的二进制归档编解码、畸形字节流有界重同步恢复、跨固件协议版本转写，以及 125 米回转扇区排料堆存与趟次封签离线验签能力。

## 核心架构与目录职责

- `src/types/contracts.ts`：定义 `SBR1`（`v1` 定长粗格网）与 `SBR2`（`v2` 位打包差分流）协议常量、五类监测记录帧数据契约、结构化故障码及 `CRC-16/MODBUS`、`CRC-32` 与 `SHA-256` 校验原语。
- `src/bitpack/`：实现位级游标 `BitReader` / `BitWriter` 与 `riceSectorCodec`，支持 72 扇区（每 5 度一格覆盖 360 度回转圆周）稀疏游程掩码和 `ZigZag + Golomb-Rice` 一阶差分编码，严格拦截一元编码商跑飞、扇区越界、重叠倒退游程、尾部非零脏填充比特及非法 UTF-8 标签。
- `src/capsule/`：实现双层校验信封编解码（`envelope.ts`）、支持任意切块输入与伪魔数前瞻边界确认的流式重同步扫描器（`streamScanner.ts`），以及带规范逻辑摘要核验和亚格网精度保护的离线跨版本转写器（`transcoder.ts`）。
- `src/bench/`：实现全回转排土运动学台账（`kinematicsLedger.ts`）与趟次封签审计器（`passAuditor.ts`），管理传感器标定基准、自移步进转场坐标原点切换、未封签趟次零点回溯订正、台阶扇区累计堆存与坡顶沉降阈值，并区分原流重放、跨版本等价重复与同序号载荷篡改冲突。
- `src/cartridge/journalStore.ts`：提供基于原子文件替换与清单摘要校验的离线卡带持久化仓，支持崩溃遗留临时文件清理、进程重启确定性重放及绑定原始字节偏移切片的试车放行凭据签发与复验；并可归档「标准 SBR2 转写流 + 恢复副件」交接资料，供厂档案台在无现场原卷时还原原收件。
- `src/recovery/restorationSidecar.ts`：实现与本次发布配套的恢复副件（`SBRX`）编解码。标准 SBR2 转写流只承载可正常解码的帧；副件仅补足转写流无法表达的信息——每个正常帧的来源协议版本、少数不可确定性回建帧的原始字节覆盖、从未穿过正常解码的坏段原始字节（含坏段内嵌诱惑帧），以及原卷长度、原卷 `SHA-256`、可读帧证据摘要与转写流绑定摘要。正常帧按「SBR2 解码 → 原版本重编码」逐字节重建，2 万帧仅约 2.5 KiB 固定开销。
- `src/recovery/archiveDesk.ts`：厂档案台交接入口。同批交付校验体积预算、原卷字节摘要还原、按原卷字节位置说明可核范围与未收齐范围、正常帧台账/封签/重复归属对齐，以及已签发旧凭据的原始收件核对。
- `src/fuzz/adversarialMutator.ts`：内置固定种子确定性畸形字节流变异、任意切块等价性比对与尾随合法哨兵帧恢复回归引擎。
- `src/cli/main.ts`：提供 `ingest`、`inspect`、`transcode`、`handover`、`restore`、`verify-legacy`、`fuzz-verify` 与 `demo` 命令行入口。

## 构建、测试与离线验收

使用 Node.js 22+ 与预装的 TypeScript 编译器在离线环境直接执行：

```bash
npm run build
npm test
npm run acceptance
```

命令行常见用法：

```bash
node dist/src/cli/main.js demo
node dist/src/cli/main.js fuzz-verify --seed 20261211 --iterations 48
node dist/src/cli/main.js ingest --store ./runtime-store --cartridge cart-01 --input ./sample.sbx
node dist/src/cli/main.js inspect --store ./runtime-store
node dist/src/cli/main.js transcode --input ./v1.sbx --output ./v2.sbx --to 2
node dist/src/cli/main.js handover --input ./cart.sbx --out ./handover --cartridge cart-01 --release rel-2026-12
node dist/src/cli/main.js restore --sbr2 ./handover/cart-01.sbr2 --sidecar ./handover/cart-01.sbrx --original ./cart.sbx
node dist/src/cli/main.js restore --sbr2 ./handover/cart-01.sbr2 --sidecar ./handover/cart-01.sbrx   # 仅转换流先到：只做新版阅读
node dist/src/cli/main.js verify-legacy --sbr2 ./handover/cart-01.sbr2 --sidecar ./handover/cart-01.sbrx --certificate ./legacy-cert.json
```

## 双交付与档案还原约定

- `handover` 产出的 `.sbr2` 是标准 SBR2 帧序列，任何符合规范的读端均可直接读取；`.sbrx` 是与之绑定的恢复副件。
- 以两万条可无损往返的 SBR1 记录夹带首/中/尾合成坏段为基准，转写流与恢复副件合计不超过标准 SBR2 转写流体积的 115%（实测约 103%）。
- 原卷在场时可逐字节对照；原卷缺失时仅凭同批材料即可独立核对原卷 `SHA-256` 与全部可读帧。
- 正常帧的台账、封签与重复归属必须与原卷一致；坏段永不转化为新版有效记录。
- 已签发的旧凭据按原卷字节位置核对原始收件与帧切片；只有某份凭据的全部证据区间均收齐并证实，才判该凭据核对通过。未收齐范围不计入已复验。
- 只有转换流先到时可办理新版阅读，但不出具「原卷已复核」结论；还原资料与本次 SBR2 不配套时，保留已验证的新归档并报告原件不可还原。
