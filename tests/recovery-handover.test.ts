import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../src/capsule/envelope.js";
import { scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { BenchKinematicsLedger } from "../src/bench/kinematicsLedger.js";
import { PassAuditor } from "../src/bench/passAuditor.js";
import {
  buildManyLosslessV1Records,
  buildSyntheticSealedPassRecords,
} from "../src/fuzz/adversarialMutator.js";
import { RecordKind, sha256Hex } from "../src/types/contracts.js";
import {
  compareLedgerAlignment,
  deliverSbr2RestorationBundle,
  verifyHandoverMaterials,
  verifyLegacyCertificateAgainstRestoration,
} from "../src/recovery/archiveDesk.js";
import {
  buildRestorationSidecar,
  parseRestorationSidecar,
  readRestoredRange,
  readSbr2WithoutRestoration,
  restoreOriginalArchive,
} from "../src/recovery/restorationSidecar.js";

function corruptFrameBytes(): Buffer {
  const frame = encodeTelemetryFrame({
    revision: 1, rigId: 900, passId: 1, recordSeq: 3,
    payload: {
      kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45,
      cells: [{ sectorIndex: 4, rawDischargeKg: 52_000, inclinationMdeg: 2_400, driveTorqueNm: 910_000, crestSettleUm: 24_000 }],
    },
  });
  const copy = Buffer.from(frame);
  copy[copy.length - 1] = ((copy[copy.length - 1] ?? 0) ^ 0xff) & 0xff;
  return copy;
}

function makeCartridge(): { bytes: Buffer; headSpan: Buffer; midSpan: Buffer; tailSpan: Buffer } {
  const records = buildManyLosslessV1Records(20_000);
  const archive = encodeTelemetryArchive(records);
  const archiveFrames = scanTelemetryBuffer(archive).frames;
  assert.equal(archiveFrames.length, 20_000);
  const headSpan = Buffer.from([0x00, 0xff, 0x53, 0x42, 0x58, 0xa5, 0x13, 0x37, 0x99]);
  const midSpan = corruptFrameBytes();
  const tailSpan = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x42, 0x7e]);
  // 只在整帧边界插入坏段，保证损坏段与原卷帧之间没有跨帧截断。
  const cut = archiveFrames[Math.floor(archiveFrames.length / 2)]?.startOffset ?? 0;
  const bytes = Buffer.concat([
    headSpan,
    archive.subarray(0, cut),
    midSpan,
    archive.subarray(cut),
    tailSpan,
  ]);
  return { bytes, headSpan, midSpan, tailSpan };
}

describe("SBR2 转写流与恢复副件同批交付、原卷字节还原与旧凭据核对", () => {
  it("两万条无损 SBR1 记录夹带首/中/尾坏段时，转写流为标准 SBR2 且合计体积不超过 115%", () => {
    const { bytes } = makeCartridge();
    const bundle = deliverSbr2RestorationBundle(bytes, {
      cartridgeId: "cart-20k", releaseId: "rel-2026-12", attachProvenanceTagOnUpgrade: true,
      enforceBudget: true,
    });
    assert.equal(bundle.sbr2StreamByteLength > 0, true);
    assert.equal(bundle.combinedRatio <= 1.15, true);
    assert.equal(bundle.withinBudget, true);

    const sbr2Scan = scanTelemetryBuffer(bundle.sbr2Stream, { recover: true });
    assert.equal(sbr2Scan.haltedFault, undefined);
    assert.equal(sbr2Scan.corruptSpans.length, 0);
    assert.equal(sbr2Scan.frames.length, 20_000);
    assert.equal(sbr2Scan.frames.every((f) => f.revision === 2), true);

    const parsed = parseRestorationSidecar(bundle.sidecarBytes);
    assert.equal(parsed.complete, true);
    assert.equal(parsed.readableFrameCount, 20_000);
    assert.equal(parsed.originalByteLength, bytes.length);
  });

  it("用同批材料还原原卷逐字节一致，并在缺少原卷时独立核对字节摘要与可读帧", () => {
    const { bytes, headSpan, midSpan, tailSpan } = makeCartridge();
    const bundle = deliverSbr2RestorationBundle(bytes, { cartridgeId: "cart-20k", releaseId: "rel-2026-12" });

    const restored = restoreOriginalArchive({
      sidecarBytes: bundle.sidecarBytes, targetStream: bundle.sbr2Stream, expectedReleaseId: "rel-2026-12",
    });
    assert.equal(restored.status, "ORIGINAL_REVERIFIED");
    assert.equal(restored.originalFullyReverified, true);
    assert.equal(restored.digestVerified, true);
    assert.equal(restored.restoredBytes?.equals(bytes), true);
    assert.equal(restored.originalSha256, sha256Hex(bytes));

    // 坏段原始字节（含帧之间以及首尾缺损）可按原卷字节位置取回。
    const headStart = 0;
    assert.equal(readRestoredRange(restored, headStart, headSpan.length)?.equals(headSpan), true);
    const midAt = bytes.indexOf(midSpan);
    assert.equal(readRestoredRange(restored, midAt, midAt + midSpan.length)?.equals(midSpan), true);
    const tailAt = bytes.length - tailSpan.length;
    assert.equal(readRestoredRange(restored, tailAt, bytes.length)?.equals(tailSpan), true);

    const reportMissingOriginal = verifyHandoverMaterials({
      sidecarBytes: bundle.sidecarBytes, sbr2Stream: bundle.sbr2Stream, expectedReleaseId: "rel-2026-12",
    });
    assert.equal(reportMissingOriginal.originalDigestVerified, true);
    assert.equal(reportMissingOriginal.originalReverifiedConclusion, true);
    assert.equal(reportMissingOriginal.readableFrameCount, 20_000);
    assert.equal(reportMissingOriginal.originalBytesSupplied, false);

    const reportWithOriginal = verifyHandoverMaterials({
      sidecarBytes: bundle.sidecarBytes, sbr2Stream: bundle.sbr2Stream, originalBytes: bytes,
    });
    assert.equal(reportWithOriginal.suppliedOriginalMatches, true);
    assert.equal(reportWithOriginal.suppliedOriginalFrameSetMatches, true);
  });

  it("重开转写归档时，正常帧台账、封签与重复归属和原卷一致，首中尾缺损不变成有效记录", () => {
    const { bytes } = makeCartridge();
    const bundle = deliverSbr2RestorationBundle(bytes, { cartridgeId: "cart-20k" });
    const restored = restoreOriginalArchive({ sidecarBytes: bundle.sidecarBytes, targetStream: bundle.sbr2Stream });
    assert.equal(restored.status, "ORIGINAL_REVERIFIED");

    const alignment = compareLedgerAlignment(bytes, bundle.sbr2Stream);
    assert.equal(alignment.aligned, true);
    assert.equal(alignment.originalFrameCount, 20_000);
    assert.equal(alignment.transcodedFrameCount, 20_000);
    assert.equal(alignment.originalCorruptSpanCount, 3);
    assert.equal(alignment.transcodedCorruptSpanCount, 0);
    assert.equal(alignment.sealDigestsMatch, true);
    assert.equal(alignment.duplicateAttributionMatch, true);

    // 缺损处没有生成新的有效记录：所有坏段字节都不属于任何 SBR2 帧区间。
    const sbr2 = scanTelemetryBuffer(bundle.sbr2Stream, { recover: true });
    for (const span of [bundle.sidecarManifest.corruptSpans[0], bundle.sidecarManifest.corruptSpans[1], bundle.sidecarManifest.corruptSpans[2]]) {
      assert.notEqual(span, undefined);
      const frameSpansAnywhere = sbr2.frames.some((f) => f.rawSha256 === sha256Hex(bytes.subarray(span?.startOffset ?? 0, span?.endOffset ?? 0)));
      assert.equal(frameSpansAnywhere, false);
    }
    const rigsSeen = new Set(sbr2.frames.map((f) => `${f.rigId}:${f.passId}`));
    assert.equal(rigsSeen.size > 0, true);
  });

  it("旧凭据可核对原收件与原始帧切片；任一份还原资料缺项时不得把未收齐范围算作已复验", () => {
    const passRecords = buildSyntheticSealedPassRecords({ revision: 1, rigId: 321, passId: 1, includeTrim: true });
    const cleanArchive = encodeTelemetryArchive(passRecords);
    const headSpan = Buffer.from([0x11, 0x22, 0x33, 0x44, 0x55]);
    const bytes = Buffer.concat([headSpan, cleanArchive]);

    const fullBundle = deliverSbr2RestorationBundle(bytes, { cartridgeId: "cart-cert", releaseId: "rel-cert" });
    const fullRestore = restoreOriginalArchive({ sidecarBytes: fullBundle.sidecarBytes, targetStream: fullBundle.sbr2Stream });
    assert.equal(fullRestore.status, "ORIGINAL_REVERIFIED");

    const ledger = new BenchKinematicsLedger();
    ledger.ingestScanResult("orig", scanTelemetryBuffer(bytes, { recover: true }));
    const verdict = new PassAuditor().auditLedger(ledger).passes[0];
    assert.notEqual(verdict, undefined);
    assert.equal(verdict?.status, "SEALED_RELEASED");

    const passState = ledger.getPassState(321, 1);
    assert.notEqual(passState, undefined);
    const frameSlices = [...(passState?.acceptedSeqs.keys() ?? [])].sort((a, b) => a - b).map((seq) => {
      const occ = ledger.getRecordOccurrences(321, 1, seq).find((o) => o.disposition === "PRIMARY_ACCEPTED");
      assert.notEqual(occ, undefined);
      return {
        recordSeq: seq, cartridgeId: "cart-cert", startOffset: occ?.startOffset ?? 0, endOffset: occ?.endOffset ?? 0,
        rawSha256: occ?.rawSha256 ?? "", semanticDigest: occ?.semanticDigest ?? "",
      };
    });
    const certBody = {
      certificateId: "legacy-cert-1", rigId: 321, passId: 1,
      strideCoordinate: ledger.getStrideSnapshot(321, verdict?.strideIndex ?? 0),
      calibratedMassKg: verdict?.calibratedMassKg ?? 0, peakTorqueNm: verdict?.peakTorqueNm ?? 0,
      sweepCount: verdict?.observedSweepCount ?? 0, frameSlices,
    };
    const cert = { ...certBody, certificateDigest: sha256Hex(JSON.stringify(certBody)) };

    const fullCheck = verifyLegacyCertificateAgainstRestoration(cert, fullRestore);
    assert.equal(fullCheck.status, "VERIFIED");
    assert.equal(fullCheck.verifiedFrameCount, frameSlices.length);
    assert.deepEqual(fullCheck.uncheckedRanges, []);

    // 第二份凭据只要有任一证据区间未收齐，就不得判为已核对。
    const partiallyAvailable = deliverSbr2RestorationBundle(bytes, {
      cartridgeId: "cart-cert-partial", releaseId: "rel-cert",
      unavailableRanges: [{ startOffset: frameSlices[1]?.startOffset ?? 0, endOffset: frameSlices[1]?.endOffset ?? 0 }],
    });
    const partialRestore = restoreOriginalArchive({
      sidecarBytes: partiallyAvailable.sidecarBytes, targetStream: partiallyAvailable.sbr2Stream,
    });
    assert.equal(partialRestore.status, "PARTIAL_RESTORATION");
    assert.equal(partialRestore.originalFullyReverified, false);
    assert.equal(partialRestore.digestVerified, false);
    assert.equal(partialRestore.uncoveredRanges.length > 0, true);

    const partialCheck = verifyLegacyCertificateAgainstRestoration(cert, partialRestore);
    assert.equal(partialCheck.status, "INCOMPLETE_NOT_VERIFIED");
    assert.equal(partialCheck.verifiedFrameCount < frameSlices.length, true);
    assert.equal(partialCheck.uncheckedRanges.length > 0, true);
    // 可核范围按原卷字节位置说明，未收齐区间不得出现于已证实范围。
    for (const gap of partialRestore.uncoveredRanges) {
      assert.equal(partialCheck.verifiedRanges.some((r) => r.startOffset <= gap.startOffset && r.endOffset >= gap.endOffset), false);
    }

    // 另一份旧凭据若其全部证据区间都已收齐并从同版交付证实，仍然可以单独核对。
    const earlySeq = frameSlices[0];
    assert.notEqual(earlySeq, undefined);
    const earlyBody = {
      ...certBody,
      certificateId: "legacy-cert-early",
      frameSlices: [earlySeq as typeof earlySeq],
    };
    const earlyCert = { ...earlyBody, certificateDigest: sha256Hex(JSON.stringify(earlyBody)) };
    const earlyPartialCheck = verifyLegacyCertificateAgainstRestoration(earlyCert, partialRestore);
    assert.equal(earlyPartialCheck.status, "VERIFIED");
    assert.equal(earlyPartialCheck.uncheckedRanges.length, 0);
  });

  it("只有转换流先到时允许新版阅读但不出具原卷复核；还原资料不配套时保留新归档并报告原件不可还原", () => {
    const passRecords = buildSyntheticSealedPassRecords({ revision: 1, rigId: 12, passId: 1 });
    const bytes = encodeTelemetryArchive(passRecords);
    const bundle = deliverSbr2RestorationBundle(bytes, { cartridgeId: "cart-only", releaseId: "rel-a" });

    const readOnly = readSbr2WithoutRestoration(bundle.sbr2Stream);
    assert.equal(readOnly.status, "ORIGINAL_NOT_DELIVERED");
    assert.equal(readOnly.originalFullyReverified, false);
    assert.equal(readOnly.digestVerified, false);
    assert.equal(readOnly.frames.length, passRecords.length);

    const mismatch = restoreOriginalArchive({
      sidecarBytes: bundle.sidecarBytes,
      targetStream: bundle.sbr2Stream,
      expectedReleaseId: "rel-b",
    });
    assert.equal(mismatch.status, "INCOMPATIBLE_RESTORATION_MATERIAL");
    assert.equal(mismatch.sbr2ArchiveRetained, true);
    assert.equal(mismatch.originalRecoverable, false);
    assert.equal(mismatch.failureReason?.includes("不配套"), true);

    const tamperedStream = Buffer.from(bundle.sbr2Stream);
    tamperedStream[tamperedStream.length - 1] = ((tamperedStream[tamperedStream.length - 1] ?? 0) ^ 0xff) & 0xff;
    const incompatible = restoreOriginalArchive({ sidecarBytes: bundle.sidecarBytes, targetStream: tamperedStream });
    assert.equal(incompatible.status, "INCOMPATIBLE_RESTORATION_MATERIAL");
    assert.equal(incompatible.sbr2ArchiveRetained, true);
    assert.equal(incompatible.originalFullyReverified, false);
  });

  it("副件可由同批转写流独立构建，且不依赖原卷存放位置", () => {
    const records = buildSyntheticSealedPassRecords({ revision: 2, rigId: 55, passId: 3, fineSubGridPrecision: true });
    const bytes = encodeTelemetryArchive(records);
    const transcoderBundle = deliverSbr2RestorationBundle(bytes, { cartridgeId: "cart-v2", releaseId: "rel-v2" });
    const sidecar = buildRestorationSidecar(bytes, transcoderBundle.transcodeResult, {
      cartridgeId: "cart-v2", releaseId: "rel-v2",
    });
    const restore = restoreOriginalArchive({ sidecarBytes: sidecar.sidecarBytes, targetStream: transcoderBundle.sbr2Stream });
    assert.equal(restore.status, "ORIGINAL_REVERIFIED");
    assert.equal(restore.restoredBytes?.equals(bytes), true);
  });
});
