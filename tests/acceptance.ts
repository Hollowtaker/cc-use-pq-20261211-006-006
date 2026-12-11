import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../src/capsule/envelope.js";
import { scanChunkedBuffers, scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { CapsuleTranscoder } from "../src/capsule/transcoder.js";
import { CartridgeJournalStore } from "../src/cartridge/journalStore.js";
import {
  buildManyLosslessV1Records,
  buildSyntheticSealedPassRecords,
  craftDirtyPaddingFrame,
  craftSectorOutOfBoundsFrame,
  craftUnaryOverflowBombFrame,
  runDeterministicFuzzCampaign,
  splitIntoChunks,
} from "../src/fuzz/adversarialMutator.js";
import { verifyHandoverMaterials } from "../src/recovery/archiveDesk.js";
import {
  buildRestorationSidecar, restoreOriginalArchive,
} from "../src/recovery/restorationSidecar.js";
import { RecordKind } from "../src/types/contracts.js";
import { runCli } from "../src/cli/main.js";

function runAcceptance(): void {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-acceptance-"));
  try {
    const store = CartridgeJournalStore.openOrRecover(workDir);
    const transcoder = new CapsuleTranscoder();

    const pass1V1 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({
        revision: 1,
        rigId: 700,
        passId: 1,
        scalePermille: 1010,
        zeroOffsetKg: -100,
        includeTrim: true,
      }),
    );

    const relocationFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 700,
      passId: 2,
      recordSeq: 1,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION,
        strideIndex: 1,
        stepDistanceDm: 195,
        pivotEastDm: 2800,
        pivotNorthDm: -950,
        headingDeg: 120,
        noteTag: "relocate-bench-east",
      },
    });
    const pass2Records = buildSyntheticSealedPassRecords({
      revision: 2,
      rigId: 700,
      passId: 2,
      startSeq: 2,
      fineSubGridPrecision: true,
    });
    const pass2Frames = pass2Records.map((r) => encodeTelemetryFrame(r));

    const adversarialCartridge = Buffer.concat([
      relocationFrame,
      craftUnaryOverflowBombFrame(),
      pass2Frames[0] ?? Buffer.alloc(0),
      craftSectorOutOfBoundsFrame(),
      pass2Frames[1] ?? Buffer.alloc(0),
      craftDirtyPaddingFrame(),
      ...pass2Frames.slice(2),
    ]);

    const wholeScan = scanTelemetryBuffer(adversarialCartridge, { recover: true });
    const byteByByteScan = scanChunkedBuffers(splitIntoChunks(adversarialCartridge, [1]), { recover: true });
    assert.equal(wholeScan.corruptSpans.length, 3);
    assert.deepEqual(
      wholeScan.corruptSpans.map((s) => s.faultCode),
      [
        "INNER_BITSTREAM_UNARY_OVERFLOW",
        "INNER_BITSTREAM_SECTOR_OOB",
        "INNER_BITSTREAM_DIRTY_PADDING",
      ],
    );
    assert.equal(byteByByteScan.frames.length, wholeScan.frames.length);
    assert.deepEqual(byteByByteScan.corruptSpans, wholeScan.corruptSpans);

    store.ingestCartridge("cart-01-sbr1", pass1V1);
    const upgradedPass1 = transcoder.transcodeArchive(pass1V1, {
      targetRevision: 2,
      attachProvenanceTagOnUpgrade: true,
    });
    assert.equal(upgradedPass1.ok, true);
    const replayReceipt = store.ingestCartridge("cart-01-sbr2-equiv", upgradedPass1.outputBuffer);
    assert.equal(replayReceipt.summary.crossRevisionEquivalentCount, 5);

    const advReceipt = store.ingestCartridge("cart-02-adversarial", adversarialCartridge);
    assert.equal(advReceipt.entry.corruptSpans.length, 3);

    const pass3Clean = buildSyntheticSealedPassRecords({ revision: 2, rigId: 700, passId: 3 });
    store.ingestCartridge("cart-03-clean", encodeTelemetryArchive(pass3Clean));
    const rogueConflictFrame = encodeTelemetryFrame({
      revision: 2,
      rigId: 700,
      passId: 3,
      recordSeq: 2,
      payload: {
        kind: RecordKind.SLEW_SECTOR_SWEEP,
        sweepDurationSec: 45,
        cells: [{ sectorIndex: 4, rawDischargeKg: 120_000, inclinationMdeg: 2_400, driveTorqueNm: 910_000, crestSettleUm: 24_000 }],
      },
    });
    store.ingestCartridge("cart-03-rogue", rogueConflictFrame);

    const cert1 = store.issueReleaseCertificate("accept-cert-p1", 700, 1);
    const cert2 = store.issueReleaseCertificate("accept-cert-p2", 700, 2);

    const reopened = CartridgeJournalStore.openOrRecover(workDir);
    assert.equal(reopened.verifyReleaseCertificate(cert1.certificateId).valid, true);
    assert.equal(reopened.verifyReleaseCertificate(cert2.certificateId).valid, true);

    const finalAudit = reopened.auditCurrentState();
    assert.equal(finalAudit.passes.find((p) => p.passId === 1)?.status, "SEALED_RELEASED");
    assert.equal(finalAudit.passes.find((p) => p.passId === 2)?.status, "SEALED_RELEASED");
    assert.equal(finalAudit.passes.find((p) => p.passId === 3)?.status, "QUARANTINED_CONFLICT");
    assert.equal(finalAudit.strides.length, 2);
    assert.equal(finalAudit.certifiedReleasedMassKg, cert1.calibratedMassKg + cert2.calibratedMassKg);

    // ---- 双交付：标准 SBR2 转写流 + 恢复副件（2 万条可无损往返 v1 + 首/中/尾坏段） ----
    const losslessRecords = buildManyLosslessV1Records(20_000);
    const losslessArchive = encodeTelemetryArchive(losslessRecords);
    const losslessScan = scanTelemetryBuffer(losslessArchive, { recover: true });
    assert.equal(losslessScan.frames.length, 20_000);
    const headGap = Buffer.from([0x00, 0xff, 0x53, 0x42, 0x58, 0xa5, 0x13, 0x37, 0x99]);
    const midGapAt = losslessScan.frames[10_000]?.startOffset ?? 0;
    const midGapFrame = Buffer.from(losslessScan.frames[10_000]?.rawBytes ?? Buffer.alloc(0));
    midGapFrame[midGapFrame.length - 1] = ((midGapFrame[midGapFrame.length - 1] ?? 0) ^ 0xff) & 0xff;
    const tailGap = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x42, 0x7e]);
    const realWorldCartridge = Buffer.concat([
      headGap,
      losslessArchive.subarray(0, midGapAt),
      midGapFrame,
      losslessArchive.subarray(midGapAt),
      tailGap,
    ]);

    const handoverDir = path.join(workDir, "handover");
    fs.mkdirSync(handoverDir, { recursive: true });
    const originalPath = path.join(handoverDir, "cart-20k.sbx");
    fs.writeFileSync(originalPath, realWorldCartridge);
    assert.equal(
      runCli(["handover", "--input", originalPath, "--out", handoverDir, "--cartridge", "cart-20k", "--release", "rel-2026-12"]),
      0,
    );
    const sbr2Path = path.join(handoverDir, "cart-20k.sbr2");
    const sidecarPath = path.join(handoverDir, "cart-20k.sbrx");
    const sbr2Stream = fs.readFileSync(sbr2Path);
    const sidecarBytes = fs.readFileSync(sidecarPath);

    const handoverStore = CartridgeJournalStore.openOrRecover(path.join(workDir, "handover-store"));
    const builtSidecar = buildRestorationSidecar(
      realWorldCartridge,
      new CapsuleTranscoder().transcodeArchive(realWorldCartridge, { targetRevision: 2 }),
      { cartridgeId: "cart-20k", releaseId: "rel-2026-12" },
    );
    assert.equal(builtSidecar.sidecarBytes.equals(sidecarBytes), true);
    handoverStore.ingestHandoverBundle({
      cartridgeId: "cart-20k", releaseId: "rel-2026-12", sbr2Stream, sidecarBytes, manifest: builtSidecar.manifest,
    });

    // 体积约束：转写流 + 还原附加数据 <= 标准 SBR2 转写流的 115%。
    const combinedRatio = (sbr2Stream.length + sidecarBytes.length) / sbr2Stream.length;
    assert.equal(combinedRatio <= 1.15, true);

    // 缺原卷时，用仓内同批材料独立核对原卷字节摘要与可读帧。
    const reopenedHandover = CartridgeJournalStore.openOrRecover(path.join(workDir, "handover-store"));
    const withoutOriginal = reopenedHandover.verifyHandoverFromStore("cart-20k");
    assert.equal(withoutOriginal.restored.status, "ORIGINAL_REVERIFIED");
    assert.equal(withoutOriginal.restored.originalDigestVerified, true);
    assert.equal(withoutOriginal.restored.originalReverifiedConclusion, true);
    assert.equal(withoutOriginal.restored.readableFrameCount, 20_000);
    assert.equal(withoutOriginal.restored.originalByteLength, realWorldCartridge.length);

    // 原卷在场时逐字节对照一致。
    const withOriginal = reopenedHandover.verifyHandoverFromStore("cart-20k", { originalBytes: realWorldCartridge });
    assert.equal(withOriginal.restored.suppliedOriginalMatches, true);

    // 重开转写归档：正常帧台账、封签、重复归属与原卷一致；缺损不变成新版有效记录。
    assert.equal(withOriginal.restored.ledgerAlignment?.aligned, true);
    assert.equal(withOriginal.restored.ledgerAlignment?.sealDigestsMatch, true);
    assert.equal(withOriginal.restored.ledgerAlignment?.originalCorruptSpanCount, 3);
    assert.equal(withOriginal.restored.ledgerAlignment?.transcodedCorruptSpanCount, 0);

    const restoredWhole = restoreOriginalArchive({ sidecarBytes, targetStream: sbr2Stream, expectedReleaseId: "rel-2026-12" });
    assert.equal(restoredWhole.restoredBytes?.equals(realWorldCartridge), true);

    // 还原资料不齐：只对已收齐范围出具证据，未收齐范围不计入已复验。
    const partialBundle = buildRestorationSidecar(
      realWorldCartridge,
      new CapsuleTranscoder().transcodeArchive(realWorldCartridge, { targetRevision: 2 }),
      {
        cartridgeId: "cart-20k-partial", releaseId: "rel-2026-12",
        unavailableRanges: [{ startOffset: 0, endOffset: headGap.length }],
      },
    );
    const partialReport = verifyHandoverMaterials({
      sidecarBytes: partialBundle.sidecarBytes, sbr2Stream, expectedReleaseId: "rel-2026-12",
    });
    assert.equal(partialReport.status, "PARTIAL_RESTORATION");
    assert.equal(partialReport.originalReverifiedConclusion, false);
    assert.equal(partialReport.originalDigestVerified, false);
    assert.equal(partialReport.uncheckedRanges.some((r) => r.startOffset === 0 && r.endOffset === headGap.length), true);

    // 只有转换流先到：允许新版阅读，但不出现原卷已复核结论。
    assert.equal(runCli(["restore", "--sbr2", sbr2Path, "--sidecar", sidecarPath]), 0);

    // 与本次发布不配套的还原资料：保留新归档并报告原件不可还原。
    const foreignSidecar = buildRestorationSidecar(
      realWorldCartridge,
      new CapsuleTranscoder().transcodeArchive(realWorldCartridge, { targetRevision: 2 }),
      { cartridgeId: "cart-20k", releaseId: "rel-other" },
    );
    const foreignRestore = restoreOriginalArchive({
      sidecarBytes: foreignSidecar.sidecarBytes, targetStream: sbr2Stream, expectedReleaseId: "rel-2026-12",
    });
    assert.equal(foreignRestore.status, "INCOMPATIBLE_RESTORATION_MATERIAL");
    assert.equal(foreignRestore.sbr2ArchiveRetained, true);
    assert.equal(foreignRestore.originalRecoverable, false);

    const fuzzResult = runDeterministicFuzzCampaign({ seed: 20261211, iterations: 48 });
    assert.equal(fuzzResult.uncaughtExceptions, 0);
    assert.equal(fuzzResult.sentinelRecoveries, 48);
    assert.equal(fuzzResult.chunkEquivalencePasses, 48);

    process.stdout.write(
      `${JSON.stringify({
        acceptance: "PASSED",
        certifiedReleasedMassKg: finalAudit.certifiedReleasedMassKg,
        quarantinedConflictMassKg: finalAudit.quarantinedConflictMassKg,
        isolatedCorruptSpans: finalAudit.corruptSpanTotal,
        verifiedCertificates: [cert1.certificateId, cert2.certificateId],
        fuzzIterations: fuzzResult.iterations,
      }, null, 2)}\n`,
    );
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

runAcceptance();
