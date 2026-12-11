import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { encodeTelemetryArchive } from "../src/capsule/envelope.js";
import { scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import {
  CartridgeJournalStore,
  JournalIntegrityError,
} from "../src/cartridge/journalStore.js";
import { runCli } from "../src/cli/main.js";
import {
  buildManyLosslessV1Records,
  buildSyntheticSealedPassRecords,
  runDeterministicFuzzCampaign,
} from "../src/fuzz/adversarialMutator.js";
import { deliverSbr2RestorationBundle } from "../src/recovery/archiveDesk.js";

describe("离线卡带持久化仓、崩溃残留清理、凭据原件复验与固定种子对抗回归", () => {
  it("清理崩溃遗留临时文件、重开进程恢复台账，并从磁盘原始字节区间复验放行凭据与拦截篡改", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-store-test-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "manifest.json.tmp.9999.1"), "{broken-partial-json");
      const store = CartridgeJournalStore.openOrRecover(tmpDir);
      assert.equal(store.getCleanedTempFiles().length, 1);

      const pass1 = encodeTelemetryArchive(
        buildSyntheticSealedPassRecords({ revision: 2, rigId: 404, passId: 1, includeTrim: true }),
      );
      const incompleteRecords = buildSyntheticSealedPassRecords({ revision: 2, rigId: 404, passId: 2 }).slice(0, 2);
      const pass2Open = encodeTelemetryArchive(incompleteRecords);

      store.ingestCartridge("field-cart-a", pass1);
      store.ingestCartridge("field-cart-b-open", pass2Open);

      const cert = store.issueReleaseCertificate("cert-404-p1", 404, 1);
      assert.equal(cert.frameSlices.length, 5);
      assert.throws(
        () => store.issueReleaseCertificate("cert-404-p2-fail", 404, 2),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );

      const reopened = CartridgeJournalStore.openOrRecover(tmpDir);
      assert.equal(reopened.getEntries().length, 2);
      const verified = reopened.verifyReleaseCertificate("cert-404-p1");
      assert.equal(verified.valid, true);
      assert.equal(verified.verifiedFrameCount, 5);

      const firstEntry = reopened.getEntries()[0];
      assert.notEqual(firstEntry, undefined);
      const blobFullPath = path.join(tmpDir, firstEntry?.blobRelativePath ?? "");
      const tamperedBlob = Buffer.from(fs.readFileSync(blobFullPath));
      tamperedBlob[25] = ((tamperedBlob[25] ?? 0) ^ 0xff) & 0xff;
      fs.writeFileSync(blobFullPath, tamperedBlob);

      const failedVerify = reopened.verifyReleaseCertificate("cert-404-p1");
      assert.equal(failedVerify.valid, false);
      assert.throws(
        () => CartridgeJournalStore.openOrRecover(tmpDir),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "BLOB_HASH_MISMATCH",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("交接资料入仓后可重开并离线还原原卷，同时拦截被篡改的转写流或恢复副件", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-handover-store-"));
    try {
      const records = buildManyLosslessV1Records(400);
      const archive = encodeTelemetryArchive(records);
      const scan = scanTelemetryBuffer(archive, { recover: true });
      const cut = scan.frames[200]?.startOffset ?? 0;
      const damagedFrame = Buffer.from(scan.frames[200]?.rawBytes ?? Buffer.alloc(0));
      damagedFrame[damagedFrame.length - 1] = ((damagedFrame[damagedFrame.length - 1] ?? 0) ^ 0xff) & 0xff;
      const original = Buffer.concat([archive.subarray(0, cut), damagedFrame, archive.subarray(cut + (scan.frames[200]?.rawBytes.length ?? 0))]);

      const bundle = deliverSbr2RestorationBundle(original, { cartridgeId: "handover-1", releaseId: "rel-1" });
      const store = CartridgeJournalStore.openOrRecover(tmpDir);
      store.ingestHandoverBundle({
        cartridgeId: "handover-1", releaseId: "rel-1",
        sbr2Stream: bundle.sbr2Stream, sidecarBytes: bundle.sidecarBytes, manifest: bundle.sidecarManifest,
      });
      assert.equal(store.getEntries().length, 1);
      assert.equal(store.getHandoverBundles().length, 1);

      const reopened = CartridgeJournalStore.openOrRecover(tmpDir);
      assert.equal(reopened.getHandoverBundles().length, 1);
      const report = reopened.verifyHandoverFromStore("handover-1");
      assert.equal(report.restored.originalReverifiedConclusion, true);
      assert.equal(report.restored.originalSha256Claimed, bundle.sidecarManifest.originalSha256);
      assert.equal(report.restored.restoration.restoredBytes?.equals(original), true);

      // 继续在重开的仓中追加普通卡带，不得破坏交接资料摘要。
      reopened.ingestCartridge("plain", encodeTelemetryArchive(buildSyntheticSealedPassRecords({ revision: 2, rigId: 5, passId: 1 })));
      const again = CartridgeJournalStore.openOrRecover(tmpDir);
      assert.equal(again.verifyHandoverFromStore("handover-1").restored.originalReverifiedConclusion, true);

      // 篡改恢复副件字节后，清单校验失败且拒绝开启。
      const sidecarPath = path.join(tmpDir, again.getHandoverBundles()[0]?.sidecarRelativePath ?? "");
      const tampered = Buffer.from(fs.readFileSync(sidecarPath));
      tampered[tampered.length - 1] = ((tampered[tampered.length - 1] ?? 0) ^ 0x01) & 0xff;
      fs.writeFileSync(sidecarPath, tampered);
      assert.throws(
        () => CartridgeJournalStore.openOrRecover(tmpDir).verifyHandoverFromStore("handover-1"),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "HANDOVER_BLOB_HASH_MISMATCH",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("命令行子命令完整编排离线导入、状态检视、跨版转写与演示流程", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-cli-test-"));
    try {
      const storeDir = path.join(tmpDir, "store");
      const rawV1Path = path.join(tmpDir, "input-v1.sbx");
      const outV2Path = path.join(tmpDir, "upgraded-v2.sbx");
      const archive = encodeTelemetryArchive(
        buildSyntheticSealedPassRecords({ revision: 1, rigId: 71, passId: 9 }),
      );
      fs.writeFileSync(rawV1Path, archive);

      assert.equal(runCli(["ingest", "--store", storeDir, "--cartridge", "c-71", "--input", rawV1Path]), 0);
      assert.equal(runCli(["inspect", "--store", storeDir]), 0);
      assert.equal(runCli(["transcode", "--input", rawV1Path, "--output", outV2Path, "--to", "2"]), 0);
      assert.equal(fs.existsSync(outV2Path), true);
      assert.equal(fs.statSync(outV2Path).size > 0, true);
      assert.equal(runCli(["demo", "--work-dir", path.join(tmpDir, "demo-run")]), 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("固定种子 64 轮对抗字节流变异回归保持零未捕获异常、100% 尾随哨兵恢复与任意切块等价", () => {
    const campaign = runDeterministicFuzzCampaign({ seed: 20261211, iterations: 64 });
    assert.equal(campaign.uncaughtExceptions, 0);
    assert.equal(campaign.sentinelRecoveries, 64);
    assert.equal(campaign.chunkEquivalencePasses, 64);
    assert.equal(campaign.transcodeRoundtripPasses, 64);
    assert.equal(campaign.maxObservedDecodedBytes <= 256 * 1024, true);
    assert.equal(Object.keys(campaign.faultCodeHistogram).length >= 4, true);
  });
});
