import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { encodeTelemetryArchive, encodeTelemetryFrame } from "../capsule/envelope.js";
import { CapsuleTranscoder } from "../capsule/transcoder.js";
import { CartridgeJournalStore } from "../cartridge/journalStore.js";
import {
  buildSyntheticSealedPassRecords, craftUnaryOverflowBombFrame, runDeterministicFuzzCampaign,
} from "../fuzz/adversarialMutator.js";
import {
  deliverSbr2RestorationBundle, LegacyCertificateLike, verifyHandoverMaterials,
} from "../recovery/archiveDesk.js";
import {
  readSbr2WithoutRestoration,
} from "../recovery/restorationSidecar.js";
import { ProtocolRevision, RecordKind } from "../types/contracts.js";

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

export interface DemoExecutionOutcome {
  readonly storeDir: string;
  readonly certifiedReleasedMassKg: number;
  readonly certificateValid: boolean;
  readonly recoveredCorruptSpanCount: number;
  readonly upgradedFrameCount: number;
  readonly fuzzIterations: number;
  readonly fuzzUncaughtExceptions: number;
}

export function executeOfflineCommissioningDemo(workDir?: string): DemoExecutionOutcome {
  const createdTemp = workDir === undefined;
  const storeDir = workDir !== undefined ? path.resolve(workDir) : fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-demo-"));
  try {
    const store = CartridgeJournalStore.openOrRecover(storeDir);
    const passOneV1 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 1, rigId: 101, passId: 1, includeTrim: true }),
    );
    const relocateFrame = encodeTelemetryFrame({
      revision: 2, rigId: 101, passId: 2, recordSeq: 1,
      payload: {
        kind: RecordKind.STRIDE_RELOCATION, strideIndex: 1, stepDistanceDm: 185,
        pivotEastDm: 2400, pivotNorthDm: -650, headingDeg: 135, noteTag: "bench-step-east",
      },
    });
    const passTwoV2 = encodeTelemetryArchive(
      buildSyntheticSealedPassRecords({ revision: 2, rigId: 101, passId: 2, startSeq: 2, fineSubGridPrecision: true }),
    );
    const corruptedMidStream = Buffer.concat([relocateFrame, craftUnaryOverflowBombFrame(), passTwoV2]);

    store.ingestCartridge("cartridge-01-sbr1", passOneV1);
    const transcoder = new CapsuleTranscoder();
    const upgraded = transcoder.transcodeArchive(passOneV1, { targetRevision: 2, attachProvenanceTagOnUpgrade: true });
    store.ingestCartridge("cartridge-01-upgraded-replay", upgraded.outputBuffer);
    const secondReceipt = store.ingestCartridge("cartridge-02-mixed-corrupt", corruptedMidStream);

    const cert1 = store.issueReleaseCertificate("cert-rig101-pass1", 101, 1);
    const cert2 = store.issueReleaseCertificate("cert-rig101-pass2", 101, 2);

    const reopened = CartridgeJournalStore.openOrRecover(storeDir);
    const verify1 = reopened.verifyReleaseCertificate(cert1.certificateId);
    const verify2 = reopened.verifyReleaseCertificate(cert2.certificateId);
    const report = reopened.auditCurrentState();
    const fuzzSummary = runDeterministicFuzzCampaign({ seed: 20261211, iterations: 24 });

    return {
      storeDir,
      certifiedReleasedMassKg: report.certifiedReleasedMassKg,
      certificateValid: verify1.valid && verify2.valid,
      recoveredCorruptSpanCount: secondReceipt.entry.corruptSpans.length,
      upgradedFrameCount: upgraded.frameMappings.length,
      fuzzIterations: fuzzSummary.iterations,
      fuzzUncaughtExceptions: fuzzSummary.uncaughtExceptions,
    };
  } finally {
    if (createdTemp) fs.rmSync(storeDir, { recursive: true, force: true });
  }
}

export function runCli(argv: readonly string[]): number {
  const subcommand = argv[0] ?? "demo";
  if (subcommand === "demo") {
    const outcome = executeOfflineCommissioningDemo(readFlag(argv, "--work-dir"));
    process.stdout.write(`${JSON.stringify(outcome, null, 2)}\n`);
    return outcome.certificateValid && outcome.fuzzUncaughtExceptions === 0 ? 0 : 1;
  }
  if (subcommand === "ingest") {
    const storeDir = readFlag(argv, "--store");
    const cartridgeId = readFlag(argv, "--cartridge");
    const inputPath = readFlag(argv, "--input");
    if (!storeDir || !cartridgeId || !inputPath) {
      process.stderr.write("用法: ingest --store <目录> --cartridge <卡带号> --input <二进制文件>\n");
      return 2;
    }
    const receipt = CartridgeJournalStore.openOrRecover(storeDir).ingestCartridge(cartridgeId, fs.readFileSync(inputPath));
    process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "inspect") {
    const storeDir = readFlag(argv, "--store");
    if (!storeDir) {
      process.stderr.write("用法: inspect --store <目录>\n");
      return 2;
    }
    const store = CartridgeJournalStore.openOrRecover(storeDir);
    process.stdout.write(`${JSON.stringify({ entries: store.getEntries(), certificates: store.getCertificates(), report: store.auditCurrentState() }, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "transcode") {
    const inputPath = readFlag(argv, "--input");
    const outputPath = readFlag(argv, "--output");
    const toRaw = readFlag(argv, "--to");
    const targetRevision: ProtocolRevision | undefined = toRaw === "1" ? 1 : toRaw === "2" ? 2 : undefined;
    if (!inputPath || !outputPath || targetRevision === undefined) {
      process.stderr.write("用法: transcode --input <源文件> --output <目标文件> --to <1|2>\n");
      return 2;
    }
    const res = new CapsuleTranscoder().transcodeArchive(fs.readFileSync(inputPath), { targetRevision, recover: true });
    if (!res.ok) {
      process.stderr.write(`${JSON.stringify(res, null, 2)}\n`);
      return 1;
    }
    fs.writeFileSync(outputPath, res.outputBuffer);
    process.stdout.write(`${JSON.stringify({ ok: true, outputSha256: res.outputSha256, frameCount: res.frameMappings.length, bypassedSpans: res.bypassedCorruptSpans.length }, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "handover") {
    const inputPath = readFlag(argv, "--input");
    const outDir = readFlag(argv, "--out");
    const cartridgeId = readFlag(argv, "--cartridge");
    const releaseId = readFlag(argv, "--release");
    if (!inputPath || !outDir || !cartridgeId) {
      process.stderr.write("用法: handover --input <原卷> --out <目录> --cartridge <卡带号> [--release <发布号>]\n");
      return 2;
    }
    const bundle = deliverSbr2RestorationBundle(fs.readFileSync(inputPath), {
      cartridgeId, ...(releaseId !== undefined ? { releaseId } : {}), enforceBudget: false,
    });
    fs.mkdirSync(outDir, { recursive: true });
    const sbr2Path = path.join(outDir, `${cartridgeId}.sbr2`);
    const sidecarPath = path.join(outDir, `${cartridgeId}.sbrx`);
    fs.writeFileSync(sbr2Path, bundle.sbr2Stream);
    fs.writeFileSync(sidecarPath, bundle.sidecarBytes);
    process.stdout.write(`${JSON.stringify({
      ok: true, cartridgeId, sbr2Path, sidecarPath,
      sbr2ByteLength: bundle.sbr2StreamByteLength, sidecarByteLength: bundle.sidecarByteLength,
      combinedRatio: bundle.combinedRatio, withinBudget: bundle.withinBudget,
      manifest: bundle.sidecarManifest,
    }, null, 2)}\n`);
    return 0;
  }
  if (subcommand === "restore") {
    const sbr2Path = readFlag(argv, "--sbr2");
    const sidecarPath = readFlag(argv, "--sidecar");
    const outPath = readFlag(argv, "--out");
    const originalPath = readFlag(argv, "--original");
    const certPath = readFlag(argv, "--certificate");
    if (!sbr2Path || !sidecarPath) {
      process.stderr.write("用法: restore --sbr2 <转写流> --sidecar <恢复副件> [--out <还原文件>] [--original <原卷用于逐字节对照>] [--certificate <旧凭据 JSON>]\n");
      return 2;
    }
    const sbr2Stream = fs.readFileSync(sbr2Path);
    const sidecarBytes = fs.readFileSync(sidecarPath);
    if (originalPath === undefined && outPath === undefined) {
      const only = readSbr2WithoutRestoration(sbr2Stream);
      process.stdout.write(`${JSON.stringify({
        mode: "SBR2_ONLY", status: only.status, readableFrameCount: only.frames.length,
        originalReverifiedConclusion: false, note: "仅转换流到达：可进行新版阅读，但不得出具原卷已复核结论",
      }, null, 2)}\n`);
      return 0;
    }
    const legacyCertificates: LegacyCertificateLike[] = certPath !== undefined
      ? [JSON.parse(fs.readFileSync(certPath, "utf8")) as LegacyCertificateLike]
      : [];
    const report = verifyHandoverMaterials({
      sidecarBytes, sbr2Stream,
      ...(originalPath !== undefined ? { originalBytes: fs.readFileSync(originalPath) } : {}),
      ...(legacyCertificates.length > 0 ? { legacyCertificates } : {}),
    });
    if (outPath !== undefined && report.restoration.restoredBytes !== undefined) {
      fs.writeFileSync(outPath, report.restoration.restoredBytes);
    }
    const slim = {
      status: report.status,
      sbr2ArchiveRetained: report.sbr2ArchiveRetained,
      sbr2ArchiveReadable: report.sbr2ArchiveReadable,
      originalByteLength: report.originalByteLength,
      originalSha256Claimed: report.originalSha256Claimed,
      originalSha256Recomputed: report.originalSha256Recomputed,
      originalDigestVerified: report.originalDigestVerified,
      originalReverifiedConclusion: report.originalReverifiedConclusion,
      readableFrameCount: report.readableFrameCount,
      corruptSpanCount: report.corruptSpanCount,
      verifiedRanges: report.verifiedRanges,
      uncheckedRanges: report.uncheckedRanges,
      suppliedOriginalMatches: report.suppliedOriginalMatches,
      ledgerAlignment: report.ledgerAlignment,
      legacyCertificates: report.legacyCertificates,
      failureReason: report.failureReason,
    };
    process.stdout.write(`${JSON.stringify(slim, null, 2)}\n`);
    return report.status === "ORIGINAL_REVERIFIED" || report.status === "PARTIAL_RESTORATION" ? 0 : 1;
  }
  if (subcommand === "verify-legacy") {
    const sbr2Path = readFlag(argv, "--sbr2");
    const sidecarPath = readFlag(argv, "--sidecar");
    const certPath = readFlag(argv, "--certificate");
    if (!sbr2Path || !sidecarPath || !certPath) {
      process.stderr.write("用法: verify-legacy --sbr2 <转写流> --sidecar <恢复副件> --certificate <旧凭据 JSON>\n");
      return 2;
    }
    const cert = JSON.parse(fs.readFileSync(certPath, "utf8")) as LegacyCertificateLike;
    const report = verifyHandoverMaterials({
      sidecarBytes: fs.readFileSync(sidecarPath), sbr2Stream: fs.readFileSync(sbr2Path),
      legacyCertificates: [cert],
    });
    const verification = report.legacyCertificates[0];
    process.stdout.write(`${JSON.stringify(verification, null, 2)}\n`);
    return verification?.status === "VERIFIED" ? 0 : 1;
  }
  if (subcommand === "fuzz-verify") {
    const seed = Number(readFlag(argv, "--seed") ?? "20261211");
    const iterations = Number(readFlag(argv, "--iterations") ?? "48");
    const summary = runDeterministicFuzzCampaign({ seed, iterations });
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return summary.uncaughtExceptions === 0 && summary.sentinelRecoveries === iterations ? 0 : 1;
  }
  process.stderr.write(`未知子命令: ${subcommand}\n`);
  return 2;
}

const entryArg = process.argv[1];
if (entryArg !== undefined && import.meta.url === pathToFileURL(entryArg).href) {
  process.exitCode = runCli(process.argv.slice(2));
}
