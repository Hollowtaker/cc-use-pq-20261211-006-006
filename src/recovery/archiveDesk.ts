import { BenchKinematicsLedger } from "../bench/kinematicsLedger.js";
import { PassAuditor, PassAuditVerdict } from "../bench/passAuditor.js";
import { CapsuleTranscoder, TranscodeArchiveResult } from "../capsule/transcoder.js";
import { decodeSingleFrameAt } from "../capsule/envelope.js";
import { scanTelemetryBuffer } from "../capsule/streamScanner.js";
import { sha256Hex } from "../types/contracts.js";
import {
  buildRestorationSidecar, ByteRange, computeFrameEvidenceDigest, mergeRanges,
  RestorationResult, RestorationSidecarBuildOptions, RestorationSidecarManifest,
  restoreOriginalArchive, SidecarFormatError,
} from "./restorationSidecar.js";

export interface DeliveryBundleOptions {
  readonly cartridgeId: string;
  readonly releaseId?: string;
  readonly attachProvenanceTagOnUpgrade?: boolean;
  readonly unavailableRanges?: readonly ByteRange[];
  /** 超预算时是否直接失败；默认 false，仅对代表性整卷（见验收）强制。 */
  readonly enforceBudget?: boolean;
  readonly maxCombinedRatio?: number;
}

export interface DeliveryBundle {
  readonly cartridgeId: string;
  readonly sbr2Stream: Buffer;
  readonly sbr2StreamSha256: string;
  readonly transcodeResult: TranscodeArchiveResult;
  readonly sidecarBytes: Buffer;
  readonly sidecarManifest: RestorationSidecarManifest;
  readonly sbr2StreamByteLength: number;
  readonly sidecarByteLength: number;
  readonly combinedByteLength: number;
  /** (转写流 + 恢复副件) / 转写流；必须不超过 1.15。 */
  readonly combinedRatio: number;
  readonly withinBudget: boolean;
}

export const MAX_COMBINED_RATIO = 1.15;

/**
 * 生成给班组的标准 SBR2 转写流，以及给厂档案台的恢复副件。
 * 正常帧走标准转写；坏段、原始顺序与原始字节区间由副件补齐。
 */
export function deliverSbr2RestorationBundle(
  originalBytes: Uint8Array,
  options: DeliveryBundleOptions,
): DeliveryBundle {
  const transcoder = new CapsuleTranscoder();
  const transcodeResult = transcoder.transcodeArchive(originalBytes, {
    targetRevision: 2,
    recover: true,
    attachProvenanceTagOnUpgrade: options.attachProvenanceTagOnUpgrade ?? false,
  });
  if (!transcodeResult.ok) {
    throw new SidecarFormatError(
      `无法生成标准 SBR2 转写流: ${transcodeResult.rejectedRecords.length} 条记录被拒、${transcodeResult.bypassedCorruptSpans.length} 个坏段、halted=${transcodeResult.haltedFault?.faultCode ?? "none"}`,
    );
  }
  const sidecarOptions: RestorationSidecarBuildOptions = {
    cartridgeId: options.cartridgeId,
    ...(options.releaseId !== undefined ? { releaseId: options.releaseId } : {}),
    ...(options.unavailableRanges !== undefined ? { unavailableRanges: options.unavailableRanges } : {}),
  };
  const sidecar = buildRestorationSidecar(originalBytes, transcodeResult, sidecarOptions);
  const streamLength = transcodeResult.outputBuffer.length;
  const combined = streamLength + sidecar.sidecarBytes.length;
  const combinedRatio = streamLength === 0 ? Number.POSITIVE_INFINITY : combined / streamLength;
  const maxRatio = options.maxCombinedRatio ?? MAX_COMBINED_RATIO;
  const withinBudget = combinedRatio <= maxRatio;
  if ((options.enforceBudget ?? false) && !withinBudget) {
    throw new SidecarFormatError(
      `转写流与恢复副件合计 ${combined} 字节，为 SBR2 转写流 ${streamLength} 字节的 ${(combinedRatio * 100).toFixed(2)}%，超过上限 ${(maxRatio * 100).toFixed(0)}%`,
    );
  }
  return {
    cartridgeId: options.cartridgeId,
    sbr2Stream: transcodeResult.outputBuffer,
    sbr2StreamSha256: transcodeResult.outputSha256,
    transcodeResult,
    sidecarBytes: sidecar.sidecarBytes,
    sidecarManifest: sidecar.manifest,
    sbr2StreamByteLength: streamLength,
    sidecarByteLength: sidecar.sidecarBytes.length,
    combinedByteLength: combined,
    combinedRatio,
    withinBudget,
  };
}

export interface LedgerAlignmentReport {
  readonly aligned: boolean;
  readonly originalFrameCount: number;
  readonly transcodedFrameCount: number;
  readonly originalCorruptSpanCount: number;
  readonly transcodedCorruptSpanCount: number;
  readonly originalVsTranscodedPassVerdictsMatch: boolean;
  readonly sealDigestsMatch: boolean;
  readonly duplicateAttributionMatch: boolean;
  readonly reasons: readonly string[];
}

function verdictSignature(verdict: PassAuditVerdict): string {
  return JSON.stringify({
    passId: verdict.passId, strideIndex: verdict.strideIndex, status: verdict.status,
    observedSweepCount: verdict.observedSweepCount, calibratedMassKg: verdict.calibratedMassKg,
    peakTorqueNm: verdict.peakTorqueNm, missingSequences: verdict.missingSequences,
    conflictSequences: verdict.conflictSequences,
  });
}

/**
 * 重开转写归档时，正常帧的台账、封签与重复归属必须与原卷一致；
 * 旧卷中的缺损不得在新版归档里变成有效记录。
 */
export function compareLedgerAlignment(originalBytes: Uint8Array, sbr2Stream: Uint8Array): LedgerAlignmentReport {
  const reasons: string[] = [];
  const originalScan = scanTelemetryBuffer(originalBytes, { recover: true });
  const transcodedScan = scanTelemetryBuffer(sbr2Stream, { recover: true });
  if (transcodedScan.haltedFault !== undefined || transcodedScan.corruptSpans.length !== 0) {
    reasons.push("SBR2 转写流含坏段或扫描未完成，不能作为标准阅读源");
  }
  const sig = (frames: typeof originalScan.frames): string =>
    frames.map((f) => `${f.rigId}:${f.passId}:${f.recordSeq}:${f.kind}:${f.semanticDigest}`).join("\n");
  if (sig(originalScan.frames) !== sig(transcodedScan.frames)) {
    reasons.push("原卷与转写流的可读帧序列（序号、类型、逻辑摘要）不一致");
  }
  if (transcodedScan.corruptSpans.length !== 0) reasons.push("转写流不得携带坏段");

  const originalLedger = new BenchKinematicsLedger();
  originalLedger.ingestScanResult("original", originalScan);
  const transcodedLedger = new BenchKinematicsLedger();
  transcodedLedger.ingestScanResult("sbr2", transcodedScan);

  const auditor = new PassAuditor();
  const originalReport = auditor.auditLedger(originalLedger);
  const transcodedReport = auditor.auditLedger(transcodedLedger);
  const originalVerdicts = originalReport.passes.map(verdictSignature).join("\n");
  const transcodedVerdicts = transcodedReport.passes.map(verdictSignature).join("\n");
  const passVerdictsMatch = originalVerdicts === transcodedVerdicts;
  if (!passVerdictsMatch) reasons.push("原卷与转写流的趟次审计结论不一致");

  let sealDigestsMatch = true;
  const keys = new Set<string>();
  for (const pass of originalLedger.getPassStates()) keys.add(`${pass.rigId}:${pass.passId}`);
  for (const pass of transcodedLedger.getPassStates()) keys.add(`${pass.rigId}:${pass.passId}`);
  for (const key of keys) {
    const [rigRaw, passRaw] = key.split(":");
    const rigId = Number(rigRaw), passId = Number(passRaw);
    const o = originalLedger.getPassState(rigId, passId)?.sealFrame?.payload;
    const t = transcodedLedger.getPassState(rigId, passId)?.sealFrame?.payload;
    if (JSON.stringify(o) !== JSON.stringify(t)) {
      sealDigestsMatch = false;
      reasons.push(`趟次 ${key} 封签摘要内容不一致`);
    }
  }

  // 重复归属：对每一记录键，原卷与转写流的归属分类计数必须一致（重放/跨版本等价/冲突）。
  let duplicateAttributionMatch = true;
  for (const key of keys) {
    const [rigRaw, passRaw] = key.split(":");
    const rigId = Number(rigRaw), passId = Number(passRaw);
    const seqs = new Set<number>();
    for (const pass of [originalLedger.getPassState(rigId, passId), transcodedLedger.getPassState(rigId, passId)]) {
      if (pass === undefined) continue;
      for (const seq of pass.acceptedSeqs.keys()) seqs.add(seq);
      for (const seq of pass.conflictSeqs) seqs.add(seq);
    }
    for (const seq of seqs) {
      const dispositionCount = (ledger: BenchKinematicsLedger): string => {
        const occ = ledger.getRecordOccurrences(rigId, passId, seq);
        const counts = new Map<string, number>();
        for (const o of occ) counts.set(o.disposition, (counts.get(o.disposition) ?? 0) + 1);
        return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([k, v]) => `${k}=${v}`).join(",");
      };
      if (dispositionCount(originalLedger) !== dispositionCount(transcodedLedger)) {
        duplicateAttributionMatch = false;
        reasons.push(`趟次 ${key} 序号 ${seq} 的重复归属分类不一致`);
      }
    }
  }

  const aligned = reasons.length === 0;
  return {
    aligned,
    originalFrameCount: originalScan.frames.length,
    transcodedFrameCount: transcodedScan.frames.length,
    originalCorruptSpanCount: originalScan.corruptSpans.length,
    transcodedCorruptSpanCount: transcodedScan.corruptSpans.length,
    originalVsTranscodedPassVerdictsMatch: passVerdictsMatch,
    sealDigestsMatch,
    duplicateAttributionMatch,
    reasons,
  };
}

export interface LegacyFrameSliceRef {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
}

export interface LegacyCertificateLike {
  readonly certificateId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly strideCoordinate: unknown;
  readonly calibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly sweepCount: number;
  readonly frameSlices: readonly LegacyFrameSliceRef[];
  readonly certificateDigest: string;
}

export type LegacyCertificateStatus = "VERIFIED" | "INCOMPLETE_NOT_VERIFIED" | "MISMATCH";

export interface LegacyCertificateVerification {
  readonly certificateId: string;
  readonly status: LegacyCertificateStatus;
  readonly verifiedFrameCount: number;
  /** 旧凭据要求的证据区间，按原卷字节位置说明。 */
  readonly requiredRanges: readonly ByteRange[];
  /** 已从同版交付证实的区间，按原卷字节位置说明。 */
  readonly verifiedRanges: readonly ByteRange[];
  /** 还原资料未收齐、不计入已复验的区间。 */
  readonly uncheckedRanges: readonly ByteRange[];
  readonly failureReason?: string;
}

function certificateBodyDigest(cert: LegacyCertificateLike): string {
  return sha256Hex(JSON.stringify({
    certificateId: cert.certificateId,
    rigId: cert.rigId,
    passId: cert.passId,
    strideCoordinate: cert.strideCoordinate,
    calibratedMassKg: cert.calibratedMassKg,
    peakTorqueNm: cert.peakTorqueNm,
    sweepCount: cert.sweepCount,
    frameSlices: cert.frameSlices,
  }));
}

/**
 * 用同批交付的还原结果核对厂档案台已签发的旧凭据。
 * 只有该凭据的全部证据区间都能从同版交付定位并证实，才判定该凭据核对通过；
 * 未收齐的区间绝不计入已复验范围。
 */
export function verifyLegacyCertificateAgainstRestoration(
  cert: LegacyCertificateLike,
  restoration: RestorationResult,
): LegacyCertificateVerification {
  const requiredRanges = mergeRanges(cert.frameSlices.map((s) => ({ startOffset: s.startOffset, endOffset: s.endOffset })));
  const verifiedRanges: ByteRange[] = [];
  const uncheckedRanges: ByteRange[] = [];
  if (certificateBodyDigest(cert) !== cert.certificateDigest) {
    return {
      certificateId: cert.certificateId, status: "MISMATCH", verifiedFrameCount: 0,
      requiredRanges, verifiedRanges: [], uncheckedRanges: requiredRanges,
      failureReason: "旧凭据自身签名摘要不匹配",
    };
  }
  let verifiedCount = 0;
  for (const slice of cert.frameSlices) {
    const range: ByteRange = { startOffset: slice.startOffset, endOffset: slice.endOffset };
    const bytes = readCoveredRange(restoration, range);
    if (bytes === undefined) {
      uncheckedRanges.push(range);
      continue;
    }
    if (sha256Hex(bytes) !== slice.rawSha256) {
      return {
        certificateId: cert.certificateId, status: "MISMATCH", verifiedFrameCount: verifiedCount,
        requiredRanges, verifiedRanges, uncheckedRanges: [...uncheckedRanges, range],
        failureReason: `序号 ${slice.recordSeq} 原始字节哈希不匹配`,
      };
    }
    try {
      const decoded = decodeSingleFrameAt(bytes, 0, slice.startOffset);
      if (decoded.semanticDigest !== slice.semanticDigest || decoded.recordSeq !== slice.recordSeq) {
        return {
          certificateId: cert.certificateId, status: "MISMATCH", verifiedFrameCount: verifiedCount,
          requiredRanges, verifiedRanges, uncheckedRanges: [...uncheckedRanges, range],
          failureReason: `序号 ${slice.recordSeq} 重解码逻辑摘要不一致`,
        };
      }
    } catch (err) {
      return {
        certificateId: cert.certificateId, status: "MISMATCH", verifiedFrameCount: verifiedCount,
        requiredRanges, verifiedRanges, uncheckedRanges: [...uncheckedRanges, range],
        failureReason: `序号 ${slice.recordSeq} 重解码失败: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    verifiedCount += 1;
    verifiedRanges.push(range);
  }
  if (uncheckedRanges.length > 0) {
    return {
      certificateId: cert.certificateId, status: "INCOMPLETE_NOT_VERIFIED", verifiedFrameCount: verifiedCount,
      requiredRanges, verifiedRanges: mergeRanges(verifiedRanges), uncheckedRanges: mergeRanges(uncheckedRanges),
      failureReason: "该凭据存在尚未收齐或未证实的证据区间，不得判为已核对",
    };
  }
  return {
    certificateId: cert.certificateId, status: "VERIFIED", verifiedFrameCount: verifiedCount,
    requiredRanges, verifiedRanges: mergeRanges(verifiedRanges), uncheckedRanges: [],
  };
}

function readCoveredRange(restoration: RestorationResult, range: ByteRange): Buffer | undefined {
  if (!restoration.coverage.some((r) => r.startOffset <= range.startOffset && r.endOffset >= range.endOffset)) return undefined;
  const chunks: Buffer[] = [];
  let cursor = range.startOffset;
  for (let idx = 0; idx < restoration.segments.length; idx += 1) {
    const seg = restoration.segments[idx];
    if (seg === undefined || seg.endOffset <= cursor) continue;
    if (seg.startOffset >= range.endOffset) break;
    if (seg.kind !== "FRAME" && seg.kind !== "CORRUPT") return undefined;
    if (seg.startOffset > cursor) return undefined;
    const segBytes = restoration.segmentBytes[idx];
    if (segBytes === undefined) return undefined;
    const localEnd = Math.min(range.endOffset, seg.endOffset);
    chunks.push(segBytes.subarray(cursor - seg.startOffset, localEnd - seg.startOffset));
    cursor = localEnd;
    if (cursor >= range.endOffset) break;
  }
  return cursor === range.endOffset ? Buffer.concat(chunks) : undefined;
}

export interface HandoverVerificationReport {
  readonly status: RestorationResult["status"];
  readonly sbr2ArchiveRetained: true;
  readonly sbr2ArchiveReadable: boolean;
  readonly originalByteLength: number;
  readonly originalSha256Claimed: string;
  readonly originalSha256Recomputed?: string;
  readonly originalDigestVerified: boolean;
  readonly originalReverifiedConclusion: boolean;
  readonly readableFrameCount: number;
  readonly frameEvidenceDigest: string;
  readonly corruptSpanCount: number;
  /** 可核范围按原卷字节位置说明。 */
  readonly verifiedRanges: readonly ByteRange[];
  readonly uncheckedRanges: readonly ByteRange[];
  readonly originalBytesSupplied: boolean;
  readonly suppliedOriginalMatches: boolean | undefined;
  readonly suppliedOriginalFrameSetMatches: boolean | undefined;
  readonly ledgerAlignment?: LedgerAlignmentReport;
  readonly legacyCertificates: readonly LegacyCertificateVerification[];
  readonly restoration: RestorationResult;
  readonly failureReason?: string;
}

/**
 * 厂档案台用同批交接材料独立核对原卷字节摘要与可读帧。
 * 原卷在场时同时做逐字节对照；原卷缺失时仅依据同批材料查证。
 */
export function verifyHandoverMaterials(input: {
  readonly sidecarBytes: Uint8Array;
  readonly sbr2Stream: Uint8Array;
  readonly expectedReleaseId?: string;
  readonly originalBytes?: Uint8Array;
  readonly legacyCertificates?: readonly LegacyCertificateLike[];
  readonly checkLedgerAlignment?: boolean;
}): HandoverVerificationReport {
  const restoration = restoreOriginalArchive({
    sidecarBytes: input.sidecarBytes,
    targetStream: input.sbr2Stream,
    ...(input.expectedReleaseId !== undefined ? { expectedReleaseId: input.expectedReleaseId } : {}),
  });
  const targetScan = scanTelemetryBuffer(input.sbr2Stream, { recover: true });
  const sbr2ArchiveReadable = targetScan.haltedFault === undefined && targetScan.corruptSpans.length === 0;
  const corruptSpanCount = restoration.segments.filter((s) => s.kind === "CORRUPT").length;

  let suppliedOriginalMatches: boolean | undefined;
  let suppliedOriginalFrameSetMatches: boolean | undefined;
  let originalSha256Recomputed: string | undefined;
  if (input.originalBytes !== undefined) {
    const original = Buffer.from(input.originalBytes);
    originalSha256Recomputed = sha256Hex(original);
    suppliedOriginalMatches = restoration.restoredBytes !== undefined
      ? restoration.restoredBytes.equals(original)
      : undefined;
    const originalScan = scanTelemetryBuffer(original, { recover: true });
    const restoredSig = restoration.frames.map((f) => `${f.rigId}:${f.passId}:${f.recordSeq}:${f.rawSha256}`).join("\n");
    const originalSig = originalScan.frames.map((f) => `${f.rigId}:${f.passId}:${f.recordSeq}:${f.rawSha256}`).join("\n");
    suppliedOriginalFrameSetMatches = restoration.originalFullyReverified ? restoredSig === originalSig : undefined;
  }

  const ledgerAlignment = input.checkLedgerAlignment === false || restoration.restoredBytes === undefined
    ? undefined
    : compareLedgerAlignment(restoration.restoredBytes, input.sbr2Stream);

  const legacyCertificates = (input.legacyCertificates ?? []).map((cert) =>
    verifyLegacyCertificateAgainstRestoration(cert, restoration),
  );

  return {
    status: restoration.status,
    sbr2ArchiveRetained: true,
    sbr2ArchiveReadable,
    originalByteLength: restoration.originalByteLength,
    originalSha256Claimed: restoration.originalSha256,
    ...(originalSha256Recomputed !== undefined ? { originalSha256Recomputed } : {}),
    originalDigestVerified: restoration.digestVerified,
    originalReverifiedConclusion: restoration.originalFullyReverified,
    readableFrameCount: restoration.readableFrameCount,
    frameEvidenceDigest: restoration.frameEvidenceDigest,
    corruptSpanCount,
    verifiedRanges: restoration.coverage,
    uncheckedRanges: restoration.uncoveredRanges,
    originalBytesSupplied: input.originalBytes !== undefined,
    suppliedOriginalMatches,
    suppliedOriginalFrameSetMatches,
    ...(ledgerAlignment !== undefined ? { ledgerAlignment } : {}),
    legacyCertificates,
    restoration,
    ...(restoration.failureReason !== undefined ? { failureReason: restoration.failureReason } : {}),
  };
}

export { computeFrameEvidenceDigest };
