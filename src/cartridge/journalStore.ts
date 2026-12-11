import * as fs from "node:fs";
import * as path from "node:path";
import { BenchKinematicsLedger, FrameOccurrenceEvidence, IngestCartridgeSummary, StrideCoordinateSnapshot } from "../bench/kinematicsLedger.js";
import { CommissioningAuditReport, PassAuditor } from "../bench/passAuditor.js";
import { decodeSingleFrameAt } from "../capsule/envelope.js";
import { scanTelemetryBuffer, StreamScannerOptions } from "../capsule/streamScanner.js";
import {
  LegacyCertificateLike, LegacyCertificateVerification, verifyHandoverMaterials,
} from "../recovery/archiveDesk.js";
import { RestorationSidecarManifest } from "../recovery/restorationSidecar.js";
import { CorruptSpan, sha256Hex } from "../types/contracts.js";

export class JournalIntegrityError extends Error {
  public readonly reasonCode: string;
  public constructor(reasonCode: string, message: string) {
    super(message);
    this.name = "JournalIntegrityError";
    this.reasonCode = reasonCode;
  }
}

export interface StoredCartridgeEntry {
  readonly ingestOrder: number;
  readonly cartridgeId: string;
  readonly blobRelativePath: string;
  readonly byteLength: number;
  readonly rawSha256: string;
  readonly decodedFrameCount: number;
  readonly corruptSpans: readonly CorruptSpan[];
}

export interface CertifiedFrameSliceRef {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
}

export interface CommissioningReleaseCertificate {
  readonly certificateId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly strideCoordinate: StrideCoordinateSnapshot;
  readonly calibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly sweepCount: number;
  readonly frameSlices: readonly CertifiedFrameSliceRef[];
  readonly certificateDigest: string;
}

interface PersistedJournalManifest {
  readonly schemaVersion: 1;
  readonly entries: readonly StoredCartridgeEntry[];
  readonly certificates: readonly CommissioningReleaseCertificate[];
  /**
   * 与本次发布配套的 SBR2 转写流 + 恢复副件交接记录。
   * 旧清单没有该字段时，摘要仍按原结构计算，保证向后兼容。
   */
  readonly handoverBundles?: readonly StoredHandoverBundle[];
  readonly manifestBodySha256: string;
}

export interface StoredHandoverBundle {
  readonly cartridgeId: string;
  readonly releaseId?: string;
  /** 标准 SBR2 转写流在仓内的 blob 相对路径（同时作为可读归档条目）。 */
  readonly sbr2RelativePath: string;
  readonly sbr2Sha256: string;
  readonly sbr2ByteLength: number;
  /** 恢复副件相对路径。 */
  readonly sidecarRelativePath: string;
  readonly sidecarSha256: string;
  readonly sidecarByteLength: number;
  readonly originalByteLength: number;
  readonly originalSha256: string;
  readonly readableFrameCount: number;
  readonly complete: boolean;
  readonly combinedRatio: number;
}

export interface HandoverIngestReceipt {
  readonly bundle: StoredHandoverBundle;
  readonly entry: StoredCartridgeEntry;
  readonly summary: IngestCartridgeSummary;
  readonly manifest: RestorationSidecarManifest;
}

export interface CartridgeIngestReceipt {
  readonly entry: StoredCartridgeEntry;
  readonly summary: IngestCartridgeSummary;
  readonly auditReport: CommissioningAuditReport;
}

export interface CertificateVerificationResult {
  readonly valid: boolean;
  readonly certificateId: string;
  readonly verifiedFrameCount: number;
  readonly failureReason?: string;
}

function sanitizeIdForFilename(id: string): string {
  const cleaned = id.replace(/[^A-Za-z0-9_.-]+/g, "_").slice(0, 48);
  return cleaned.length > 0 ? cleaned : "cartridge";
}

const computeManifestBodyDigest = (
  entries: readonly StoredCartridgeEntry[],
  certificates: readonly CommissioningReleaseCertificate[],
  handoverBundles?: readonly StoredHandoverBundle[],
): string => sha256Hex(JSON.stringify(
  handoverBundles === undefined
    ? { schemaVersion: 1, entries, certificates }
    : { schemaVersion: 1, entries, certificates, handoverBundles },
));

function writeFileAtomic(targetPath: string, data: Uint8Array | string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}`);
  fs.writeFileSync(tmpPath, data);
  fs.renameSync(tmpPath, targetPath);
}

export class CartridgeJournalStore {
  private readonly storeDir: string;
  private readonly blobsDir: string;
  private readonly manifestPath: string;
  private readonly scannerOptions: StreamScannerOptions;
  private readonly ledger = new BenchKinematicsLedger();
  private readonly auditor = new PassAuditor();
  private readonly entries: StoredCartridgeEntry[] = [];
  private readonly certificates: CommissioningReleaseCertificate[] = [];
  private readonly handoverBundles: StoredHandoverBundle[] = [];
  private readonly cleanedTempFiles: string[] = [];

  private constructor(storeDir: string, scannerOptions: StreamScannerOptions = {}) {
    this.storeDir = path.resolve(storeDir);
    this.blobsDir = path.join(this.storeDir, "blobs");
    this.manifestPath = path.join(this.storeDir, "manifest.json");
    this.scannerOptions = { recover: true, ...scannerOptions };
  }

  public static openOrRecover(storeDir: string, scannerOptions: StreamScannerOptions = {}): CartridgeJournalStore {
    const store = new CartridgeJournalStore(storeDir, scannerOptions);
    store.initializeAndReplay();
    return store;
  }

  public getCleanedTempFiles(): readonly string[] { return this.cleanedTempFiles; }
  public getEntries(): readonly StoredCartridgeEntry[] { return [...this.entries]; }
  public getCertificates(): readonly CommissioningReleaseCertificate[] { return [...this.certificates]; }
  public getHandoverBundles(): readonly StoredHandoverBundle[] { return [...this.handoverBundles]; }
  public getLedger(): BenchKinematicsLedger { return this.ledger; }
  public auditCurrentState(): CommissioningAuditReport { return this.auditor.auditLedger(this.ledger); }
  /**
   * 归档一批「标准 SBR2 转写流 + 恢复副件」交接资料。
   * 标准转写流作为可读归档条目入账；恢复副件单独持久化，供厂档案台离线还原与旧凭据核对。
   */
  public ingestHandoverBundle(input: {
    readonly cartridgeId: string;
    readonly releaseId?: string;
    readonly sbr2Stream: Uint8Array;
    readonly sidecarBytes: Uint8Array;
    readonly manifest: RestorationSidecarManifest;
  }): HandoverIngestReceipt {
    if (input.cartridgeId.trim().length === 0) throw new JournalIntegrityError("EMPTY_CARTRIDGE_ID", "卡带标识不得为空");
    if (this.handoverBundles.some((b) => b.cartridgeId === input.cartridgeId)) {
      throw new JournalIntegrityError("DUPLICATE_HANDOVER_BUNDLE", `交接资料重复: ${input.cartridgeId}`);
    }
    const sbr2 = Buffer.from(input.sbr2Stream);
    const sidecar = Buffer.from(input.sidecarBytes);
    if (sha256Hex(sbr2) !== input.manifest.targetStreamSha256) {
      throw new JournalIntegrityError("HANDOVER_STREAM_MISMATCH", "SBR2 转写流摘要与恢复副件绑定摘要不符");
    }
    if (sha256Hex(sidecar) !== input.manifest.sidecarSha256) {
      throw new JournalIntegrityError("HANDOVER_SIDECAR_MISMATCH", "恢复副件摘要与清单不符");
    }
    const order = this.entries.length + 1;
    const sbr2FileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(input.cartridgeId)}.sbr2`;
    const sidecarFileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(input.cartridgeId)}.sbrx`;
    writeFileAtomic(path.join(this.storeDir, "blobs", sbr2FileName), sbr2);
    writeFileAtomic(path.join(this.storeDir, "blobs", sidecarFileName), sidecar);

    const scanResult = scanTelemetryBuffer(sbr2, this.scannerOptions);
    if (scanResult.haltedFault !== undefined || scanResult.corruptSpans.length !== 0) {
      throw new JournalIntegrityError("HANDOVER_STREAM_NOT_READABLE", "SBR2 转写流含坏段或无法被标准读端完整读取");
    }
    const entry: StoredCartridgeEntry = {
      ingestOrder: order, cartridgeId: input.cartridgeId,
      blobRelativePath: path.posix.join("blobs", sbr2FileName), byteLength: sbr2.length,
      rawSha256: sha256Hex(sbr2), decodedFrameCount: scanResult.frames.length, corruptSpans: [],
    };
    const bundle: StoredHandoverBundle = {
      cartridgeId: input.cartridgeId,
      ...(input.releaseId !== undefined ? { releaseId: input.releaseId } : {}),
      sbr2RelativePath: entry.blobRelativePath,
      sbr2Sha256: entry.rawSha256,
      sbr2ByteLength: sbr2.length,
      sidecarRelativePath: path.posix.join("blobs", sidecarFileName),
      sidecarSha256: input.manifest.sidecarSha256,
      sidecarByteLength: sidecar.length,
      originalByteLength: input.manifest.originalByteLength,
      originalSha256: input.manifest.originalSha256,
      readableFrameCount: input.manifest.readableFrameCount,
      complete: input.manifest.complete,
      combinedRatio: sbr2.length === 0 ? Number.POSITIVE_INFINITY : (sbr2.length + sidecar.length) / sbr2.length,
    };
    this.persistManifest([...this.entries, entry], this.certificates, [...this.handoverBundles, bundle]);
    this.entries.push(entry);
    this.handoverBundles.push(bundle);
    const summary = this.ledger.ingestScanResult(input.cartridgeId, scanResult);
    return { bundle, entry, summary, manifest: input.manifest };
  }

  public readHandoverBundle(cartridgeId: string): {
    readonly bundle: StoredHandoverBundle;
    readonly sbr2Stream: Buffer;
    readonly sidecarBytes: Buffer;
  } {
    const bundle = this.handoverBundles.find((b) => b.cartridgeId === cartridgeId);
    if (bundle === undefined) throw new JournalIntegrityError("HANDOVER_BUNDLE_NOT_FOUND", `未找到交接资料: ${cartridgeId}`);
    const sbr2Stream = fs.readFileSync(path.join(this.storeDir, bundle.sbr2RelativePath));
    const sidecarBytes = fs.readFileSync(path.join(this.storeDir, bundle.sidecarRelativePath));
    if (sha256Hex(sbr2Stream) !== bundle.sbr2Sha256 || sha256Hex(sidecarBytes) !== bundle.sidecarSha256) {
      throw new JournalIntegrityError("HANDOVER_BLOB_HASH_MISMATCH", `交接资料散列与清单不符: ${cartridgeId}`);
    }
    return { bundle, sbr2Stream, sidecarBytes };
  }

  /**
   * 厂档案台用仓内同批交接资料核对原卷与旧凭据；无需现场原卷。
   */
  public verifyHandoverFromStore(
    cartridgeId: string,
    options: { readonly legacyCertificates?: readonly LegacyCertificateLike[]; readonly originalBytes?: Uint8Array } = {},
  ): { readonly restored: ReturnType<typeof verifyHandoverMaterials>; readonly legacyCertificates: readonly LegacyCertificateVerification[] } {
    const read = this.readHandoverBundle(cartridgeId);
    const report = verifyHandoverMaterials({
      sidecarBytes: read.sidecarBytes,
      sbr2Stream: read.sbr2Stream,
      ...(read.bundle.releaseId !== undefined ? { expectedReleaseId: read.bundle.releaseId } : {}),
      ...(options.originalBytes !== undefined ? { originalBytes: options.originalBytes } : {}),
      ...(options.legacyCertificates !== undefined ? { legacyCertificates: options.legacyCertificates } : {}),
    });
    return { restored: report, legacyCertificates: report.legacyCertificates };
  }

  public ingestCartridge(cartridgeId: string, rawBytes: Uint8Array): CartridgeIngestReceipt {
    if (cartridgeId.trim().length === 0) throw new JournalIntegrityError("EMPTY_CARTRIDGE_ID", "卡带标识不得为空");
    const order = this.entries.length + 1;
    const fileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(cartridgeId)}.bin`;
    const relativeBlob = path.posix.join("blobs", fileName);
    const rawCopy = Buffer.from(rawBytes);
    writeFileAtomic(path.join(this.storeDir, "blobs", fileName), rawCopy);

    const scanResult = scanTelemetryBuffer(rawCopy, this.scannerOptions);
    const entry: StoredCartridgeEntry = {
      ingestOrder: order, cartridgeId, blobRelativePath: relativeBlob, byteLength: rawCopy.length,
      rawSha256: sha256Hex(rawCopy), decodedFrameCount: scanResult.frames.length, corruptSpans: scanResult.corruptSpans,
    };
    this.persistManifest([...this.entries, entry], this.certificates);
    this.entries.push(entry);
    const summary = this.ledger.ingestScanResult(cartridgeId, scanResult);
    return { entry, summary, auditReport: this.auditor.auditLedger(this.ledger) };
  }

  public issueReleaseCertificate(certificateId: string, rigId: number, passId: number): CommissioningReleaseCertificate {
    if (this.certificates.some((c) => c.certificateId === certificateId)) {
      throw new JournalIntegrityError("DUPLICATE_CERTIFICATE_ID", `放行凭据编号重复: ${certificateId}`);
    }
    const verdict = this.auditor.auditLedger(this.ledger).passes.find((p) => p.rigId === rigId && p.passId === passId);
    if (verdict === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", `未找到机组 ${rigId} 趟次 ${passId}`);
    if (verdict.status !== "SEALED_RELEASED") throw new JournalIntegrityError("PASS_NOT_RELEASABLE", `趟次状态为 ${verdict.status}，禁止放行`);
    const passState = this.ledger.getPassState(rigId, passId);
    if (passState === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", "台账缺少对应趟次状态");

    const frameSlices: CertifiedFrameSliceRef[] = [];
    for (const seq of [...passState.acceptedSeqs.keys()].sort((a, b) => a - b)) {
      const primary: FrameOccurrenceEvidence | undefined = this.ledger.getRecordOccurrences(rigId, passId, seq).find((o) => o.disposition === "PRIMARY_ACCEPTED");
      if (primary === undefined) throw new JournalIntegrityError("MISSING_PRIMARY_EVIDENCE", `序号 ${seq} 缺少主证据记录`);
      frameSlices.push({
        recordSeq: seq, cartridgeId: primary.cartridgeId, startOffset: primary.startOffset,
        endOffset: primary.endOffset, rawSha256: primary.rawSha256, semanticDigest: primary.semanticDigest,
      });
    }
    const bodyForDigest = {
      certificateId, rigId, passId, strideCoordinate: this.ledger.getStrideSnapshot(rigId, verdict.strideIndex),
      calibratedMassKg: verdict.calibratedMassKg, peakTorqueNm: verdict.peakTorqueNm, sweepCount: verdict.observedSweepCount, frameSlices,
    };
    const certificate: CommissioningReleaseCertificate = { ...bodyForDigest, certificateDigest: sha256Hex(JSON.stringify(bodyForDigest)) };
    this.persistManifest(this.entries, [...this.certificates, certificate]);
    this.certificates.push(certificate);
    return certificate;
  }

  public verifyReleaseCertificate(certificateId: string): CertificateVerificationResult {
    const cert = this.certificates.find((c) => c.certificateId === certificateId);
    if (cert === undefined) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "未找到指定放行凭据" };
    const expectedDigest = sha256Hex(JSON.stringify({
      certificateId: cert.certificateId, rigId: cert.rigId, passId: cert.passId, strideCoordinate: cert.strideCoordinate,
      calibratedMassKg: cert.calibratedMassKg, peakTorqueNm: cert.peakTorqueNm, sweepCount: cert.sweepCount, frameSlices: cert.frameSlices,
    }));
    if (expectedDigest !== cert.certificateDigest) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "放行凭据签名摘要不匹配" };

    let verifiedCount = 0;
    for (const sliceRef of cert.frameSlices) {
      const entry = this.entries.find((e) => e.cartridgeId === sliceRef.cartridgeId);
      if (entry === undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `缺少卡带卷: ${sliceRef.cartridgeId}` };
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "卡带原件缺失" };
      const blob = fs.readFileSync(blobPath);
      if (sliceRef.startOffset < 0 || sliceRef.endOffset > blob.length || sliceRef.startOffset >= sliceRef.endOffset) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "帧偏移越界" };
      }
      const rawSlice = blob.subarray(sliceRef.startOffset, sliceRef.endOffset);
      if (sha256Hex(rawSlice) !== sliceRef.rawSha256) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "原始字节哈希不匹配" };
      try {
        if (decodeSingleFrameAt(rawSlice, 0, sliceRef.startOffset).semanticDigest !== sliceRef.semanticDigest) {
          return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "重解码逻辑摘要不一致" };
        }
      } catch (err) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `重解码失败: ${String(err)}` };
      }
      verifiedCount += 1;
    }
    return { valid: true, certificateId, verifiedFrameCount: verifiedCount };
  }

  private initializeAndReplay(): void {
    fs.mkdirSync(this.blobsDir, { recursive: true });
    this.cleanupLeftoverTempFiles(this.storeDir);
    this.cleanupLeftoverTempFiles(this.blobsDir);
    if (!fs.existsSync(this.manifestPath)) return;

    let parsed: PersistedJournalManifest;
    try {
      parsed = JSON.parse(fs.readFileSync(this.manifestPath, "utf8")) as PersistedJournalManifest;
    } catch (err) {
      throw new JournalIntegrityError("MANIFEST_CORRUPT_JSON", `卡带清单无法解析: ${String(err)}`);
    }
    if (parsed.schemaVersion !== 1 || !Array.isArray(parsed.entries) || !Array.isArray(parsed.certificates)) {
      throw new JournalIntegrityError("MANIFEST_SCHEMA_INVALID", "卡带清单结构版本非法");
    }
    if (parsed.handoverBundles !== undefined && !Array.isArray(parsed.handoverBundles)) {
      throw new JournalIntegrityError("MANIFEST_SCHEMA_INVALID", "交接资料清单结构非法");
    }
    if (parsed.manifestBodySha256 !== computeManifestBodyDigest(parsed.entries, parsed.certificates, parsed.handoverBundles)) {
      throw new JournalIntegrityError("MANIFEST_DIGEST_MISMATCH", "卡带清单摘要校验失败");
    }
    for (const bundle of parsed.handoverBundles ?? []) {
      for (const relPath of [bundle.sbr2RelativePath, bundle.sidecarRelativePath]) {
        if (!fs.existsSync(path.join(this.storeDir, relPath))) {
          throw new JournalIntegrityError("BLOB_MISSING", `交接资料缺失: ${relPath}`);
        }
      }
      this.handoverBundles.push(bundle);
    }
    for (const entry of parsed.entries) {
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) throw new JournalIntegrityError("BLOB_MISSING", `卡带原件缺失: ${entry.blobRelativePath}`);
      const rawBytes = fs.readFileSync(blobPath);
      if (rawBytes.length !== entry.byteLength || sha256Hex(rawBytes) !== entry.rawSha256) {
        throw new JournalIntegrityError("BLOB_HASH_MISMATCH", `卡带原件哈希与清单不符: ${entry.cartridgeId}`);
      }
      this.entries.push(entry);
      this.ledger.ingestScanResult(entry.cartridgeId, scanTelemetryBuffer(rawBytes, this.scannerOptions));
    }
    for (const cert of parsed.certificates) this.certificates.push(cert);
  }

  private cleanupLeftoverTempFiles(dirPath: string): void {
    if (!fs.existsSync(dirPath)) return;
    for (const item of fs.readdirSync(dirPath)) {
      if (item.includes(".tmp.")) {
        const full = path.join(dirPath, item);
        fs.rmSync(full, { force: true });
        this.cleanedTempFiles.push(full);
      }
    }
  }

  private persistManifest(
    entries: readonly StoredCartridgeEntry[],
    certificates: readonly CommissioningReleaseCertificate[],
    handoverBundles: readonly StoredHandoverBundle[] = this.handoverBundles,
  ): void {
    const includeHandover = handoverBundles.length > 0;
    writeFileAtomic(this.manifestPath, JSON.stringify({
      schemaVersion: 1, entries, certificates,
      ...(includeHandover ? { handoverBundles } : {}),
      manifestBodySha256: computeManifestBodyDigest(entries, certificates, includeHandover ? handoverBundles : undefined),
    }, null, 2));
  }
}
