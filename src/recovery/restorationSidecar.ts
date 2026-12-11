import {
  DecodedTelemetryFrame, ProtocolRevision, sha256Hex, TelemetryPayload,
} from "../types/contracts.js";
import { decodeSingleFrameAt, encodeTelemetryFrame } from "../capsule/envelope.js";
import { scanTelemetryBuffer } from "../capsule/streamScanner.js";
import { TranscodeArchiveResult } from "../capsule/transcoder.js";

/**
 * 恢复副件（SBRX）与本次发布的 SBR2 转写流同批交付。
 *
 * 标准 SBR2 转写流只包含可正常解码的帧；它无法表达坏段原始字节、帧间原始顺序之外
 * 的缺损以及原卷字节区间。恢复副件仅补足这些「转写流无法表达」的信息：
 *  - 每个正常帧的来源协议版本（v1/v2），据此按原版本逐字节重建原始帧；
 *  - 极少数无法由「SBR2 解码 -> 按来源版本重编码」精确复现的帧的原始字节覆盖；
 *  - 从未穿过正常解码的坏段原始字节（含坏段内嵌的诱饵帧）；
 *  - 原卷总字节数、原卷 SHA-256、可读帧证据摘要，以及与本批 SBR2 转写流的绑定摘要。
 *
 * 正常帧编码是确定性的，因此每帧只占 1 bit；2 万帧的固定开销约 2.5 KiB，远低于
 * 转写流体积的 15%。
 */

export const SIDECAR_MAGIC = "SBRX";
export const SIDECAR_FORMAT_VERSION = 1;

const SEGMENT_FRAME = 0;
const SEGMENT_CORRUPT = 1;
const SEGMENT_UNCOVERED_FRAME = 2;
const SEGMENT_UNCOVERED_RAW = 3;

const FIXED_HEADER_BYTES = 4 + 1 + 1 + 1 + 1 + 8 + 32 + 8 + 32 + 4 + 32 + 4 + 4 + 1;

export type RestorationStatus =
  | "ORIGINAL_REVERIFIED"
  | "PARTIAL_RESTORATION"
  | "ORIGINAL_NOT_DELIVERED"
  | "INCOMPATIBLE_RESTORATION_MATERIAL"
  | "ORIGINAL_DIGEST_MISMATCH"
  | "RESTORATION_FAILED";

export interface ByteRange {
  readonly startOffset: number;
  readonly endOffset: number;
}

export interface RestoredFrameEvidence {
  readonly rigId: number;
  readonly passId: number;
  readonly recordSeq: number;
  readonly revision: ProtocolRevision;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
}

export interface RestoredSegmentEvidence {
  readonly kind: "FRAME" | "CORRUPT" | "UNCOVERED_FRAME" | "UNCOVERED_RAW";
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256?: string;
}

export interface RestorationResult {
  readonly status: RestorationStatus;
  readonly cartridgeId: string;
  readonly releaseId?: string;
  /** 无论原件能否还原，本批 SBR2 新归档都必须保留。 */
  readonly sbr2ArchiveRetained: true;
  readonly originalRecoverable: boolean;
  readonly originalFullyReverified: boolean;
  readonly originalByteLength: number;
  readonly originalSha256: string;
  /** 仅在整卷完整还原且摘要复核通过后为 true。 */
  readonly digestVerified: boolean;
  readonly readableFrameCount: number;
  readonly frames: readonly RestoredFrameEvidence[];
  readonly frameEvidenceDigest: string;
  readonly segments: readonly RestoredSegmentEvidence[];
  /** 已从同版交付证实、可按原卷字节位置核对的区间。 */
  readonly coverage: readonly ByteRange[];
  /** 还原资料未收齐、不得计入已复验的区间。 */
  readonly uncoveredRanges: readonly ByteRange[];
  /** 已证实段字节，与 segments 对齐；未覆盖段为 undefined。 */
  readonly segmentBytes: readonly (Buffer | undefined)[];
  /** 仅在整卷完整还原且摘要复核通过后提供。 */
  readonly restoredBytes?: Buffer;
  readonly failureReason?: string;
}

export interface RestorationSidecarBuildOptions {
  readonly cartridgeId: string;
  readonly releaseId?: string;
  /**
   * 供部分交接演练：命中的原始字节区间不写入恢复副件，表达「该范围还原资料未收齐」。
   * 按整段保守处理，绝不会把只收到一部分的帧算作已复验。
   */
  readonly unavailableRanges?: readonly ByteRange[];
}

export interface RestorationSidecarManifest {
  readonly cartridgeId: string;
  readonly releaseId?: string;
  readonly targetStreamByteLength: number;
  readonly targetStreamSha256: string;
  readonly originalByteLength: number;
  readonly originalSha256: string;
  readonly readableFrameCount: number;
  readonly frameEvidenceDigest: string;
  readonly complete: boolean;
  readonly coverage: readonly ByteRange[];
  readonly corruptSpans: readonly ByteRange[];
  readonly sidecarByteLength: number;
  readonly sidecarSha256: string;
}

export interface RestorationSidecarBuildResult {
  readonly sidecarBytes: Buffer;
  readonly manifest: RestorationSidecarManifest;
}

interface InternalSegment {
  readonly kind: number;
  readonly originalLength: number;
  readonly revision: ProtocolRevision;
  readonly overrideBytes?: Buffer;
  readonly rawBytes?: Buffer;
}

export interface ParsedRestorationSidecar {
  readonly cartridgeId: string;
  readonly releaseId?: string;
  readonly targetStreamByteLength: number;
  readonly targetStreamSha256: string;
  readonly originalByteLength: number;
  readonly originalSha256: string;
  readonly readableFrameCount: number;
  readonly frameEvidenceDigest: string;
  readonly complete: boolean;
  readonly frameCount: number;
  readonly segments: readonly InternalSegment[];
}

export class SidecarFormatError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "SidecarFormatError";
  }
}

const assertSidecar = (condition: boolean, message: string): void => {
  if (!condition) throw new SidecarFormatError(message);
};

export function computeFrameEvidenceDigest(
  frames: readonly { readonly startOffset: number; readonly endOffset: number; readonly rawSha256: string }[],
): string {
  return sha256Hex(frames.map((f) => `${f.startOffset}:${f.endOffset}:${f.rawSha256}`).join("\n"));
}

function payloadForSourceRevision(frame: DecodedTelemetryFrame, sourceRevision: ProtocolRevision): TelemetryPayload {
  if (sourceRevision === 1 && frame.payload.noteTag !== undefined) {
    // v1 帧本身不可能携带备注标签；SBR2 升级时附加的来源标签必须在回建时剔除。
    const clone = { ...frame.payload };
    delete (clone as { noteTag?: string }).noteTag;
    return clone as TelemetryPayload;
  }
  return frame.payload;
}

function rebuildSourceFrameBytes(frame: DecodedTelemetryFrame, sourceRevision: ProtocolRevision): Buffer {
  return encodeTelemetryFrame({
    revision: sourceRevision,
    rigId: frame.rigId,
    passId: frame.passId,
    recordSeq: frame.recordSeq,
    payload: payloadForSourceRevision(frame, sourceRevision),
  });
}

function decodeTargetStream(targetStream: Uint8Array): readonly DecodedTelemetryFrame[] {
  const scan = scanTelemetryBuffer(targetStream, { recover: true });
  if (scan.haltedFault !== undefined || scan.corruptSpans.length !== 0) {
    throw new SidecarFormatError(
      `本批 SBR2 转写流不是可被标准读端完整读取的帧序列: ${scan.haltedFault?.message ?? "存在坏段"}`,
    );
  }
  return scan.frames;
}

function rangesIntersect(a: ByteRange, b: ByteRange): boolean {
  return a.startOffset < b.endOffset && b.startOffset < a.endOffset;
}

export function mergeRanges(ranges: readonly ByteRange[]): ByteRange[] {
  const sorted = [...ranges].filter((r) => r.endOffset > r.startOffset).sort((a, b) => a.startOffset - b.startOffset);
  const merged: ByteRange[] = [];
  for (const r of sorted) {
    const last = merged[merged.length - 1];
    if (last !== undefined && r.startOffset <= last.endOffset) {
      if (r.endOffset > last.endOffset) merged[merged.length - 1] = { startOffset: last.startOffset, endOffset: r.endOffset };
    } else {
      merged.push({ startOffset: r.startOffset, endOffset: r.endOffset });
    }
  }
  return merged;
}

/**
 * 用原始卷字节与本批转写结果构建恢复副件。
 * 正常帧由「SBR2 解码 -> 按来源版本重编码」逐字节重建；只有无法精确复现的帧才内联原始字节。
 */
export function buildRestorationSidecar(
  originalBytes: Uint8Array,
  transcodeResult: TranscodeArchiveResult,
  options: RestorationSidecarBuildOptions,
): RestorationSidecarBuildResult {
  if (!transcodeResult.ok) throw new SidecarFormatError("转写结果未提交，不能构建恢复副件");
  const original = Buffer.from(originalBytes);
  const scan = scanTelemetryBuffer(original, { recover: true });
  if (scan.haltedFault !== undefined) throw new SidecarFormatError(`原卷扫描未完成: ${scan.haltedFault.message}`);
  if (scan.frames.length !== transcodeResult.frameMappings.length) {
    throw new SidecarFormatError(
      `原卷可读帧数 ${scan.frames.length} 与转写映射数 ${transcodeResult.frameMappings.length} 不一致`,
    );
  }
  const targetFrames = decodeTargetStream(transcodeResult.outputBuffer);
  if (targetFrames.length !== transcodeResult.frameMappings.length) {
    throw new SidecarFormatError("SBR2 转写流帧数与转写映射数不一致");
  }
  for (let i = 0; i < scan.frames.length; i += 1) {
    const src = scan.frames[i];
    const target = targetFrames[i];
    const mapping = transcodeResult.frameMappings[i];
    if (src === undefined || target === undefined || mapping === undefined) throw new SidecarFormatError("帧索引越界");
    if (mapping.sourceStartOffset !== src.startOffset || mapping.sourceEndOffset !== src.endOffset) {
      throw new SidecarFormatError(`第 ${i} 帧来源区间与原始扫描不一致`);
    }
    if (mapping.sourceRawSha256 !== src.rawSha256) throw new SidecarFormatError(`第 ${i} 帧来源哈希不一致`);
    if (mapping.targetStartOffset !== target.startOffset || mapping.targetEndOffset !== target.endOffset) {
      throw new SidecarFormatError(`第 ${i} 帧目标区间与转写流不一致`);
    }
  }

  const unavailable = mergeRanges(options.unavailableRanges ?? []);
  const segments: InternalSegment[] = [];
  const corruptSpans: ByteRange[] = [];
  const coverage: ByteRange[] = [];
  let cursor = 0;
  let frameIndex = 0;
  let spanIndex = 0;
  while (cursor < original.length) {
    const nextFrame = scan.frames[frameIndex];
    const nextSpan = scan.corruptSpans[spanIndex];
    if (nextFrame !== undefined && nextFrame.startOffset === cursor) {
      const mapping = transcodeResult.frameMappings[frameIndex];
      const target = targetFrames[frameIndex];
      if (mapping === undefined || target === undefined) throw new SidecarFormatError("帧映射缺失");
      const sourceRevision = mapping.sourceRevision;
      const originalSlice = original.subarray(nextFrame.startOffset, nextFrame.endOffset);
      let rebuilt: Buffer | undefined;
      try {
        rebuilt = rebuildSourceFrameBytes(target, sourceRevision);
      } catch {
        rebuilt = undefined;
      }
      const overrideNeeded = rebuilt === undefined || !rebuilt.equals(originalSlice);
      const segmentRange: ByteRange = { startOffset: nextFrame.startOffset, endOffset: nextFrame.endOffset };
      if (unavailable.some((r) => rangesIntersect(segmentRange, r))) {
        segments.push({ kind: SEGMENT_UNCOVERED_FRAME, originalLength: originalSlice.length, revision: sourceRevision });
      } else {
        segments.push({
          kind: SEGMENT_FRAME, originalLength: originalSlice.length, revision: sourceRevision,
          ...(overrideNeeded ? { overrideBytes: Buffer.from(originalSlice) } : {}),
        });
        coverage.push(segmentRange);
      }
      cursor = nextFrame.endOffset;
      frameIndex += 1;
      continue;
    }
    if (nextSpan !== undefined && nextSpan.startOffset === cursor) {
      const spanRange: ByteRange = { startOffset: nextSpan.startOffset, endOffset: nextSpan.endOffset };
      const spanBytes = original.subarray(nextSpan.startOffset, nextSpan.endOffset);
      corruptSpans.push(spanRange);
      if (unavailable.some((r) => rangesIntersect(spanRange, r))) {
        segments.push({ kind: SEGMENT_UNCOVERED_RAW, originalLength: spanBytes.length, revision: 1 });
      } else {
        segments.push({ kind: SEGMENT_CORRUPT, originalLength: spanBytes.length, revision: 1, rawBytes: Buffer.from(spanBytes) });
        coverage.push(spanRange);
      }
      cursor = nextSpan.endOffset;
      spanIndex += 1;
      continue;
    }
    throw new SidecarFormatError(`原卷字节 ${cursor} 处既非可读帧也非已知坏段，无法建立完整还原分段`);
  }
  if (frameIndex !== scan.frames.length || spanIndex !== scan.corruptSpans.length) {
    throw new SidecarFormatError("原卷分段未覆盖全部帧与坏段");
  }

  const frameEvidenceDigest = computeFrameEvidenceDigest(scan.frames);
  const complete = unavailable.length === 0;
  const bitfieldBytes = Math.ceil(scan.frames.length / 8);
  const revisionBits = new Uint8Array(bitfieldBytes);
  const overrideBits = new Uint8Array(bitfieldBytes);
  for (let i = 0, f = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === undefined || (seg.kind !== SEGMENT_FRAME && seg.kind !== SEGMENT_UNCOVERED_FRAME)) continue;
    if (seg.revision === 2) revisionBits[Math.floor(f / 8)] = (revisionBits[Math.floor(f / 8)] ?? 0) | (1 << (f % 8));
    if (seg.overrideBytes !== undefined) overrideBits[Math.floor(f / 8)] = (overrideBits[Math.floor(f / 8)] ?? 0) | (1 << (f % 8));
    f += 1;
  }

  const cartridgeIdBytes = Buffer.from(options.cartridgeId, "utf8");
  const releaseIdBytes = Buffer.from(options.releaseId ?? "", "utf8");
  if (cartridgeIdBytes.length > 255 || releaseIdBytes.length > 255) throw new SidecarFormatError("标识长度超过 255 字节");
  if (cartridgeIdBytes.length === 0) throw new SidecarFormatError("卡带标识不得为空");

  let segmentBytes = 0;
  for (const seg of segments) {
    if (seg.kind === SEGMENT_FRAME) segmentBytes += 1 + (seg.overrideBytes !== undefined ? 4 + seg.overrideBytes.length : 0);
    else if (seg.kind === SEGMENT_CORRUPT) segmentBytes += 1 + 4 + (seg.rawBytes?.length ?? 0);
    else segmentBytes += 1 + 4;
  }
  const totalBytes = FIXED_HEADER_BYTES + cartridgeIdBytes.length + releaseIdBytes.length + bitfieldBytes * 2 + segmentBytes;
  const out = Buffer.alloc(totalBytes);
  let pos = 0;
  out.write(SIDECAR_MAGIC, pos, "ascii"); pos += 4;
  out.writeUInt8(SIDECAR_FORMAT_VERSION, pos); pos += 1;
  out.writeUInt8(0, pos); pos += 1;
  out.writeUInt8(cartridgeIdBytes.length, pos); pos += 1;
  out.writeUInt8(releaseIdBytes.length, pos); pos += 1;
  out.writeBigUInt64BE(BigInt(transcodeResult.outputBuffer.length), pos); pos += 8;
  Buffer.from(transcodeResult.outputSha256, "hex").copy(out, pos); pos += 32;
  out.writeBigUInt64BE(BigInt(original.length), pos); pos += 8;
  Buffer.from(sha256Hex(original), "hex").copy(out, pos); pos += 32;
  out.writeUInt32BE(scan.frames.length, pos); pos += 4;
  Buffer.from(frameEvidenceDigest, "hex").copy(out, pos); pos += 32;
  out.writeUInt32BE(scan.frames.length, pos); pos += 4;
  out.writeUInt32BE(segments.length, pos); pos += 4;
  out.writeUInt8(complete ? 1 : 0, pos); pos += 1;
  cartridgeIdBytes.copy(out, pos); pos += cartridgeIdBytes.length;
  releaseIdBytes.copy(out, pos); pos += releaseIdBytes.length;
  Buffer.from(revisionBits).copy(out, pos); pos += bitfieldBytes;
  Buffer.from(overrideBits).copy(out, pos); pos += bitfieldBytes;
  for (const seg of segments) {
    out.writeUInt8(seg.kind, pos); pos += 1;
    if (seg.kind === SEGMENT_FRAME) {
      if (seg.overrideBytes !== undefined) {
        out.writeUInt32BE(seg.overrideBytes.length, pos); pos += 4;
        seg.overrideBytes.copy(out, pos); pos += seg.overrideBytes.length;
      }
    } else if (seg.kind === SEGMENT_CORRUPT) {
      const raw = seg.rawBytes ?? Buffer.alloc(0);
      out.writeUInt32BE(raw.length, pos); pos += 4;
      raw.copy(out, pos); pos += raw.length;
    } else {
      out.writeUInt32BE(seg.originalLength, pos); pos += 4;
    }
  }
  if (pos !== totalBytes) throw new SidecarFormatError("恢复副件序列化长度不一致");

  const sidecarSha256 = sha256Hex(out);
  const manifest: RestorationSidecarManifest = {
    cartridgeId: options.cartridgeId,
    ...(options.releaseId !== undefined ? { releaseId: options.releaseId } : {}),
    targetStreamByteLength: transcodeResult.outputBuffer.length,
    targetStreamSha256: transcodeResult.outputSha256,
    originalByteLength: original.length,
    originalSha256: sha256Hex(original),
    readableFrameCount: scan.frames.length,
    frameEvidenceDigest,
    complete,
    coverage,
    corruptSpans,
    sidecarByteLength: out.length,
    sidecarSha256,
  };
  return { sidecarBytes: out, manifest };
}

export function parseRestorationSidecar(sidecarBytes: Uint8Array): ParsedRestorationSidecar {
  const buf = Buffer.from(sidecarBytes);
  assertSidecar(buf.length >= FIXED_HEADER_BYTES, "恢复副件长度不足固定头");
  let pos = 0;
  const magic = buf.subarray(pos, pos + 4).toString("ascii"); pos += 4;
  assertSidecar(magic === SIDECAR_MAGIC, `恢复副件魔数错误: ${magic}`);
  const version = buf.readUInt8(pos); pos += 1;
  assertSidecar(version === SIDECAR_FORMAT_VERSION, `恢复副件格式版本 ${version} 与本发布不配套`);
  const flags = buf.readUInt8(pos); pos += 1;
  assertSidecar(flags === 0, "恢复副件保留标志非零");
  const cartridgeIdLength = buf.readUInt8(pos); pos += 1;
  const releaseIdLength = buf.readUInt8(pos); pos += 1;
  assertSidecar(cartridgeIdLength > 0, "卡带标识为空");
  const targetStreamByteLength = Number(buf.readBigUInt64BE(pos)); pos += 8;
  const targetStreamSha256 = buf.subarray(pos, pos + 32).toString("hex"); pos += 32;
  const originalByteLength = Number(buf.readBigUInt64BE(pos)); pos += 8;
  const originalSha256 = buf.subarray(pos, pos + 32).toString("hex"); pos += 32;
  const readableFrameCount = buf.readUInt32BE(pos); pos += 4;
  const frameEvidenceDigest = buf.subarray(pos, pos + 32).toString("hex"); pos += 32;
  const frameCount = buf.readUInt32BE(pos); pos += 4;
  const segmentCount = buf.readUInt32BE(pos); pos += 4;
  const completeFlag = buf.readUInt8(pos); pos += 1;
  assertSidecar(Number.isSafeInteger(originalByteLength) && originalByteLength >= 0, "原卷长度非法");
  assertSidecar(Number.isSafeInteger(targetStreamByteLength) && targetStreamByteLength >= 0, "转写流长度非法");
  assertSidecar(readableFrameCount === frameCount, "可读帧数与帧计数不一致");
  assertSidecar(pos + cartridgeIdLength + releaseIdLength <= buf.length, "标识字节越界");
  const cartridgeId = buf.subarray(pos, pos + cartridgeIdLength).toString("utf8"); pos += cartridgeIdLength;
  const releaseId = releaseIdLength > 0 ? buf.subarray(pos, pos + releaseIdLength).toString("utf8") : undefined;
  pos += releaseIdLength;
  const bitfieldBytes = Math.ceil(frameCount / 8);
  assertSidecar(pos + bitfieldBytes * 2 <= buf.length, "版本位图越界");
  const revisionBits = buf.subarray(pos, pos + bitfieldBytes); pos += bitfieldBytes;
  const overrideBits = buf.subarray(pos, pos + bitfieldBytes); pos += bitfieldBytes;

  const segments: InternalSegment[] = [];
  let frameIndex = 0;
  for (let i = 0; i < segmentCount; i += 1) {
    assertSidecar(pos < buf.length, "恢复副件分段被截断");
    const kind = buf.readUInt8(pos); pos += 1;
    assertSidecar(
      kind === SEGMENT_FRAME || kind === SEGMENT_CORRUPT || kind === SEGMENT_UNCOVERED_FRAME || kind === SEGMENT_UNCOVERED_RAW,
      `未知分段类型 ${kind}`,
    );
    if (kind === SEGMENT_FRAME || kind === SEGMENT_UNCOVERED_FRAME) {
      assertSidecar(frameIndex < frameCount, "帧分段数超过帧计数");
      const revision: ProtocolRevision = ((revisionBits[Math.floor(frameIndex / 8)] ?? 0) & (1 << (frameIndex % 8))) !== 0 ? 2 : 1;
      if (kind === SEGMENT_FRAME) {
        const hasOverride = ((overrideBits[Math.floor(frameIndex / 8)] ?? 0) & (1 << (frameIndex % 8))) !== 0;
        if (hasOverride) {
          assertSidecar(pos + 4 <= buf.length, "帧覆盖长度越界");
          const len = buf.readUInt32BE(pos); pos += 4;
          assertSidecar(len > 0 && pos + len <= buf.length, "帧覆盖字节越界");
          segments.push({ kind, originalLength: len, revision, overrideBytes: Buffer.from(buf.subarray(pos, pos + len)) });
          pos += len;
        } else {
          segments.push({ kind, originalLength: -1, revision });
        }
      } else {
        assertSidecar(pos + 4 <= buf.length, "未覆盖帧长度越界");
        const len = buf.readUInt32BE(pos); pos += 4;
        assertSidecar(len > 0, "未覆盖帧长度非法");
        segments.push({ kind, originalLength: len, revision });
      }
      frameIndex += 1;
    } else if (kind === SEGMENT_CORRUPT) {
      assertSidecar(pos + 4 <= buf.length, "坏段长度越界");
      const len = buf.readUInt32BE(pos); pos += 4;
      assertSidecar(pos + len <= buf.length, "坏段字节越界");
      segments.push({ kind, originalLength: len, revision: 1, rawBytes: Buffer.from(buf.subarray(pos, pos + len)) });
      pos += len;
    } else {
      assertSidecar(pos + 4 <= buf.length, "未覆盖坏段长度越界");
      const len = buf.readUInt32BE(pos); pos += 4;
      assertSidecar(len > 0, "未覆盖坏段长度非法");
      segments.push({ kind, originalLength: len, revision: 1 });
    }
  }
  assertSidecar(pos === buf.length, "恢复副件尾部存在多余字节");
  assertSidecar(frameIndex === frameCount, `恢复副件帧分段数 ${frameIndex} 与帧计数 ${frameCount} 不一致`);
  return {
    cartridgeId,
    ...(releaseId !== undefined ? { releaseId } : {}),
    targetStreamByteLength,
    targetStreamSha256,
    originalByteLength,
    originalSha256,
    readableFrameCount,
    frameEvidenceDigest,
    complete: completeFlag === 1,
    frameCount,
    segments,
  };
}

function skeleton(parsed: ParsedRestorationSidecar, status: RestorationStatus): Omit<RestorationResult, "segments" | "coverage" | "uncoveredRanges" | "frames" | "segmentBytes"> {
  return {
    status,
    cartridgeId: parsed.cartridgeId,
    ...(parsed.releaseId !== undefined ? { releaseId: parsed.releaseId } : {}),
    sbr2ArchiveRetained: true,
    originalRecoverable: false,
    originalFullyReverified: false,
    originalByteLength: parsed.originalByteLength,
    originalSha256: parsed.originalSha256,
    digestVerified: false,
    readableFrameCount: parsed.readableFrameCount,
    frameEvidenceDigest: parsed.frameEvidenceDigest,
  };
}

function failureResult(
  parsed: ParsedRestorationSidecar,
  status: RestorationStatus,
  reason: string,
): RestorationResult {
  return { ...skeleton(parsed, status), frames: [], segments: [], segmentBytes: [], coverage: [], uncoveredRanges: [], failureReason: reason };
}

function toFrameEvidence(frame: DecodedTelemetryFrame): RestoredFrameEvidence {
  return {
    rigId: frame.rigId, passId: frame.passId, recordSeq: frame.recordSeq, revision: frame.revision,
    startOffset: frame.startOffset, endOffset: frame.endOffset,
    rawSha256: frame.rawSha256, semanticDigest: frame.semanticDigest,
  };
}

/**
 * 用同批 SBR2 转写流与恢复副件还原原卷字节，并独立复核原卷摘要和全部可读帧。
 * 失败时如实返回状态；调用方必须保留已验证的 SBR2 归档。
 */
export function restoreOriginalArchive(input: {
  readonly sidecarBytes: Uint8Array;
  readonly targetStream: Uint8Array;
  readonly expectedReleaseId?: string;
}): RestorationResult {
  let parsed: ParsedRestorationSidecar;
  try {
    parsed = parseRestorationSidecar(input.sidecarBytes);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      status: "INCOMPATIBLE_RESTORATION_MATERIAL", cartridgeId: "", sbr2ArchiveRetained: true,
      originalRecoverable: false, originalFullyReverified: false, originalByteLength: 0, originalSha256: "",
      digestVerified: false, readableFrameCount: 0, frames: [], frameEvidenceDigest: "",
      segments: [], segmentBytes: [], coverage: [], uncoveredRanges: [], failureReason: `恢复副件不可解析或版本不配套: ${reason}`,
    };
  }
  if (input.expectedReleaseId !== undefined && parsed.releaseId !== undefined && parsed.releaseId !== input.expectedReleaseId) {
    return failureResult(parsed, "INCOMPATIBLE_RESTORATION_MATERIAL", `恢复副件发布标识 ${parsed.releaseId} 与本次发布 ${input.expectedReleaseId} 不配套`);
  }
  const target = Buffer.from(input.targetStream);
  if (target.length !== parsed.targetStreamByteLength || sha256Hex(target) !== parsed.targetStreamSha256) {
    return failureResult(parsed, "INCOMPATIBLE_RESTORATION_MATERIAL", "恢复副件与本次交付的 SBR2 转写流不配套（长度或摘要不符）");
  }
  let targetFrames: readonly DecodedTelemetryFrame[];
  try {
    targetFrames = decodeTargetStream(target);
  } catch (err) {
    return failureResult(
      parsed, "INCOMPATIBLE_RESTORATION_MATERIAL",
      `本批 SBR2 转写流无法被标准读端读取: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (targetFrames.length !== parsed.frameCount) {
    return failureResult(parsed, "INCOMPATIBLE_RESTORATION_MATERIAL", `转写流帧数 ${targetFrames.length} 与恢复副件帧数 ${parsed.frameCount} 不一致`);
  }

  const parts: Buffer[] = []; // 与 segments 一一对应；未覆盖段为 0 长度占位
  const segments: RestoredSegmentEvidence[] = [];
  const coverage: ByteRange[] = [];
  const uncovered: ByteRange[] = [];
  let cursor = 0;
  let frameIndex = 0;
  for (const seg of parsed.segments) {
    if (seg.kind === SEGMENT_FRAME) {
      const targetFrame = targetFrames[frameIndex];
      if (targetFrame === undefined) return failureResult(parsed, "RESTORATION_FAILED", "帧索引越界");
      let bytes: Buffer;
      if (seg.overrideBytes !== undefined) {
        bytes = seg.overrideBytes;
      } else {
        try {
          bytes = rebuildSourceFrameBytes(targetFrame, seg.revision);
        } catch (err) {
          return failureResult(parsed, "RESTORATION_FAILED", `第 ${frameIndex} 帧按 v${seg.revision} 重编码失败: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      const start = cursor;
      cursor += bytes.length;
      parts.push(bytes);
      segments.push({ kind: "FRAME", startOffset: start, endOffset: cursor, rawSha256: sha256Hex(bytes) });
      coverage.push({ startOffset: start, endOffset: cursor });
      frameIndex += 1;
    } else if (seg.kind === SEGMENT_CORRUPT) {
      const bytes = seg.rawBytes ?? Buffer.alloc(0);
      const start = cursor;
      cursor += bytes.length;
      parts.push(bytes);
      segments.push({ kind: "CORRUPT", startOffset: start, endOffset: cursor, rawSha256: sha256Hex(bytes) });
      coverage.push({ startOffset: start, endOffset: cursor });
    } else {
      const start = cursor;
      cursor += seg.originalLength;
      parts.push(Buffer.alloc(0));
      uncovered.push({ startOffset: start, endOffset: cursor });
      segments.push({
        kind: seg.kind === SEGMENT_UNCOVERED_FRAME ? "UNCOVERED_FRAME" : "UNCOVERED_RAW",
        startOffset: start, endOffset: cursor,
      });
      if (seg.kind === SEGMENT_UNCOVERED_FRAME) frameIndex += 1;
    }
  }
  if (cursor !== parsed.originalByteLength) {
    return failureResult(parsed, "RESTORATION_FAILED", `还原分段总长 ${cursor} 与原卷声明长度 ${parsed.originalByteLength} 不一致`);
  }
  if (frameIndex !== parsed.frameCount) {
    return failureResult(parsed, "RESTORATION_FAILED", `还原帧数 ${frameIndex} 与副件帧数 ${parsed.frameCount} 不一致`);
  }

  const base = {
    ...skeleton(parsed, parsed.complete ? "ORIGINAL_REVERIFIED" : "PARTIAL_RESTORATION"),
    segments,
    coverage,
    uncoveredRanges: uncovered,
    segmentBytes: segments.map((seg, idx) => (seg.kind === "FRAME" || seg.kind === "CORRUPT" ? parts[idx] : undefined)),
  };

  if (!parsed.complete) {
    // 部分交接：只对已覆盖范围给出可核对证据，绝不对整卷摘要或未收齐范围出具复验结论。
    const frames: RestoredFrameEvidence[] = [];
    for (let idx = 0; idx < segments.length; idx += 1) {
      const seg = segments[idx];
      const part = parts[idx];
      if (seg === undefined || part === undefined || seg.kind !== "FRAME") continue;
      try {
        const frame = decodeSingleFrameAt(part, 0, seg.startOffset);
        if (frame.endOffset === seg.endOffset) frames.push(toFrameEvidence(frame));
      } catch {
        // 无法解码的覆盖帧不计入可核证据。
      }
    }
    return { ...base, frames, digestVerified: false, originalRecoverable: false, originalFullyReverified: false };
  }

  const restored = Buffer.concat(parts);
  if (restored.length !== parsed.originalByteLength || sha256Hex(restored) !== parsed.originalSha256) {
    return failureResult(parsed, "ORIGINAL_DIGEST_MISMATCH", "还原出的原卷字节摘要与恢复副件声明的原卷摘要不一致");
  }
  const restoredScan = scanTelemetryBuffer(restored, { recover: true });
  if (restoredScan.haltedFault !== undefined) {
    return failureResult(parsed, "RESTORATION_FAILED", "还原出的原卷扫描中途停止");
  }
  // 还原后的原卷仍应保留原有坏段（它们本就是原始字节的一部分）；这里独立复核
  // 可读帧证据摘要，与恢复副件记录的值逐项比对。
  const evidenceDigest = computeFrameEvidenceDigest(restoredScan.frames);
  if (restoredScan.frames.length !== parsed.readableFrameCount || evidenceDigest !== parsed.frameEvidenceDigest) {
    return failureResult(parsed, "RESTORATION_FAILED", "还原出的可读帧数量或证据摘要与恢复副件不一致");
  }
  return {
    ...base,
    status: "ORIGINAL_REVERIFIED",
    originalRecoverable: true,
    originalFullyReverified: true,
    digestVerified: true,
    frames: restoredScan.frames.map(toFrameEvidence),
    restoredBytes: restored,
  };
}

/**
 * 仅交付 SBR2 转写流、没有恢复副件时的读取入口。
 * 可以办理新版阅读，但不得出具原卷已复核的结论。
 */
export function readSbr2WithoutRestoration(targetStream: Uint8Array): {
  readonly status: RestorationStatus;
  readonly sbr2ArchiveRetained: true;
  readonly originalRecoverable: false;
  readonly originalFullyReverified: false;
  readonly digestVerified: false;
  readonly frames: readonly RestoredFrameEvidence[];
  readonly failureReason?: string;
} {
  try {
    const frames = decodeTargetStream(targetStream).map(toFrameEvidence);
    return {
      status: "ORIGINAL_NOT_DELIVERED", sbr2ArchiveRetained: true, originalRecoverable: false,
      originalFullyReverified: false, digestVerified: false, frames,
    };
  } catch (err) {
    return {
      status: "RESTORATION_FAILED", sbr2ArchiveRetained: true, originalRecoverable: false,
      originalFullyReverified: false, digestVerified: false, frames: [],
      failureReason: `本批材料不含恢复副件，且 SBR2 转写流无法被标准读端读取: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * 若某个原卷字节区间完全落在已证实范围内，返回原始字节；未收齐的区间返回 undefined。
 * 该函数是按原卷字节位置说明可核范围的唯一入口。
 */
export function readRestoredRange(result: RestorationResult, startOffset: number, endOffset: number): Buffer | undefined {
  if (startOffset < 0 || endOffset <= startOffset || endOffset > result.originalByteLength) return undefined;
  if (!result.coverage.some((r) => r.startOffset <= startOffset && r.endOffset >= endOffset)) return undefined;
  const chunks: Buffer[] = [];
  let cursor = startOffset;
  for (const seg of result.segments) {
    if (seg.endOffset <= cursor) continue;
    if (seg.startOffset >= endOffset) break;
    if (seg.kind !== "FRAME" && seg.kind !== "CORRUPT") return undefined;
    if (seg.startOffset > cursor) return undefined;
    const segBytes = restoredSegmentBytes(result, seg);
    if (segBytes === undefined) return undefined;
    const localEnd = Math.min(endOffset, seg.endOffset);
    chunks.push(segBytes.subarray(cursor - seg.startOffset, localEnd - seg.startOffset));
    cursor = localEnd;
    if (cursor >= endOffset) break;
  }
  return cursor === endOffset ? Buffer.concat(chunks) : undefined;
}

function restoredSegmentBytes(
  result: RestorationResult,
  seg: RestoredSegmentEvidence,
): Buffer | undefined {
  if (result.restoredBytes !== undefined) return result.restoredBytes.subarray(seg.startOffset, seg.endOffset);
  const idx = result.segments.indexOf(seg);
  return idx >= 0 ? result.segmentBytes[idx] : undefined;
}
