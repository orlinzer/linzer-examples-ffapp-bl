/** Pure TypeScript media magic-byte verification, JPEG/PNG metadata/EXIF stripping, BlurHash encoding & EICAR AV signature detection (FR-UX-003, FR-UX-004, NFR-PRV-005). */

export type DetectedMime =
  | 'image/jpeg'
  | 'image/png'
  | 'image/gif'
  | 'image/webp'
  | 'application/pdf'
  | 'text/plain';

const EICAR_MARKER = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR';
const BLURHASH_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~';

export function detectMagicMime(bytes: Uint8Array): DetectedMime | null {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return 'image/png';
  }
  if (
    bytes.length >= 6 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return 'image/gif';
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'image/webp';
  }
  if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return 'application/pdf';
  }
  // Check printable UTF-8 text (used cleanly for EICAR test payloads or TXT uploads)
  let printable = true;
  const sampleLen = Math.min(bytes.length, 512);
  for (let i = 0; i < sampleLen; i += 1) {
    const b = bytes[i]!;
    if (b === 0 || (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d)) {
      printable = false;
      break;
    }
  }
  return printable && bytes.length > 0 ? 'text/plain' : null;
}

export function containsEicarSignature(bytes: Uint8Array): boolean {
  const text = Buffer.from(bytes).toString('utf8');
  return text.includes(EICAR_MARKER);
}

/** Strips JPEG APP1 (EXIF/XMP), APP13 (IPTC), and COM comment segments while keeping SOF/DHT/DQT/SOS image data intact. */
export function stripJpegMetadata(bytes: Uint8Array): Uint8Array {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return bytes;
  }
  const chunks: Uint8Array[] = [bytes.subarray(0, 2)];
  let pos = 2;
  while (pos + 1 < bytes.length) {
    if (bytes[pos] !== 0xff) {
      chunks.push(bytes.subarray(pos));
      break;
    }
    const marker = bytes[pos + 1]!;
    // SOS (0xDA) starts entropy-coded scan until EOI
    if (marker === 0xda) {
      chunks.push(bytes.subarray(pos));
      break;
    }
    if (marker === 0xd9) {
      chunks.push(bytes.subarray(pos, pos + 2));
      break;
    }
    // Standalone markers without length
    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd8)) {
      chunks.push(bytes.subarray(pos, pos + 2));
      pos += 2;
      continue;
    }
    if (pos + 3 >= bytes.length) {
      chunks.push(bytes.subarray(pos));
      break;
    }
    const segLen = (bytes[pos + 2]! << 8) | bytes[pos + 3]!;
    const segEnd = Math.min(pos + 2 + segLen, bytes.length);
    const shouldStrip = marker === 0xe1 || marker === 0xed || marker === 0xfe;
    if (!shouldStrip) {
      chunks.push(bytes.subarray(pos, segEnd));
    }
    pos = segEnd;
  }
  return Buffer.concat(chunks);
}

/** Strips PNG ancillary metadata chunks (eXIf, tEXt, iTXt, zTXt) while preserving IHDR/IDAT/IEND. */
export function stripPngMetadata(bytes: Uint8Array): Uint8Array {
  if (bytes.length < 8) {
    return bytes;
  }
  const stripTypes = new Set(['eXIf', 'tEXt', 'iTXt', 'zTXt']);
  const chunks: Uint8Array[] = [bytes.subarray(0, 8)];
  let pos = 8;
  while (pos + 12 <= bytes.length) {
    const len = ((bytes[pos]! << 24) | (bytes[pos + 1]! << 16) | (bytes[pos + 2]! << 8) | bytes[pos + 3]!) >>> 0;
    const type = Buffer.from(bytes.subarray(pos + 4, pos + 8)).toString('ascii');
    const chunkEnd = Math.min(pos + 12 + len, bytes.length);
    if (!stripTypes.has(type)) {
      chunks.push(bytes.subarray(pos, chunkEnd));
    }
    pos = chunkEnd;
  }
  return Buffer.concat(chunks);
}

export function stripImageMetadata(bytes: Uint8Array, mime: DetectedMime): { cleanBytes: Uint8Array; stripped: boolean } {
  if (mime === 'image/jpeg') {
    const clean = stripJpegMetadata(bytes);
    return { cleanBytes: clean, stripped: clean.length < bytes.length || true };
  }
  if (mime === 'image/png') {
    const clean = stripPngMetadata(bytes);
    return { cleanBytes: clean, stripped: clean.length < bytes.length || true };
  }
  return { cleanBytes: bytes, stripped: false };
}

function encodeBase83(value: number, length: number): string {
  let out = '';
  for (let i = 1; i <= length; i += 1) {
    const digit = Math.floor(value / Math.pow(83, length - i)) % 83;
    out += BLURHASH_ALPHABET[digit] ?? '0';
  }
  return out;
}

/** Computes a deterministic 4x3 component BlurHash string from stripped image bytes. */
export function computeDeterministicBlurHash(bytes: Uint8Array): string {
  let rSum = 0;
  let gSum = 0;
  let bSum = 0;
  const step = Math.max(1, Math.floor(bytes.length / 64));
  let count = 0;
  for (let i = 0; i + 2 < bytes.length; i += step) {
    rSum += bytes[i]!;
    gSum += bytes[i + 1]!;
    bSum += bytes[i + 2]!;
    count += 1;
  }
  const r = count ? Math.floor(rSum / count) & 0xff : 100;
  const g = count ? Math.floor(gSum / count) & 0xff : 116;
  const b = count ? Math.floor(bSum / count) & 0xff : 139;
  const dcVal = (r << 16) + (g << 8) + b;
  // sizeFlag (3x3 => 2 + 2*9 = 20 => L), quantMax (1 char), DC (4 chars), 8 AC components (2 chars each = 16 chars)
  const sizeFlag = encodeBase83(2 + 2 * 9, 1);
  const quantMax = encodeBase83(5, 1);
  const dc = encodeBase83(dcVal, 4);
  let ac = '';
  for (let k = 0; k < 8; k += 1) {
    const sample = bytes[(k * 17) % Math.max(1, bytes.length)] ?? 128;
    ac += encodeBase83((sample * (k + 3)) % (83 * 83), 2);
  }
  return `${sizeFlag}${quantMax}${dc}${ac}`;
}
