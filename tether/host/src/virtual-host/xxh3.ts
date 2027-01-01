import { nativeXxh3_128Bytes, nativeXxh3_128Hex } from "../native/index.js";

const MASK32 = 0xffff_ffffn;
const MASK64 = 0xffff_ffff_ffff_ffffn;

const PRIME32_1 = 0x9e37_79b1n;
const PRIME32_2 = 0x85eb_ca77n;
const PRIME32_3 = 0xc2b2_ae3dn;

const PRIME64_1 = 0x9e37_79b1_85eb_ca87n;
const PRIME64_2 = 0xc2b2_ae3d_27d4_eb4fn;
const PRIME64_3 = 0x1656_67b1_9e37_79f9n;
const PRIME64_4 = 0x85eb_ca77_c2b2_ae63n;
const PRIME64_5 = 0x27d4_eb2f_1656_67c5n;

const STRIPE_LEN = 64;
const SECRET_CONSUME_RATE = 8;
const ACC_NB = 8;
const SECRET_MERGEACCS_START = 11;
const SECRET_LASTACC_START = 7;
const MID_SIZE_MAX = 240;
const SECRET_SIZE_MIN = 136;
const DEFAULT_SECRET_SIZE = 192;
const STRIPES_PER_BLOCK = (DEFAULT_SECRET_SIZE - STRIPE_LEN) / SECRET_CONSUME_RATE;
const BLOCK_LEN = STRIPE_LEN * STRIPES_PER_BLOCK;

const DEFAULT_SECRET = new Uint8Array([
  0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
  0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
  0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
  0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
  0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
  0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
  0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
  0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
  0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
  0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
  0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
  0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
]);

const INITIAL_ACC: readonly bigint[] = [
  PRIME32_3,
  PRIME64_1,
  PRIME64_2,
  PRIME64_3,
  PRIME64_4,
  PRIME32_2,
  PRIME64_5,
  PRIME32_1,
];

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset]! |
      (buf[offset + 1]! << 8) |
      (buf[offset + 2]! << 16) |
      (buf[offset + 3]! << 24)) >>>
    0
  );
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  const lo = BigInt(readU32LE(buf, offset));
  const hi = BigInt(readU32LE(buf, offset + 4));
  return lo | (hi << 32n);
}

function swap32(value: number): number {
  const v = value >>> 0;
  return (
    (((v & 0x0000_00ff) << 24) |
      ((v & 0x0000_ff00) << 8) |
      ((v & 0x00ff_0000) >>> 8) |
      ((v & 0xff00_0000) >>> 24)) >>>
    0
  );
}

function swap64(value: bigint): bigint {
  const lo = swap32(Number(value & MASK32));
  const hi = swap32(Number((value >> 32n) & MASK32));
  return (BigInt(lo) << 32n) | BigInt(hi);
}

function rotl32(value: number, shift: number): number {
  const v = value >>> 0;
  return ((v << shift) | (v >>> (32 - shift))) >>> 0;
}

function xorshift64(value: bigint, shift: bigint): bigint {
  return (value ^ (value >> shift)) & MASK64;
}

function xxh64Avalanche(value: bigint): bigint {
  let h = value & MASK64;
  h = ((h ^ (h >> 33n)) * PRIME64_2) & MASK64;
  h = ((h ^ (h >> 29n)) * PRIME64_3) & MASK64;
  h = (h ^ (h >> 32n)) & MASK64;
  return h;
}

function xxh3Avalanche(value: bigint): bigint {
  let h = xorshift64(value & MASK64, 37n);
  h = (h * 0x1656_6791_9e37_79f9n) & MASK64;
  return xorshift64(h, 32n);
}

function mul64To128(left: bigint, right: bigint): readonly [bigint, bigint] {
  const product = (left & MASK64) * (right & MASK64);
  return [product & MASK64, (product >> 64n) & MASK64];
}

function mul128Fold64(left: bigint, right: bigint): bigint {
  const [lo, hi] = mul64To128(left, right);
  return (lo ^ hi) & MASK64;
}

function mix16B(
  input: Uint8Array,
  inputOffset: number,
  secret: Uint8Array,
  secretOffset: number,
  seed: bigint,
): bigint {
  const inLo = readU64LE(input, inputOffset) ^ ((readU64LE(secret, secretOffset) + seed) & MASK64);
  const inHi =
    readU64LE(input, inputOffset + 8) ^ ((readU64LE(secret, secretOffset + 8) - seed) & MASK64);
  return mul128Fold64(inLo, inHi);
}

function mix32B(
  pair: [bigint, bigint],
  input: Uint8Array,
  in1Offset: number,
  in2Offset: number,
  secret: Uint8Array,
  secretOffset: number,
  seed: bigint,
): void {
  const in1Sum = (readU64LE(input, in1Offset) + readU64LE(input, in1Offset + 8)) & MASK64;
  const in2Sum = (readU64LE(input, in2Offset) + readU64LE(input, in2Offset + 8)) & MASK64;
  pair[0] = (pair[0] + mix16B(input, in1Offset, secret, secretOffset, seed)) & MASK64;
  pair[0] = (pair[0] ^ in2Sum) & MASK64;
  pair[1] = (pair[1] + mix16B(input, in2Offset, secret, secretOffset + 16, seed)) & MASK64;
  pair[1] = (pair[1] ^ in1Sum) & MASK64;
}

function accumulate512(
  acc: bigint[],
  input: Uint8Array,
  inputOffset: number,
  secret: Uint8Array,
  secretOffset: number,
): void {
  for (let i = 0; i < ACC_NB; i += 1) {
    const dataVal = readU64LE(input, inputOffset + i * 8);
    const dataKey = dataVal ^ readU64LE(secret, secretOffset + i * 8);
    acc[i ^ 1] = (acc[i ^ 1]! + dataVal) & MASK64;
    const prod = (dataKey & MASK32) * (dataKey >> 32n);
    acc[i] = (acc[i]! + prod) & MASK64;
  }
}

function scrambleAcc(acc: bigint[], secret: Uint8Array, secretOffset: number): void {
  for (let i = 0; i < ACC_NB; i += 1) {
    const key = readU64LE(secret, secretOffset + i * 8);
    const shifted = xorshift64(acc[i]!, 47n);
    acc[i] = ((shifted ^ key) * PRIME32_1) & MASK64;
  }
}

function mergeAccs(
  acc: readonly bigint[],
  secret: Uint8Array,
  secretOffset: number,
  start: bigint,
): bigint {
  let result = start & MASK64;
  for (let i = 0; i < 4; i += 1) {
    const s0 = readU64LE(secret, secretOffset + i * 16);
    const s1 = readU64LE(secret, secretOffset + i * 16 + 8);
    result = (result + mul128Fold64(acc[i * 2]! ^ s0, acc[i * 2 + 1]! ^ s1)) & MASK64;
  }
  return xxh3Avalanche(result);
}

function hash0To16(input: Uint8Array, secret: Uint8Array): readonly [bigint, bigint] {
  const len = input.length;
  if (len === 0) {
    const flipLo = readU64LE(secret, 64) ^ readU64LE(secret, 72);
    const flipHi = readU64LE(secret, 80) ^ readU64LE(secret, 88);
    return [xxh64Avalanche(flipLo), xxh64Avalanche(flipHi)];
  }
  if (len <= 3) {
    const c1 = input[0]!;
    const c2 = input[len >> 1]!;
    const c3 = input[len - 1]!;
    const inLo = ((c1 << 16) | (c2 << 24) | c3 | (len << 8)) >>> 0;
    const inHi = rotl32(swap32(inLo), 13);
    const flipLo = BigInt((readU32LE(secret, 0) ^ readU32LE(secret, 4)) >>> 0);
    const flipHi = BigInt((readU32LE(secret, 8) ^ readU32LE(secret, 12)) >>> 0);
    return [xxh64Avalanche(BigInt(inLo) ^ flipLo), xxh64Avalanche(BigInt(inHi) ^ flipHi)];
  }
  if (len <= 8) {
    const inLo = readU32LE(input, 0);
    const inHi = readU32LE(input, len - 4);
    const input64 = BigInt(inLo) + (BigInt(inHi) << 32n);
    const flip = readU64LE(secret, 16) ^ readU64LE(secret, 24);
    const keyed = input64 ^ flip;
    let [lo, hi] = mul64To128(keyed, (PRIME64_1 + (BigInt(len) << 2n)) & MASK64);
    hi = (hi + ((lo << 1n) & MASK64)) & MASK64;
    lo ^= hi >> 3n;
    lo = (xorshift64(lo, 35n) * 0x9fb2_1c65_1e98_df25n) & MASK64;
    lo = xorshift64(lo, 28n);
    hi = xxh3Avalanche(hi);
    return [lo, hi];
  }
  const flipLo = readU64LE(secret, 32) ^ readU64LE(secret, 40);
  const flipHi = readU64LE(secret, 48) ^ readU64LE(secret, 56);
  const inLo = readU64LE(input, 0);
  let inHi = readU64LE(input, len - 8);
  let [mulLo, mulHi] = mul64To128(inLo ^ inHi ^ flipLo, PRIME64_1);
  mulLo = (mulLo + ((BigInt(len - 1) << 54n) & MASK64)) & MASK64;
  inHi ^= flipHi;
  mulHi = (mulHi + inHi + (inHi & MASK32) * (PRIME32_2 - 1n)) & MASK64;
  mulLo ^= swap64(mulHi);
  const [resLo, rawResHi] = mul64To128(mulLo, PRIME64_2);
  const resHi = (rawResHi + ((mulHi * PRIME64_2) & MASK64)) & MASK64;
  return [xxh3Avalanche(resLo), xxh3Avalanche(resHi)];
}

function finalizeMid(lo: bigint, hi: bigint, len: bigint): readonly [bigint, bigint] {
  const outLo = xxh3Avalanche((lo + hi) & MASK64);
  const inner = (lo * PRIME64_1 + hi * PRIME64_4 + len * PRIME64_2) & MASK64;
  const outHi = (0n - xxh3Avalanche(inner)) & MASK64;
  return [outLo, outHi];
}

function hash17To128(input: Uint8Array, secret: Uint8Array): readonly [bigint, bigint] {
  const len = input.length;
  const pair: [bigint, bigint] = [(BigInt(len) * PRIME64_1) & MASK64, 0n];
  if (len > 32) {
    if (len > 64) {
      if (len > 96) {
        mix32B(pair, input, 48, len - 64, secret, 96, 0n);
      }
      mix32B(pair, input, 32, len - 48, secret, 64, 0n);
    }
    mix32B(pair, input, 16, len - 32, secret, 32, 0n);
  }
  mix32B(pair, input, 0, len - 16, secret, 0, 0n);
  return finalizeMid(pair[0], pair[1], BigInt(len));
}

function hash129To240(input: Uint8Array, secret: Uint8Array): readonly [bigint, bigint] {
  const len = input.length;
  const nbRounds = Math.floor(len / 32);
  const pair: [bigint, bigint] = [(BigInt(len) * PRIME64_1) & MASK64, 0n];
  let idx = 0;
  while (idx < 4) {
    const off = 32 * idx;
    mix32B(pair, input, off, off + 16, secret, off, 0n);
    idx += 1;
  }
  pair[0] = xxh3Avalanche(pair[0]);
  pair[1] = xxh3Avalanche(pair[1]);
  while (idx < nbRounds) {
    const off = 32 * idx;
    mix32B(pair, input, off, off + 16, secret, 3 + 32 * (idx - 4), 0n);
    idx += 1;
  }
  mix32B(pair, input, len - 16, len - 32, secret, SECRET_SIZE_MIN - 17 - 16, 0n);
  return finalizeMid(pair[0], pair[1], BigInt(len));
}

function hashLong(input: Uint8Array, secret: Uint8Array): readonly [bigint, bigint] {
  const len = input.length;
  const acc = [...INITIAL_ACC];
  const nbBlocks = Math.floor((len - 1) / BLOCK_LEN);
  for (let b = 0; b < nbBlocks; b += 1) {
    const blockOff = b * BLOCK_LEN;
    for (let s = 0; s < STRIPES_PER_BLOCK; s += 1) {
      accumulate512(acc, input, blockOff + s * STRIPE_LEN, secret, s * SECRET_CONSUME_RATE);
    }
    scrambleAcc(acc, secret, DEFAULT_SECRET_SIZE - STRIPE_LEN);
  }
  const lastBlockOff = nbBlocks * BLOCK_LEN;
  const nbStripes = Math.floor((len - 1 - lastBlockOff) / STRIPE_LEN);
  for (let s = 0; s < nbStripes; s += 1) {
    accumulate512(acc, input, lastBlockOff + s * STRIPE_LEN, secret, s * SECRET_CONSUME_RATE);
  }
  accumulate512(
    acc,
    input,
    len - STRIPE_LEN,
    secret,
    DEFAULT_SECRET_SIZE - STRIPE_LEN - SECRET_LASTACC_START,
  );
  const len64 = BigInt(len);
  const lo = mergeAccs(acc, secret, SECRET_MERGEACCS_START, (len64 * PRIME64_1) & MASK64);
  const hi = mergeAccs(
    acc,
    secret,
    DEFAULT_SECRET_SIZE - ACC_NB * 8 - SECRET_MERGEACCS_START,
    ((len64 * PRIME64_2) ^ MASK64) & MASK64,
  );
  return [lo, hi];
}

export function xxh3_128PureTs(data: Uint8Array): Uint8Array {
  let pair: readonly [bigint, bigint];
  if (data.length <= 16) {
    pair = hash0To16(data, DEFAULT_SECRET);
  } else if (data.length <= 128) {
    pair = hash17To128(data, DEFAULT_SECRET);
  } else if (data.length <= MID_SIZE_MAX) {
    pair = hash129To240(data, DEFAULT_SECRET);
  } else {
    pair = hashLong(data, DEFAULT_SECRET);
  }
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(0, pair[1], false);
  view.setBigUint64(8, pair[0], false);
  return out;
}

export function xxh3_128HexPureTs(data: Uint8Array): string {
  const bytes = xxh3_128PureTs(data);
  let hex = "";
  for (let i = 0; i < 16; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function xxh3_128(data: Uint8Array): Uint8Array {
  const nativeRes = nativeXxh3_128Bytes(data);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new Error(nativeRes.error);
    }
    return new Uint8Array(nativeRes.value);
  }
  return xxh3_128PureTs(data);
}

export function xxh3_128Hex(data: Uint8Array): string {
  const nativeRes = nativeXxh3_128Hex(data);
  if (nativeRes) {
    if (!nativeRes.ok) {
      throw new Error(nativeRes.error);
    }
    return nativeRes.value;
  }
  return xxh3_128HexPureTs(data);
}

export interface ManifestDigestEntry {
  readonly relPath: string;
  readonly size: number;
  readonly xxh3Hex: string;
}

export function computeAggregateManifestXxh3Hex(entries: readonly ManifestDigestEntry[]): string {
  const sorted = [...entries].sort((a, b) =>
    Buffer.compare(Buffer.from(a.relPath, "utf8"), Buffer.from(b.relPath, "utf8")),
  );
  const parts: Uint8Array[] = [];
  for (const entry of sorted) {
    if (!/^[0-9a-f]{32}$/u.test(entry.xxh3Hex)) {
      throw new Error(`Invalid XXH3_128 hex digest for ${entry.relPath}`);
    }
    const sizeBuf = Buffer.allocUnsafe(8);
    sizeBuf.writeBigUInt64BE(BigInt(entry.size), 0);
    parts.push(
      Buffer.from(entry.relPath, "utf8"),
      new Uint8Array([0]),
      sizeBuf,
      Buffer.from(entry.xxh3Hex, "hex"),
    );
  }
  return xxh3_128Hex(Buffer.concat(parts));
}
