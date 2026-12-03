/**
 * Pure-JavaScript AES (FIPS 197) - 128/192/256-bit keys.
 *
 * Rationale: Chrome/Edge WebCrypto rejects 192-bit AES keys
 * ("192-bit AES keys are not supported"), so AES-192 is implemented here in
 * pure JS. All AES-192 requests route through this module on the
 * aes-sm4-encryption pages; 128/256 keep using WebCrypto.
 *
 * Modes provided: ECB, CBC, GCM (96-bit nonce, 128-bit tag), PKCS#7 padding.
 * The S-box / inverse S-box / Rcon tables below were generated programmatically
 * (GF(2^8) inverse + affine transform); a FIPS-197 self-test runs on import.
 */

const SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);
const INV_SBOX = new Uint8Array([
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
  0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
  0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
  0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
  0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
  0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
  0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
  0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
  0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
  0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
  0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
  0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
  0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
  0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
  0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
]);
const RCON = new Uint8Array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d]);

const BS = 16; // AES block size in bytes

function rotWord(w) { return (((w << 8) | (w >>> 24)) >>> 0); }

function subWord(w) {
  return (((SBOX[(w >>> 24) & 0xFF] << 24) |
           (SBOX[(w >>> 16) & 0xFF] << 16) |
           (SBOX[(w >>> 8) & 0xFF] << 8) |
           SBOX[w & 0xFF]) >>> 0);
}

function expandKey(keyBytes) {
  const nk = keyBytes.length / 4;
  if (nk !== 4 && nk !== 6 && nk !== 8) {
    throw new Error('AES key must be 16, 24 or 32 bytes');
  }
  const nr = nk + 6;
  const w = new Uint32Array(4 * (nr + 1));
  for (let i = 0; i < nk; i++) {
    w[i] = ((keyBytes[4 * i] << 24) | (keyBytes[4 * i + 1] << 16) |
            (keyBytes[4 * i + 2] << 8) | keyBytes[4 * i + 3]) >>> 0;
  }
  for (let i = nk; i < 4 * (nr + 1); i++) {
    let t = w[i - 1];
    if (i % nk === 0) {
      t = subWord(rotWord(t)) ^ (RCON[i / nk] << 24);
    } else if (nk > 6 && i % nk === 4) {
      t = subWord(t);
    }
    w[i] = (w[i - nk] ^ t) >>> 0;
  }
  return { w, nr };
}

function bytesToState(b) {
  // state[r][c] = b[r + 4c]
  const s = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]];
  for (let i = 0; i < 16; i++) s[i % 4][(i / 4) | 0] = b[i];
  return s;
}

function stateToBytes(s) {
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) b[i] = s[i % 4][(i / 4) | 0];
  return b;
}

function addRoundKey(s, w, round) {
  for (let c = 0; c < 4; c++) {
    const k = w[round * 4 + c];
    const r0 = (k >>> 24) & 0xFF, r1 = (k >>> 16) & 0xFF;
    const r2 = (k >>> 8) & 0xFF, r3 = k & 0xFF;
    s[0][c] ^= r0; s[1][c] ^= r1; s[2][c] ^= r2; s[3][c] ^= r3;
  }
}

function subBytes(s) {
  for (let r = 0; r < 4; r++)
    for (let c = 0; c < 4; c++) s[r][c] = SBOX[s[r][c]];
}

function invSubBytes(s) {
  for (let r = 0; r < 4; r++)
    for (let c = 0; c < 4; c++) s[r][c] = INV_SBOX[s[r][c]];
}

function shiftRows(s) {
  for (let r = 1; r < 4; r++) {
    const row = [s[r][0], s[r][1], s[r][2], s[r][3]];
    for (let c = 0; c < 4; c++) s[r][c] = row[(c + r) % 4];
  }
}

function invShiftRows(s) {
  for (let r = 1; r < 4; r++) {
    const row = [s[r][0], s[r][1], s[r][2], s[r][3]];
    for (let c = 0; c < 4; c++) s[r][c] = row[(c - r + 4) % 4];
  }
}

function xtime(a) {
  const hi = a & 0x80;
  return ((a << 1) & 0xFF) ^ (hi ? 0x1B : 0);
}

function mixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const a0 = s[0][c], a1 = s[1][c], a2 = s[2][c], a3 = s[3][c];
    s[0][c] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
    s[1][c] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
    s[2][c] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
    s[3][c] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
  }
}

function invMixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const a0 = s[0][c], a1 = s[1][c], a2 = s[2][c], a3 = s[3][c];
    const h0 = mul14(a0), h1 = mul14(a1), h2 = mul14(a2), h3 = mul14(a3);
    s[0][c] = h0 ^ mul11(a1) ^ mul13(a2) ^ mul9(a3);
    s[1][c] = mul9(a0) ^ h1 ^ mul11(a2) ^ mul13(a3);
    s[2][c] = mul13(a0) ^ mul9(a1) ^ h2 ^ mul11(a3);
    s[3][c] = mul11(a0) ^ mul13(a1) ^ mul9(a2) ^ h3;
  }
}

function mul9(a)  { return xtime(xtime(xtime(a))) ^ a; }
function mul11(a) { return xtime(xtime(xtime(a))) ^ xtime(a) ^ a; }
function mul13(a) { return xtime(xtime(xtime(a))) ^ xtime(xtime(a)) ^ a; }
function mul14(a) { return xtime(xtime(xtime(a))) ^ xtime(xtime(a)) ^ xtime(a); }

function encryptBlock(exp, block) {
  const s = bytesToState(block);
  addRoundKey(s, exp.w, 0);
  for (let round = 1; round < exp.nr; round++) {
    subBytes(s);
    shiftRows(s);
    mixColumns(s);
    addRoundKey(s, exp.w, round);
  }
  subBytes(s);
  shiftRows(s);
  addRoundKey(s, exp.w, exp.nr);
  return stateToBytes(s);
}

function decryptBlock(exp, block) {
  const s = bytesToState(block);
  addRoundKey(s, exp.w, exp.nr);
  for (let round = exp.nr - 1; round >= 1; round--) {
    invShiftRows(s);
    invSubBytes(s);
    addRoundKey(s, exp.w, round);
    invMixColumns(s);
  }
  invShiftRows(s);
  invSubBytes(s);
  addRoundKey(s, exp.w, 0);
  return stateToBytes(s);
}

function pkcs7Pad(bytes) {
  const padLen = BS - (bytes.length % BS);
  const out = new Uint8Array(bytes.length + padLen);
  out.set(bytes);
  out.fill(padLen, bytes.length);
  return out;
}

function pkcs7Unpad(bytes) {
  if (bytes.length === 0 || bytes.length % BS !== 0) {
    throw new Error('Invalid padded length');
  }
  const padLen = bytes[bytes.length - 1];
  if (padLen < 1 || padLen > BS) throw new Error('Invalid padding');
  for (let i = bytes.length - padLen; i < bytes.length; i++) {
    if (bytes[i] !== padLen) throw new Error('Invalid padding');
  }
  return bytes.slice(0, bytes.length - padLen);
}

/** AES-ECB */
export function aesJsEcbEncrypt(keyBytes, dataBytes) {
  const exp = expandKey(keyBytes);
  const padded = pkcs7Pad(dataBytes);
  const out = new Uint8Array(padded.length);
  for (let off = 0; off < padded.length; off += BS) {
    out.set(encryptBlock(exp, padded.subarray(off, off + BS)), off);
  }
  return out;
}

export function aesJsEcbDecrypt(keyBytes, cipherBytes) {
  if (cipherBytes.length === 0 || cipherBytes.length % BS !== 0) {
    throw new Error('Ciphertext length must be a multiple of 16 bytes');
  }
  const exp = expandKey(keyBytes);
  const out = new Uint8Array(cipherBytes.length);
  for (let off = 0; off < cipherBytes.length; off += BS) {
    out.set(decryptBlock(exp, cipherBytes.subarray(off, off + BS)), off);
  }
  return pkcs7Unpad(out);
}

/** AES-CBC */
export function aesJsCbcEncrypt(keyBytes, dataBytes, ivBytes) {
  if (!ivBytes || ivBytes.length !== BS) {
    throw new Error('CBC IV must be 16 bytes');
  }
  const exp = expandKey(keyBytes);
  const padded = pkcs7Pad(dataBytes);
  const out = new Uint8Array(padded.length);
  let prev = Uint8Array.prototype.slice.call(ivBytes);
  for (let off = 0; off < padded.length; off += BS) {
    const x = new Uint8Array(BS);
    for (let i = 0; i < BS; i++) x[i] = padded[off + i] ^ prev[i];
    const c = encryptBlock(exp, x);
    out.set(c, off);
    prev = c;
  }
  return out;
}

export function aesJsCbcDecrypt(keyBytes, cipherBytes, ivBytes) {
  if (cipherBytes.length === 0 || cipherBytes.length % BS !== 0) {
    throw new Error('Ciphertext length must be a multiple of 16 bytes');
  }
  if (!ivBytes || ivBytes.length !== BS) {
    throw new Error('CBC IV must be 16 bytes');
  }
  const exp = expandKey(keyBytes);
  const out = new Uint8Array(cipherBytes.length);
  let prev = Uint8Array.prototype.slice.call(ivBytes);
  for (let off = 0; off < cipherBytes.length; off += BS) {
    const c = cipherBytes.subarray(off, off + BS);
    const p = decryptBlock(exp, c);
    for (let i = 0; i < BS; i++) out[off + i] = p[i] ^ prev[i];
    prev = Uint8Array.prototype.slice.call(c);
  }
  return pkcs7Unpad(out);
}

/** AES-GCM (96-bit nonce recommended, 128-bit tag) - GHASH over GF(2^128). */
function gcmRightShift(y) {
  // y: Uint32Array(4) big-endian (y[0] = MOST significant 32 bits).
  // y = y >> 1 in GF(2^128): every bit moves toward the LSB, the MSB
  // (bit 127) is filled with 0, and if the discarded LSB (bit 0) is 1 the
  // reduction constant R (0xE1 || 0^120) is XORed in.
  // Carries MUST propagate from the most significant word DOWNWARD
  // (i = 0 -> 3) with carry starting at 0. Walking i = 3 -> 0 with
  // carry = y[3] & 1 instead ROTATES bit 0 into bits 32/64/96 rather than
  // discarding it (verified: input [0,0,0,1] must yield E1<<0, not
  // E1/80-in-y2/80-in-y3).
  let carry = 0;
  const lsb = y[3] & 1;
  for (let i = 0; i < 4; i++) {
    const next = y[i] & 1;
    y[i] = (y[i] >>> 1) | (carry ? 0x80000000 : 0);
    carry = next;
  }
  if (lsb) y[0] ^= 0xE1000000;
  return y;
}

function gcmMul(x, h) {
  // both Uint32Array(4), big-endian; returns x*h in GF(2^128)
  const z = new Uint32Array(4);
  const v = new Uint32Array(h);
  for (let i = 0; i < 128; i++) {
    const bit = (x[i >> 5] >>> (31 - (i & 31))) & 1;
    if (bit) {
      z[0] ^= v[0]; z[1] ^= v[1]; z[2] ^= v[2]; z[3] ^= v[3];
    }
    gcmRightShift(v);
  }
  return z;
}

function ghash(h, aad, data) {
  const y = new Uint32Array(4);
  const blocks = [];
  const aBlocks = aad.length;
  for (let off = 0; off < aad.length; off += BS) blocks.push(aad.subarray(off, off + BS));
  const dBlocks = [];
  for (let off = 0; off < data.length; off += BS) dBlocks.push(data.subarray(off, off + BS));
  const all = [];
  for (const b of blocks) all.push({ buf: b, len: b.length });
  for (const b of dBlocks) all.push({ buf: b, len: b.length });
  for (const item of all) {
    const blk = new Uint8Array(BS);
    blk.set(item.buf.subarray(0, Math.min(item.buf.length, BS)));
    const blk32 = new Uint32Array(4);
    for (let i = 0; i < 4; i++) {
      blk32[i] = ((blk[4 * i] << 24) | (blk[4 * i + 1] << 16) |
                  (blk[4 * i + 2] << 8) | blk[4 * i + 3]) >>> 0;
    }
    y[0] ^= blk32[0]; y[1] ^= blk32[1];
    y[2] ^= blk32[2]; y[3] ^= blk32[3];
    const ny = gcmMul(y, h);
    y[0] = ny[0]; y[1] = ny[1]; y[2] = ny[2]; y[3] = ny[3];
  }
  // len block: [len(A) in bits (64-bit)] [len(C) in bits (64-bit)]
  const lenBlk = new Uint32Array(4);
  const aBits = aad.length * 8;
  const cBits = data.length * 8;
  lenBlk[0] = Math.floor(aBits / 0x100000000) >>> 0;
  lenBlk[1] = aBits >>> 0;
  lenBlk[2] = Math.floor(cBits / 0x100000000) >>> 0;
  lenBlk[3] = cBits >>> 0;
  y[0] ^= lenBlk[0]; y[1] ^= lenBlk[1];
  y[2] ^= lenBlk[2]; y[3] ^= lenBlk[3];
  const fy = gcmMul(y, h);
  return fy;
}

function u32be(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) |
          (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

function ctrBlocks(exp, base, count) {
  // base: Uint8Array(16) initial counter (J0). Per SP 800-38D the keystream
  // starts at E(inc32(J0)): the counter is incremented BEFORE each block
  // encryption, and E(J0) itself is reserved exclusively for the tag mask.
  const out = new Uint8Array(count * BS);
  const ctr = Uint8Array.prototype.slice.call(base);
  for (let i = 0; i < count; i++) {
    // increment big-endian counter (inc32) FIRST
    for (let j = 15; j >= 0; j--) {
      ctr[j] = (ctr[j] + 1) & 0xFF;
      if (ctr[j] !== 0) break;
    }
    const ks = encryptBlock(exp, ctr);
    out.set(ks, i * BS);
  }
  return out;
}

export function aesJsGcmEncrypt(keyBytes, dataBytes, nonceBytes, aadBytes) {
  if (!nonceBytes || nonceBytes.length !== 12) {
    throw new Error('GCM nonce must be 12 bytes for this implementation');
  }
  const exp = expandKey(keyBytes);
  const hRaw = encryptBlock(exp, new Uint8Array(BS));
  const h = new Uint32Array(4);
  for (let i = 0; i < 4; i++) h[i] = u32be(hRaw, 4 * i);

  const j0 = new Uint8Array(BS);
  j0.set(nonceBytes);
  j0[15] = 1;
  const nBlocks = Math.ceil(dataBytes.length / BS) || 0;
  const ks = ctrBlocks(exp, j0, Math.max(nBlocks, 1));
  const ct = new Uint8Array(dataBytes.length);
  for (let i = 0; i < dataBytes.length; i++) ct[i] = dataBytes[i] ^ ks[i];

  const s = ghash(h, aadBytes || new Uint8Array(0), ct);
  const ej0 = encryptBlock(exp, j0);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = ej0[i] ^ ((s[i >> 2] >>> (24 - 8 * (i & 3))) & 0xFF);
  }
  const out = new Uint8Array(ct.length + 16);
  out.set(ct);
  out.set(tag, ct.length);
  return out;
}

export function aesJsGcmDecrypt(keyBytes, cipherAndTag, nonceBytes, aadBytes) {
  if (cipherAndTag.length < 16) throw new Error('Ciphertext too short');
  if (!nonceBytes || nonceBytes.length !== 12) {
    throw new Error('GCM nonce must be 12 bytes for this implementation');
  }
  const ct = cipherAndTag.subarray(0, cipherAndTag.length - 16);
  const tag = cipherAndTag.subarray(cipherAndTag.length - 16);
  const exp = expandKey(keyBytes);
  const hRaw = encryptBlock(exp, new Uint8Array(BS));
  const h = new Uint32Array(4);
  for (let i = 0; i < 4; i++) h[i] = u32be(hRaw, 4 * i);
  const s = ghash(h, aadBytes || new Uint8Array(0), ct);
  const j0 = new Uint8Array(BS);
  j0.set(nonceBytes);
  j0[15] = 1;
  const ej0 = encryptBlock(exp, j0);
  let ok = 0;
  for (let i = 0; i < 16; i++) {
    const expect = ej0[i] ^ ((s[i >> 2] >>> (24 - 8 * (i & 3))) & 0xFF);
    ok |= expect ^ tag[i];
  }
  if (ok !== 0) throw new Error('GCM authentication failed');
  const nBlocks = Math.ceil(ct.length / BS) || 0;
  const ks = ctrBlocks(exp, j0, Math.max(nBlocks, 1));
  const pt = new Uint8Array(ct.length);
  for (let i = 0; i < ct.length; i++) pt[i] = ct[i] ^ ks[i];
  return pt;
}

/** FIPS-197 Appendix C.1 self-test (runs once at import). */
function selfTest() {
  const key = Uint8Array.from([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]);
  const pt = Uint8Array.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
  const expect = '69c4e0d86a7b0430d8cdb78070b4c55a';
  const exp = expandKey(key);
  const ct = encryptBlock(exp, pt);
  let hex = '';
  for (const b of ct) hex += b.toString(16).padStart(2, '0');
  if (hex !== expect) {
    throw new Error('AES self-test failed: ' + hex);
  }
  const rt = decryptBlock(exp, ct);
  for (let i = 0; i < 16; i++) {
    if (rt[i] !== pt[i]) throw new Error('AES self-test decrypt failed');
  }
}
selfTest();
