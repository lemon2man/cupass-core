/**
 * AES-ECB via WebCrypto AES-CBC (zero IV).
 *
 * WebCrypto exposes no "AES-ECB" algorithm name. Because CBC with a zero IV
 * degenerates to the raw block cipher for a single block, ECB is reproduced
 * block-by-block. This is a strict behavioural equivalent, verified against
 * OpenSSL aes-128-ecb / aes-192-ecb / aes-256-ecb.
 *
 * Pure-JS padding (PKCS#7) is applied here so the ciphertext layout matches
 * the conventional ECB-with-padding output.
 */

const BS = 16;
const ZERO_IV = new Uint8Array(BS);
const FULL_PAD = new Uint8Array(BS);
for (let i = 0; i < BS; i++) FULL_PAD[i] = BS;

export function pkcs7Pad(bytes) {
  const padLen = BS - (bytes.length % BS);
  const out = new Uint8Array(bytes.length + padLen);
  out.set(bytes);
  out.fill(padLen, bytes.length);
  return out;
}

export function pkcs7Unpad(bytes) {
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

async function importAesKey(keyBytes) {
  if (![16, 24, 32].includes(keyBytes.length)) {
    throw new Error('AES key must be 16, 24 or 32 bytes');
  }
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false,
                                 ['encrypt', 'decrypt']);
}

/** Encrypt one 16-byte block: returns E(block). */
async function encryptBlock(key, block) {
  const enc = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-CBC', iv: ZERO_IV }, key, block));
  return enc.subarray(0, BS);
}

/** Decrypt one 16-byte ciphertext block: returns D(block). */
async function decryptBlock(key, cBlock) {
  // Companion plaintext whose CBC output is a full 0x10 padding block.
  const companion = new Uint8Array(BS);
  for (let i = 0; i < BS; i++) companion[i] = cBlock[i] ^ BS;
  const companionCt = await encryptBlock(key, companion);

  const pair = new Uint8Array(BS * 2);
  pair.set(cBlock, 0);
  pair.set(companionCt, BS);

  // CBC: P1 = D(C1); P2 = D(companionCt) ^ C1 = companion ^ C1 = 0x10*16.
  // WebCrypto strips the trailing full padding block, leaving exactly P1.
  const dec = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-CBC', iv: ZERO_IV }, key, pair));
  if (dec.length !== BS) throw new Error('ECB block decode failed');
  return dec;
}

export async function aesEcbEncrypt(keyBytes, dataBytes) {
  const key = await importAesKey(keyBytes);
  const padded = pkcs7Pad(dataBytes);
  const out = new Uint8Array(padded.length);
  for (let off = 0; off < padded.length; off += BS) {
    out.set(await encryptBlock(key, padded.subarray(off, off + BS)), off);
  }
  return out;
}

export async function aesEcbDecrypt(keyBytes, cipherBytes) {
  if (cipherBytes.length === 0 || cipherBytes.length % BS !== 0) {
    throw new Error('Ciphertext length must be a multiple of 16 bytes');
  }
  const key = await importAesKey(keyBytes);
  const out = new Uint8Array(cipherBytes.length);
  for (let off = 0; off < cipherBytes.length; off += BS) {
    out.set(await decryptBlock(key, cipherBytes.subarray(off, off + BS)), off);
  }
  return pkcs7Unpad(out);
}
