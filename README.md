
# cupass-core

> Browser-side data modules and algorithm building blocks from [cupass.com](https://www.cupass.com) — smart card, EMV, cryptography and checksum utilities.

## Why

CUPASS is a security-industry toolbox. Every tool on the site runs **entirely in the browser** — no data ever leaves your machine. This repository publishes the core building blocks we use in production so developers, testers and automation agents can reuse them directly.

All modules are plain ES modules with **zero dependencies**. If it works here, it works in a browser, in Node, and inside an MCP server.

## Modules

### Data (`src/data`)

| File | Contents |
|---|---|
| `emv-tags.js` | EMV tag dictionary — tag, name, description (35 tags) |
| `aid-list.js` | Application Identifier (AID) database: Visa / MasterCard / UnionPay / T-Union / national eID, USIM, GP ISD, PKI (19 entries) |

### Algorithms (`src/algorithms`)

| File | Purpose |
|---|---|
| `crc.js` | 18 CRC variants (CRC-8/16/32/64), incl. CRC-16/MODBUS, CRC-32/POSIX (GNU cksum semantics), CRC-64/ECMA-182 |
| `hash.js` | MD5, SHA-1/224/256/384/512, SHA-512/224, SHA3-224, SM3 |
| `sm4.js` | SM4 block cipher, CBC mode (GB/T 32907-2016) |
| `aes-js.js` | Pure-JS AES 128/192/256 — ECB, CBC, GCM (needed because WebCrypto rejects 192-bit keys) |
| `aes-ecb.js` | AES-ECB via WebCrypto AES-CBC with a zero IV (block-by-block) |
| `aes.js` | Legacy WebCrypto AES-256-CBC wrapper (kept for compatibility) |
| `asn1.js` | ASN.1 DER parsing / TLV walk |
| `luhn.js` | Luhn checksum (PAN validation) |
| `base64.js` | Base64 encode/decode |

## Usage

```js
// Node (>= 14) or any bundler — ES module
import { emvTags } from "./src/data/emv-tags.js";
import { aidDatabase } from "./src/data/aid-list.js";

const aid = aidDatabase.find(a => a.aid === "A0000000041010");
// → { aid: "A0000000041010", name: "MasterCard 贷记", provider: "MasterCard" }
```

```js
// Algorithms: pass bytes, not strings
import { calculateCRC, inputToBytes } from "./src/algorithms/crc.js";

const bytes = inputToBytes("123456789", "text");
calculateCRC(bytes, "CRC-16/MODBUS"); // → 0x4B37
```

In a browser page just serve `/src` as static files and import as usual — that is exactly how cupass.com loads them.

## Verified test vectors

Every value below was reproduced against an independent implementation, not copied from the module's own comments. Input is `"123456789"` unless stated otherwise.

| Algorithm | Expected | Reference |
|---|---|---|
| CRC-16/ARC | `0xBB3D` | RevEng catalogue |
| CRC-16/MODBUS | `0x4B37` | RevEng catalogue |
| CRC-16/CCITT-FALSE | `0x29B1` | RevEng catalogue |
| CRC-32 | `0xCBF43926` | zlib `crc32` |
| CRC-32/POSIX | `0x377A6011` | GNU coreutils `cksum` = 930766865 |
| CRC-64/ECMA-182 | `0x6C40DF5F0B497347` | RevEng catalogue |
| MD5("abc") | `900150983cd24fb0d6963f7d28e17f72` | RFC 1321 |
| SHA-256("abc") | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` | FIPS 180-4 |
| SM3("abc") | `66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0` | GB/T 32905-2016 |
| SM4-CBC (GB/T 32907 vector) | first block `681edf34d206965e86b3e94f536e4246` | GB/T 32907-2016 |
| AES-128 (FIPS-197 vector) | `69c4e0d86a7b0430d8cdb78070b4c55a` | FIPS 197 |

Notes on two non-obvious variants:

- **CRC-16/MODBUS vs CRC-16/ARC** — same polynomial (`0x8005` reflected), different initial value (`0xFFFF` vs `0x0000`). They are kept as separate variants because mixing them up produces plausible-looking but wrong checksums.
- **CRC-32/POSIX** — implements the full `cksum` framing: after the payload, the byte length is fed in as a big-endian integer with leading zero bytes stripped, then the result is bit-inverted.

## Design rules

1. **Zero dependencies** — one file, one concern, plain ES module exports.
2. **All computation stays local** — these modules never make network calls. The "browser-local" property is part of the API contract, not an implementation detail.
3. **Data and code live in the same repository** so the dictionary pages (e.g. the EMV tag reference on cupass.com) are generated from the exact same source files, eliminating drift.

## Source of truth

The files under `src/algorithms` and `src/data` are mirrored from the production assets served by www.cupass.com (`static/js/algorithms` and `static/js/data`). The mirror is refreshed whenever a site deploy touches those files.

Files that exist only in this repository and have no production counterpart are marked here so the difference is explicit:

- `src/algorithms/aes.js` — legacy wrapper, superseded on the site by `aes-ecb.js` + `aes-js.js`
- `src/algorithms/asn1.js` — DER parsing reference; the site inlines equivalent logic in its ASN.1 tool page

## License

MIT — see [LICENSE](LICENSE). Data dictionaries are factual reference data (tag names, AID values) compiled from public EMV/ISO/GlobalPlatform/UnionPay documentation.

> AI生成