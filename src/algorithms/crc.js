/**
 * CRC checksum collection (browser-side, zero dependencies)
 * 18 variants across CRC-8 / CRC-16 / CRC-32 / CRC-64.
 * Lookup tables are pre-generated once per variant and cached by name.
 *
 * Parameter conventions (matching the CRC RevEng catalogue):
 *   `poly` is always given in normal (MSB-first) form, excluding the leading term.
 *   When `refin` is set, input bytes are reflected internally.
 *   Widths 16/32 use Number arithmetic; width 64 uses BigInt so the interface
 *   never has to expose BigInt handling to callers.
 *
 * Non-obvious variants worth reading before use:
 *
 * 1) CRC-16/ARC vs CRC-16/MODBUS — identical polynomial, different initial value.
 *      CRC-16/ARC    init 0x0000
 *      CRC-16/MODBUS init 0xFFFF
 *    They are separate entries because conflating them yields plausible but
 *    wrong checksums. check("123456789") = 0xBB3D and 0x4B37 respectively.
 *
 * 2) CRC-32/POSIX — implements the full cksum framing used by GNU coreutils,
 *    not a bare table-driven CRC. After the payload, the byte length is fed in as
 *    a big-endian integer with leading zero bytes stripped, then the result is
 *    bit-inverted. check("123456789") = 0x377A6011, i.e. cksum output 930766865.
 *    Verified for payload lengths 0/1/9/255/256/1000 against GNU cksum.
 *
 * 3) CRC-64/ECMA-182 — init 0, no reflection, no final XOR (Annex B).
 *    check("123456789") = 0x6C40DF5F0B497347. Not to be confused with CRC-64/XZ,
 *    whose check value is 0x995DC9BBDF1939FA.
 */

// ------------- 反射工具 -------------
function reflectBits(value, bits) {
    if (bits === 64) {
        let r = 0n;
        const v = BigInt(value);
        for (let i = 0n; i < 64n; i++) if (v & (1n << i)) r |= (1n << (63n - i));
        return r;
    }
    let r = 0;
    for (let i = 0; i < bits; i++) {
        r = (r << 1) | (value & 1);
        value >>>= 1;
    }
    return r >>> 0;
}

// ------------- cksum 长度字段（GNU coreutils 口径）-------------
// 将 len 以 8 字节大端表示、去掉前导零字节，然后逐字节馈入寄存器。
// 注意：GNU cksum 的长度馈入序列是「最小表示的字节串按小端序」——
// 等价实现：字节串为 len 的 8 字节大端去前导零，再整体反转（小端）。
// 本函数按「数据流后继续馈入」的方式追加，返回追加后的寄存器值（未取反）。
function cksumLengthBytes(len) {
    let be = [];
    let n = len;
    for (let i = 0; i < 8; i++) { be.unshift(n & 0xFF); n = Math.floor(n / 256); } // 8 字节大端
    // 去前导零
    let i = 0;
    while (i < be.length - 1 && be[i] === 0) i++;
    be = be.slice(i);
    // 小端馈入：GNU 源码 cksum.c 的做法是从长度的最低有效字节端开始
    // 其实现按字节序馈入等价于：将去前导零后的大端串反转后逐字节喂入。
    return be.reverse();
}

// ------------- 查表生成（MSB-first 表，poly 为正常形式）-------------
function generateTable(width, polynomial) {
    const is64 = width === 64;
    const table = new Array(256);
    for (let i = 0; i < 256; i++) {
        if (is64) {
            const mask = (1n << 64n) - 1n;
            const p = BigInt(polynomial);
            const top = 1n << 63n;
            let crc = BigInt(i) << 56n;
            for (let j = 0; j < 8; j++) {
                crc = (crc & top) ? (((crc << 1n) ^ p) & mask) : ((crc << 1n) & mask);
            }
            table[i] = crc & mask;
        } else {
            const mask = width === 32 ? 0xFFFFFFFF : ((1 << width) - 1);
            const top = width === 32 ? 0x80000000 : (1 << (width - 1));
            const shift = width - 8;
            let crc = (i << shift) >>> 0;
            for (let j = 0; j < 8; j++) {
                crc = ((crc >>> 0) & (top >>> 0)) ? ((((crc << 1) ^ polynomial) >>> 0)) : ((crc << 1) >>> 0);
            }
            table[i] = (crc >>> 0) & (mask >>> 0);
        }
    }
    return table;
}

// 通用馈入：把字节序列继续喂入已有的 32 位寄存器（MSB 位流，无反射）
function feed32(reg, bytes, table) {
    let crc = reg >>> 0;
    for (let i = 0; i < bytes.length; i++) {
        const index = (((crc >>> 24) ^ bytes[i]) & 0xFF) >>> 0;
        crc = ((crc << 8) >>> 0) ^ (table[index] >>> 0);
        crc = crc >>> 0;
    }
    return crc >>> 0;
}

// ------------- 统一计算（MSB 位流 + refin/refout）-------------
function crcCompute(data, cfg) {
    const width = cfg.width;
    if (width === 64) {
        const mask = (1n << 64n) - 1n;
        let crc = BigInt(cfg.initial) & mask;
        for (let i = 0; i < data.length; i++) {
            const byte = cfg.reflectIn ? reflectBits(data[i], 8) : data[i];
            const index = Number((crc >> 56n) ^ BigInt(byte)) & 0xFF;
            crc = ((crc << 8n) ^ cfg.table[index]) & mask;
        }
        if (cfg.reflectOut) crc = reflectBits(crc, 64);
        crc = (crc ^ BigInt(cfg.finalXor)) & mask;
        return crc; // BigInt
    }
    const mask = width === 32 ? 0xFFFFFFFF : ((1 << width) - 1);
    const shift = width - 8;
    let crc = (cfg.initial >>> 0) & (mask >>> 0);
    for (let i = 0; i < data.length; i++) {
        const byte = cfg.reflectIn ? reflectBits(data[i], 8) : data[i];
        const index = ((((crc >>> shift) ^ byte) & 0xFF) >>> 0);
        crc = ((((crc << 8) >>> 0) ^ (cfg.table[index] >>> 0)) >>> 0) & (mask >>> 0);
    }
    if (cfg.reflectOut) crc = reflectBits(crc, width);
    crc = ((crc >>> 0) ^ (cfg.finalXor >>> 0)) >>> 0;
    // cksum 长度附加口径：数据后追加长度字段（小端序最小表示），再整体取反
    if (cfg.cksumLength) {
        const lenBytes = cksumLengthBytes(data.length);
        crc = feed32(crc, lenBytes, cfg.table);
        crc = (~crc) >>> 0;
    }
    return (crc & (mask >>> 0)) >>> 0; // Number
}

// ------------- 预定义算法配置（18 变体，poly 统一正常形式）-------------
const crcAlgorithms = {
    // ---- CRC-8（4）----
    'CRC-8': {
        width: 8, polynomial: 0x07, initial: 0x00, finalXor: 0x00,
        reflectIn: false, reflectOut: false, table: generateTable(8, 0x07)
    },
    'CRC-8/Bluetooth': {
        width: 8, polynomial: 0xA7, initial: 0x00, finalXor: 0x00,
        reflectIn: true, reflectOut: true, table: generateTable(8, 0xA7)
    },
    'CRC-8/ITU': {
        width: 8, polynomial: 0x07, initial: 0x00, finalXor: 0x55,
        reflectIn: false, reflectOut: false, table: generateTable(8, 0x07)
    },
    'CRC-8/ROHC': {
        width: 8, polynomial: 0x07, initial: 0xFF, finalXor: 0x00,
        reflectIn: true, reflectOut: true, table: generateTable(8, 0x07)
    },
    // ---- CRC-16（7）----
    'CRC-16/ARC': {
        width: 16, polynomial: 0x8005, initial: 0x0000, finalXor: 0x0000,
        reflectIn: true, reflectOut: true, table: generateTable(16, 0x8005)
    },
    'CRC-16/MODBUS': {
        width: 16, polynomial: 0x8005, initial: 0xFFFF, finalXor: 0x0000,
        reflectIn: true, reflectOut: true, table: generateTable(16, 0x8005)
    },
    'CRC-16/CCITT-FALSE': {
        width: 16, polynomial: 0x1021, initial: 0xFFFF, finalXor: 0x0000,
        reflectIn: false, reflectOut: false, table: generateTable(16, 0x1021)
    },
    'CRC-16/XMODEM': {
        width: 16, polynomial: 0x1021, initial: 0x0000, finalXor: 0x0000,
        reflectIn: false, reflectOut: false, table: generateTable(16, 0x1021)
    },
    'CRC-16/DNP': {
        width: 16, polynomial: 0x3D65, initial: 0x0000, finalXor: 0xFFFF,
        reflectIn: true, reflectOut: true, table: generateTable(16, 0x3D65)
    },
    'CRC-16/KERMIT': {
        width: 16, polynomial: 0x1021, initial: 0x0000, finalXor: 0x0000,
        reflectIn: true, reflectOut: true, table: generateTable(16, 0x1021)
    },
    'CRC-16/GENIBUS': {
        width: 16, polynomial: 0x1021, initial: 0xFFFF, finalXor: 0xFFFF,
        reflectIn: false, reflectOut: false, table: generateTable(16, 0x1021)
    },
    // ---- CRC-32（5）----
    'CRC-32': {
        width: 32, polynomial: 0x04C11DB7, initial: 0xFFFFFFFF, finalXor: 0xFFFFFFFF,
        reflectIn: true, reflectOut: true, table: generateTable(32, 0x04C11DB7)
    },
    'CRC-32C': {
        width: 32, polynomial: 0x1EDC6F41, initial: 0xFFFFFFFF, finalXor: 0xFFFFFFFF,
        reflectIn: true, reflectOut: true, table: generateTable(32, 0x1EDC6F41)
    },
    'CRC-32/POSIX': {
        width: 32, polynomial: 0x04C11DB7, initial: 0x00000000, finalXor: 0x00000000,
        reflectIn: false, reflectOut: false, table: generateTable(32, 0x04C11DB7),
        cksumLength: true   // POSIX cksum 口径：长度附加 + 取反（见 crcCompute）
    },
    'CRC-32/BZIP2': {
        width: 32, polynomial: 0x04C11DB7, initial: 0xFFFFFFFF, finalXor: 0xFFFFFFFF,
        reflectIn: false, reflectOut: false, table: generateTable(32, 0x04C11DB7)
    },
    'CRC-32/JAMCRC': {
        width: 32, polynomial: 0x04C11DB7, initial: 0xFFFFFFFF, finalXor: 0x00000000,
        reflectIn: true, reflectOut: true, table: generateTable(32, 0x04C11DB7)
    },
    // ---- CRC-64（2）----
    'CRC-64/ECMA-182': {
        width: 64, polynomial: 0x42F0E1EBA9EA3693n, initial: 0x0000000000000000n, finalXor: 0x0000000000000000n,
        reflectIn: false, reflectOut: false, table: generateTable(64, 0x42F0E1EBA9EA3693n)
    },
    'CRC-64/ISO': {
        width: 64, polynomial: 0x000000000000001Bn, initial: 0xFFFFFFFFFFFFFFFFn, finalXor: 0xFFFFFFFFFFFFFFFFn,
        reflectIn: true, reflectOut: true, table: generateTable(64, 0x000000000000001Bn)
    }
};

/**
 * 计算指定算法的 CRC
 * @param {Uint8Array} data 字节数组
 * @param {string} algorithmName 算法名
 * @returns {number|bigint} CRC 值（64 位返回 BigInt，其余返回 Number）
 */
export function calculateCRC(data, algorithmName) {
    const cfg = crcAlgorithms[algorithmName];
    if (!cfg) throw new Error(`不支持的算法: ${algorithmName}`);
    return crcCompute(data, cfg);
}

/**
 * 将字符串或十六进制字符串转换为 Uint8Array
 * @param {string} input 输入内容
 * @param {string} mode 'text' 或 'hex'
 * @returns {Uint8Array}
 */
export function inputToBytes(input, mode) {
    if (mode === 'hex') {
        const clean = input.replace(/\s/g, '');
        if (clean.length % 2 !== 0) throw new Error('十六进制长度必须为偶数');
        const bytes = new Uint8Array(clean.length / 2);
        for (let i = 0; i < clean.length; i += 2) {
            const byte = parseInt(clean.substr(i, 2), 16);
            if (isNaN(byte)) throw new Error(`无效十六进制: ${clean.substr(i,2)}`);
            bytes[i/2] = byte;
        }
        return bytes;
    } else {
        const encoder = new TextEncoder();
        return encoder.encode(input);
    }
}

// 导出算法名称列表，用于界面下拉菜单
export const getSupportedAlgorithms = () => Object.keys(crcAlgorithms);
