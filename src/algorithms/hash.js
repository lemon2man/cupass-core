/**
 * Hash 摘要算法集合
 * 支持 MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA3-224, SM3
 * SHA-1/256/384/512 走原生 Web Crypto；MD5/SM3/SHA-224/SHA-512-224/SHA3-224 为纯 JS 实现
 */

// ------------------- MD5 实现 (公共域) -------------------
const MD5 = (function() {
    function md5cycle(x, k) {
        var a = x[0], b = x[1], c = x[2], d = x[3];
        a = ff(a, b, c, d, k[0], 7, -680876936);
        d = ff(d, a, b, c, k[1], 12, -389564586);
        c = ff(c, d, a, b, k[2], 17, 606105819);
        b = ff(b, c, d, a, k[3], 22, -1044525330);
        a = ff(a, b, c, d, k[4], 7, -176418897);
        d = ff(d, a, b, c, k[5], 12, 1200080426);
        c = ff(c, d, a, b, k[6], 17, -1473231341);
        b = ff(b, c, d, a, k[7], 22, -45705983);
        a = ff(a, b, c, d, k[8], 7, 1770035416);
        d = ff(d, a, b, c, k[9], 12, -1958414417);
        c = ff(c, d, a, b, k[10], 17, -42063);
        b = ff(b, c, d, a, k[11], 22, -1990404162);
        a = ff(a, b, c, d, k[12], 7, 1804603682);
        d = ff(d, a, b, c, k[13], 12, -40341101);
        c = ff(c, d, a, b, k[14], 17, -1502002290);
        b = ff(b, c, d, a, k[15], 22, 1236535329);
        a = gg(a, b, c, d, k[1], 5, -165796510);
        d = gg(d, a, b, c, k[6], 9, -1069501632);
        c = gg(c, d, a, b, k[11], 14, 643717713);
        b = gg(b, c, d, a, k[0], 20, -373897302);
        a = gg(a, b, c, d, k[5], 5, -701558691);
        d = gg(d, a, b, c, k[10], 9, 38016083);
        c = gg(c, d, a, b, k[15], 14, -660478335);
        b = gg(b, c, d, a, k[4], 20, -405537848);
        a = gg(a, b, c, d, k[9], 5, 568446438);
        d = gg(d, a, b, c, k[14], 9, -1019803690);
        c = gg(c, d, a, b, k[3], 14, -187363961);
        b = gg(b, c, d, a, k[8], 20, 1163531501);
        a = gg(a, b, c, d, k[13], 5, -1444681467);
        d = gg(d, a, b, c, k[2], 9, -51403784);
        c = gg(c, d, a, b, k[7], 14, 1735328473);
        b = gg(b, c, d, a, k[12], 20, -1926607734);
        a = hh(a, b, c, d, k[5], 4, -378558);
        d = hh(d, a, b, c, k[8], 11, -2022574463);
        c = hh(c, d, a, b, k[11], 16, 1839030562);
        b = hh(b, c, d, a, k[14], 23, -35309556);
        a = hh(a, b, c, d, k[1], 4, -1530992060);
        d = hh(d, a, b, c, k[4], 11, 1272893353);
        c = hh(c, d, a, b, k[7], 16, -155497632);
        b = hh(b, c, d, a, k[10], 23, -1094730640);
        a = hh(a, b, c, d, k[13], 4, 681279174);
        d = hh(d, a, b, c, k[0], 11, -358537222);
        c = hh(c, d, a, b, k[3], 16, -722521979);
        b = hh(b, c, d, a, k[6], 23, 76029189);
        a = hh(a, b, c, d, k[9], 4, -640364487);
        d = hh(d, a, b, c, k[12], 11, -421815835);
        c = hh(c, d, a, b, k[15], 16, 530742520);
        b = hh(b, c, d, a, k[2], 23, -995338651);
        a = ii(a, b, c, d, k[0], 6, -198630844);
        d = ii(d, a, b, c, k[7], 10, 1126891415);
        c = ii(c, d, a, b, k[14], 15, -1416354905);
        b = ii(b, c, d, a, k[5], 21, -57434055);
        a = ii(a, b, c, d, k[12], 6, 1700485571);
        d = ii(d, a, b, c, k[3], 10, -1894986606);
        c = ii(c, d, a, b, k[10], 15, -1051523);
        b = ii(b, c, d, a, k[1], 21, -2054922799);
        a = ii(a, b, c, d, k[8], 6, 1873313359);
        d = ii(d, a, b, c, k[15], 10, -30611744);
        c = ii(c, d, a, b, k[6], 15, -1560198380);
        b = ii(b, c, d, a, k[13], 21, 1309151649);
        a = ii(a, b, c, d, k[4], 6, -145523070);
        d = ii(d, a, b, c, k[11], 10, -1120210379);
        c = ii(c, d, a, b, k[2], 15, 718787259);
        b = ii(b, c, d, a, k[9], 21, -343485551);
        x[0] = add32(a, x[0]);
        x[1] = add32(b, x[1]);
        x[2] = add32(c, x[2]);
        x[3] = add32(d, x[3]);
    }
    function cmn(q, a, b, x, s, t) {
        a = add32(add32(a, q), add32(x, t));
        return add32((a << s) | (a >>> (32 - s)), b);
    }
    function ff(a, b, c, d, x, s, t) { return cmn((b & c) | ((~b) & d), a, b, x, s, t); }
    function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & (~d)), a, b, x, s, t); }
    function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
    function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | (~d)), a, b, x, s, t); }
    function add32(a, b) {
        return (a + b) & 0xFFFFFFFF;
    }
    function md5(s) {
        var n = s.length, state = [1732584193, -271733879, -1732584194, 271733878], i;
        for (i = 64; i <= s.length; i += 64) {
            md5cycle(state, md5blk(s.substring(i-64, i)));
        }
        s = s.substring(i-64);
        var tail = [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
        for (i = 0; i < s.length; i++)
            tail[i>>2] |= s.charCodeAt(i) << ((i%4) << 3);
        tail[i>>2] |= 0x80 << ((i%4) << 3);
        if (i > 55) {
            md5cycle(state, tail);
            for (i = 0; i < 16; i++) tail[i] = 0;
        }
        tail[14] = n * 8;
        md5cycle(state, tail);
        return state;
    }
    function md5blk(s) {
        var md5blks = [], i;
        for (i = 0; i < 64; i += 4) {
            md5blks[i>>2] = s.charCodeAt(i) + (s.charCodeAt(i+1) << 8) + (s.charCodeAt(i+2) << 16) + (s.charCodeAt(i+3) << 24);
        }
        return md5blks;
    }
    function hex(x) {
        var hexchars = '0123456789abcdef', res = '';
        for (var i = 0; i < x.length; i++) {
            var val = x[i];
            for (var j = 0; j < 4; j++) {
                res += hexchars.charAt((val >> (j*8+4)) & 0x0F) + hexchars.charAt((val >> (j*8)) & 0x0F);
            }
        }
        return res;
    }
    // 统一按 UTF-8 字节计算（原实现直接用 charCodeAt，遇到中文等非 ASCII 会算错）
    const __md5Enc = new TextEncoder();
    return function(str) {
        const bytes = __md5Enc.encode(str);
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
        return hex(md5(s));
    };
})();

// ------------------- SM3 实现（国密摘要算法 GM/T 0004-2012） -------------------
// 实现原样移植自生产环境 en/tools/hash-digest.html，已用标准向量验证
// ── SM3 (GM/T 0004-2012) ──
const SM3 = (() => {
    function sm3(data) {
        const IV = new Uint32Array([0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]);
        // 按输入长度动态分配（padding 后总长为 64 的整数倍），避免长文本越界
        const total = Math.ceil((data.length + 9) / 64) * 64;
        const msg = new Uint8Array(total);
        msg.set(data);
        const bitLen = data.length * 8;
        msg[data.length] = 0x80;
        let pad = data.length + 1;
        while ((pad & 63) !== 56) msg[pad++] = 0;
        const dv = new DataView(msg.buffer);
        dv.setUint32(pad, Math.floor(bitLen / 0x100000000), false);
        dv.setUint32(pad + 4, bitLen >>> 0, false);
        pad += 8;

        let V = new Uint32Array(IV);
        for (let o = 0; o < pad; o += 64) {
            const W = new Uint32Array(68), W1 = new Uint32Array(64);
            for (let i = 0; i < 16; i++) W[i] = new DataView(msg.buffer).getUint32(o + i * 4, false);
            for (let i = 16; i < 68; i++) {
                W[i] = P1(W[i-16] ^ W[i-9] ^ (rotl(W[i-3], 15))) ^ (rotl(W[i-13], 7)) ^ W[i-6];
            }
            for (let i = 0; i < 64; i++) W1[i] = W[i] ^ W[i+4];

            let A = V[0], B = V[1], C = V[2], D = V[3], E = V[4], F = V[5], G = V[6], H = V[7];
            for (let i = 0; i < 64; i++) {
                const SS1 = rotl((rotl(A, 12) + E + rotl(T(i), i & 31)) >>> 0, 7);
                const SS2 = SS1 ^ rotl(A, 12);
                const TT1 = (i < 16 ? (A ^ B ^ C) + D : ((A & B) | (A & C) | (B & C)) + D) + SS2 + W1[i];
                const TT2 = (i < 16 ? (E ^ F ^ G) + H : ((E & F) | (~E & G)) + H) + SS1 + W[i];
                D = C; C = rotl(B, 9); B = A; A = TT1 >>> 0;
                H = G; G = rotl(F, 19); F = E; E = P0(TT2) >>> 0;
            }
            V[0] ^= A; V[1] ^= B; V[2] ^= C; V[3] ^= D;
            V[4] ^= E; V[5] ^= F; V[6] ^= G; V[7] ^= H;
        }
        let hex = '';
        for (let i = 0; i < 8; i++) hex += V[i].toString(16).padStart(8, '0');
        return hex;
    }
    function rotl(x, n) { return (x << n) | (x >>> (32 - n)); }
    function T(j) { return j < 16 ? 0x79CC4519 : 0x7A879D8A; }
    function P0(x) { return x ^ rotl(x, 9) ^ rotl(x, 17); }
    function P1(x) { return x ^ rotl(x, 15) ^ rotl(x, 23); }
    return sm3;
})();

const __sm3_str = (function() {
    const encoder = new TextEncoder();
    return function(str) { return SM3(encoder.encode(str)); };
})();

// ------------------- SHA-224 (FIPS 180-4) -------------------
const SHA224 = (function() {
    const IV = [0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4];
    const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    return function sha224(data) {
        // 动态分配：padding 后总长为 64 的整数倍
        const total = Math.ceil((data.length + 9) / 64) * 64;
        const msg = new Uint8Array(total);
        msg.set(data);
        const bitLen = data.length * 8;
        msg[data.length] = 0x80;
        let pad = data.length + 1;
        while ((pad & 63) !== 56) msg[pad++] = 0;
        const dv = new DataView(msg.buffer);
        dv.setUint32(pad, Math.floor(bitLen / 0x100000000), false);
        dv.setUint32(pad + 4, bitLen >>> 0, false);
        pad += 8;
        let a = IV[0], b = IV[1], c = IV[2], d = IV[3], e = IV[4], f = IV[5], g = IV[6], h = IV[7];
        for (let o = 0; o < pad; o += 64) {
            const W = new Uint32Array(64);
            for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4, false);
            for (let i = 16; i < 64; i++) {
                const s0 = rotr(W[i-15], 7) ^ rotr(W[i-15], 18) ^ (W[i-15] >>> 3);
                W[i] = (W[i-16] + s0 + W[i-7] + (rotr(W[i-2], 17) ^ rotr(W[i-2], 19) ^ (W[i-2] >>> 10))) >>> 0;
            }
            let A = a, B = b, C = c, D = d, E = e, F = f, G = g, H = h;
            for (let i = 0; i < 64; i++) {
                const S1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
                const ch = (E & F) ^ (~E & G);
                const t1 = (H + S1 + ch + K[i] + W[i]) >>> 0;
                const S0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
                const mj = (A & B) ^ (A & C) ^ (B & C);
                const t2 = (S0 + mj) >>> 0;
                H = G; G = F; F = E; E = (D + t1) >>> 0; D = C; C = B; B = A; A = (t1 + t2) >>> 0;
            }
            a = (a + A) >>> 0; b = (b + B) >>> 0; c = (c + C) >>> 0; d = (d + D) >>> 0;
            e = (e + E) >>> 0; f = (f + F) >>> 0; g = (g + G) >>> 0; h = (h + H) >>> 0;
        }
        return [a, b, c, d, e, f, g].map(x => x.toString(16).padStart(8, '0')).join('');
    };
})();


// ------------------- SHA-512/224 (FIPS 180-4) -------------------
// 实现原样移植自生产环境 en/tools/hash-digest.html（已验证）
// ── SHA-512/224 (FIPS 180-4) ──
const SHA512_224 = (() => {
    const M = (1n<<64n)-1n;
    // IV derived per FIPS 180-4 §5.3.6 from SHA-512(b"SHA-512/224")
    const IV = [0x8c3d37c819544da2n,0x73e1996689dcd4d6n,0x1dfab7ae32ff9c82n,0x679dd514582f9fcfn,0x0f6d2b697bd44da8n,0x77e36f7304c48942n,0x3f9d85a86a1d36c8n,0x1112e6ad91d692a1n];
    const K = [0x428a2f98d728ae22n,0x7137449123ef65cdn,0xb5c0fbcfec4d3b2fn,0xe9b5dba58189dbbcn,0x3956c25bf348b538n,0x59f111f1b605d019n,0x923f82a4af194f9bn,0xab1c5ed5da6d8118n,0xd807aa98a3030242n,0x12835b0145706fben,0x243185be4ee4b28cn,0x550c7dc3d5ffb4e2n,0x72be5d74f27b896fn,0x80deb1fe3b1696b1n,0x9bdc06a725c71235n,0xc19bf174cf692694n,0xe49b69c19ef14ad2n,0xefbe4786384f25e3n,0x0fc19dc68b8cd5b5n,0x240ca1cc77ac9c65n,0x2de92c6f592b0275n,0x4a7484aa6ea6e483n,0x5cb0a9dcbd41fbd4n,0x76f988da831153b5n,0x983e5152ee66dfabn,0xa831c66d2db43210n,0xb00327c898fb213fn,0xbf597fc7beef0ee4n,0xc6e00bf33da88fc2n,0xd5a79147930aa725n,0x06ca6351e003826fn,0x142929670a0e6e70n,0x27b70a8546d22ffcn,0x2e1b21385c26c926n,0x4d2c6dfc5ac42aedn,0x53380d139d95b3dfn,0x650a73548baf63den,0x766a0abb3c77b2a8n,0x81c2c92e47edaee6n,0x92722c851482353bn,0xa2bfe8a14cf10364n,0xa81a664bbc423001n,0xc24b8b70d0f89791n,0xc76c51a30654be30n,0xd192e819d6ef5218n,0xd69906245565a910n,0xf40e35855771202an,0x106aa07032bbd1b8n,0x19a4c116b8d2d0c8n,0x1e376c085141ab53n,0x2748774cdf8eeb99n,0x34b0bcb5e19b48a8n,0x391c0cb3c5c95a63n,0x4ed8aa4ae3418acbn,0x5b9cca4f7763e373n,0x682e6ff3d6b2b8a3n,0x748f82ee5defb2fcn,0x78a5636f43172f60n,0x84c87814a1f0ab72n,0x8cc702081a6439ecn,0x90befffa23631e28n,0xa4506cebde82bde9n,0xbef9a3f7b2c67915n,0xc67178f2e372532bn,0xca273eceea26619cn,0xd186b8c721c0c207n,0xeada7dd6cde0eb1en,0xf57d4f7fee6ed178n,0x06f067aa72176fban,0x0a637dc5a2c898a6n,0x113f9804bef90daen,0x1b710b35131c471bn,0x28db77f523047d84n,0x32caab7b40c72493n,0x3c9ebe0a15c9bebcn,0x431d67c49c100d4cn,0x4cc5d4becb3e42b6n,0x597f299cfc657e2an,0x5fcb6fab3ad6faecn,0x6c44198c4a475817n];
    function rotr(x,n){return ((x>>BigInt(n))|(x<<BigInt(64-n)))&M;}
    function sha512_224(data){
        // 动态分配：padding 后总长为 128 的整数倍
        const total = Math.ceil((data.length + 17) / 128) * 128;
        const msg=new Uint8Array(total);
        msg.set(data);
        const bitLen=BigInt(data.length)*8n;
        msg[data.length]=0x80;
        let pad=data.length+1;
        while((pad&127)!==112)msg[pad++]=0;
        const dv=new DataView(msg.buffer);
        dv.setBigUint64(pad+8,bitLen,false);
        pad+=16;
        let[a,b,c,d,e,f,g,h]=IV;
        for(let o=0;o<pad;o+=128){
            const W=new Array(80);
            for(let i=0;i<16;i++)W[i]=dv.getBigUint64(o+i*8,false);
            for(let i=16;i<80;i++){const s0=rotr(W[i-15],1)^rotr(W[i-15],8)^(W[i-15]>>7n);const s1=rotr(W[i-2],19)^rotr(W[i-2],61)^(W[i-2]>>6n);W[i]=(W[i-16]+s0+W[i-7]+s1)&M;}
            let[A,B,C,D,E,F,G,H]=[a,b,c,d,e,f,g,h];
            for(let i=0;i<80;i++){
                const S1=rotr(E,14)^rotr(E,18)^rotr(E,41);
                const ch=(E&F)^(~E&G);
                const t1=(H+S1+ch+K[i]+W[i])&M;
                const S0=rotr(A,28)^rotr(A,34)^rotr(A,39);
                const mj=(A&B)^(A&C)^(B&C);
                const t2=(S0+mj)&M;
                H=G;G=F;F=E;E=(D+t1)&M;D=C;C=B;B=A;A=(t1+t2)&M;
            }
            a=(a+A)&M;b=(b+B)&M;c=(c+C)&M;d=(d+D)&M;e=(e+E)&M;f=(f+F)&M;g=(g+G)&M;h=(h+H)&M;
        }
        const fullHex=[a,b,c].map(x=>x.toString(16).padStart(16,'0')).join('');
        const partialHex=d.toString(16).padStart(16,'0').substr(0,8);
        return fullHex+partialHex;
    }
    return sha512_224;
})();

const __sha512_224_str = (function() {
    const encoder = new TextEncoder();
    return function(str) { return SHA512_224(encoder.encode(str)); };
})();

// ------------------- SHA3-224 (FIPS 202 / Keccak) -------------------
// ── SHA3-224 (FIPS 202 / Keccak) ──
const SHA3_224 = (() => {
    const M = (1n<<64n)-1n;
    // RC constants generated programmatically from the Keccak LFSR (FIPS 202 §3.2.5)
    const RC = [0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
    const RHO = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
    function rotl(x,n){n=BigInt(n);return ((x<<n)|(x>>(64n-n)))&M;}
    function keccakF(S){
        for(let r=0;r<24;r++){
            const C=new Array(5);
            for(let x=0;x<5;x++)C[x]=S[x][0]^S[x][1]^S[x][2]^S[x][3]^S[x][4];
            const D=new Array(5);
            for(let x=0;x<5;x++)D[x]=C[(x+4)%5]^rotl(C[(x+1)%5],1);
            for(let x=0;x<5;x++)for(let y=0;y<5;y++)S[x][y]^=D[x];
            const B=Array.from({length:5},()=>new Array(5));
            for(let x=0;x<5;x++)for(let y=0;y<5;y++)B[y][(2*x+3*y)%5]=rotl(S[x][y],RHO[x][y]);
            for(let x=0;x<5;x++)for(let y=0;y<5;y++)S[x][y]=B[x][y]^((~B[(x+1)%5][y])&B[(x+2)%5][y]);
            S[0][0]^=RC[r];
        }
    }
    function sha3_224(data){
        const rate=144;
        const S=Array.from({length:5},()=>[0n,0n,0n,0n,0n]);
        const padded=new Uint8Array(Math.ceil((data.length+1)/rate)*rate);
        padded.set(data);
        padded[data.length]=0x06;
        padded[padded.length-1]|=0x80;
        for(let off=0;off<padded.length;off+=rate){
            for(let i=0;i<rate/8;i++){
                let v=0n;
                for(let b=0;b<8;b++)v|=BigInt(padded[off+i*8+b])<<(8n*BigInt(b));
                S[i%5][Math.floor(i/5)]^=v;
            }
            keccakF(S);
        }
        let hex='';
        let n=0;
        for(let i=0;n<28;i++){
            const x=i%5,y=Math.floor(i/5);
            if(y>4)break;
            const lh=S[x][y].toString(16).padStart(16,'0');
            for(let b=0;b<8&&n<28;b++){hex+=lh.substr((7-b)*2,2);n++;}
        }
        return hex;
    }
    return sha3_224;
})();

const __sha3_224_str = (function() {
    const encoder = new TextEncoder();
    return function(str) { return SHA3_224(encoder.encode(str)); };
})();

// ------------------- 使用原生 Web Crypto 实现 SHA 系列 -------------------
async function sha(message, algorithm) {
    const encoder = new TextEncoder();
    const data = encoder.encode(message);
    const hashBuffer = await crypto.subtle.digest(algorithm, data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// 导出统一的接口
export async function hash(message, algorithm) {
    const alg = algorithm.toUpperCase();
    if (alg === 'MD5') {
        return MD5(message);
    } else if (alg === 'SM3') {
        return __sm3_str(message);
    } else if (alg === 'SHA-224') {
        return SHA224(new TextEncoder().encode(message));
    } else if (alg === 'SHA-512/224') {
        return __sha512_224_str(message);
    } else if (alg === 'SHA3-224') {
        return __sha3_224_str(message);
    } else if (alg === 'SHA-1') {
        return await sha(message, 'SHA-1');
    } else if (alg === 'SHA-256') {
        return await sha(message, 'SHA-256');
    } else if (alg === 'SHA-384') {
        return await sha(message, 'SHA-384');
    } else if (alg === 'SHA-512') {
        return await sha(message, 'SHA-512');
    } else {
        throw new Error(`不支持的算法: ${algorithm}`);
    }
}

// 同步版本（md5 + sm3 + 纯JS哈希算法，SHA-1/256/384/512 走 Web Crypto）
export function hashSync(message, algorithm) {
    const alg = algorithm.toUpperCase();
    if (alg === 'MD5') return MD5(message);
    if (alg === 'SM3') return __sm3_str(message);
    if (alg === 'SHA-224') return SHA224(new TextEncoder().encode(message));
    if (alg === 'SHA-512/224') return __sha512_224_str(message);
    if (alg === 'SHA3-224') return __sha3_224_str(message);
    throw new Error(`${algorithm} 不支持同步调用，请使用异步 hash 函数`);
}