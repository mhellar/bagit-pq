// FIPS 180-4 SHA-256 Batched Compute Shader (WGSL — High-Throughput Edition)
// - 128-bit vectorized vec4<u32> VRAM loads (4x fewer memory instructions)
// - 16 scalar register rolling message schedule (zero local-memory array spill)
// - Fully unrolled 64 rounds with compile-time K constants & zero register-shift copies
// - 128 invocations per workgroup for high GPU occupancy

struct FileDesc {
    vec4_offset: u32,
    num_blocks: u32,
};

@group(0) @binding(0) var<storage, read> data_v4: array<vec4<u32>>;
@group(0) @binding(1) var<storage, read> descs: array<FileDesc>;
@group(0) @binding(2) var<storage, read_write> out_digests: array<u32>;

fn rotr(x: u32, n: u32) -> u32 {
    return (x >> n) | (x << (32u - n));
}

fn s0(x: u32) -> u32 {
    return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u);
}

fn s1(x: u32) -> u32 {
    return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u);
}

fn sigma0(x: u32) -> u32 {
    return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u);
}

fn sigma1(x: u32) -> u32 {
    return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u);
}

fn ch(e: u32, f: u32, g: u32) -> u32 {
    return (e & f) ^ ((~e) & g);
}

fn maj(a: u32, b: u32, c: u32) -> u32 {
    return (a & b) ^ (a & c) ^ (b & c);
}

@compute @workgroup_size(128)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let idx = gid.x;
    let count = arrayLength(&descs);
    if (idx >= count) {
        return;
    }

    let desc = descs[idx];
    var h0: u32 = 0x6a09e667u;
    var h1: u32 = 0xbb67ae85u;
    var h2: u32 = 0x3c6ef372u;
    var h3: u32 = 0xa54ff53au;
    var h4: u32 = 0x510e527fu;
    var h5: u32 = 0x9b05688cu;
    var h6: u32 = 0x1f83d9abu;
    var h7: u32 = 0x5be0cd19u;

    for (var blk: u32 = 0u; blk < desc.num_blocks; blk = blk + 1u) {
        let base = desc.vec4_offset + blk * 4u;
        let v0 = data_v4[base + 0u];
        let v1 = data_v4[base + 1u];
        let v2 = data_v4[base + 2u];
        let v3 = data_v4[base + 3u];

        var w0 = v0.x;  var w1 = v0.y;  var w2 = v0.z;  var w3 = v0.w;
        var w4 = v1.x;  var w5 = v1.y;  var w6 = v1.z;  var w7 = v1.w;
        var w8 = v2.x;  var w9 = v2.y;  var w10 = v2.z; var w11 = v2.w;
        var w12 = v3.x; var w13 = v3.y; var w14 = v3.z; var w15 = v3.w;

        var a = h0; var b = h1; var c = h2; var d = h3;
        var e = h4; var f = h5; var g = h6; var h = h7;
        var t1: u32;

        // Rounds 0..15 (zero register swaps via 8-way static rotation)
        t1 = h + sigma1(e) + ch(e, f, g) + 0x428a2f98u + w0;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        t1 = g + sigma1(d) + ch(d, e, f) + 0x71374491u + w1;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        t1 = f + sigma1(c) + ch(c, d, e) + 0xb5c0fbcfu + w2;  b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        t1 = e + sigma1(b) + ch(b, c, d) + 0xe9b5dba5u + w3;  a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        t1 = d + sigma1(a) + ch(a, b, c) + 0x3956c25bu + w4;  h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        t1 = c + sigma1(h) + ch(h, a, b) + 0x59f111f1u + w5;  g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        t1 = b + sigma1(g) + ch(g, h, a) + 0x923f82a4u + w6;  f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        t1 = a + sigma1(f) + ch(f, g, h) + 0xab1c5ed5u + w7;  e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        t1 = h + sigma1(e) + ch(e, f, g) + 0xd807aa98u + w8;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        t1 = g + sigma1(d) + ch(d, e, f) + 0x12835b01u + w9;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        t1 = f + sigma1(c) + ch(c, d, e) + 0x243185beu + w10; b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        t1 = e + sigma1(b) + ch(b, c, d) + 0x550c7dc3u + w11; a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        t1 = d + sigma1(a) + ch(a, b, c) + 0x72be5d74u + w12; h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        t1 = c + sigma1(h) + ch(h, a, b) + 0x80deb1feu + w13; g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        t1 = b + sigma1(g) + ch(g, h, a) + 0x9bdc06a7u + w14; f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        t1 = a + sigma1(f) + ch(f, g, h) + 0xc19bf174u + w15; e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        // Rounds 16..31 (rolling 16-word schedule in scalar registers)
        w0  += s0(w1)  + w9  + s1(w14); t1 = h + sigma1(e) + ch(e, f, g) + 0xe49b69c1u + w0;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        w1  += s0(w2)  + w10 + s1(w15); t1 = g + sigma1(d) + ch(d, e, f) + 0xefbe4786u + w1;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        w2  += s0(w3)  + w11 + s1(w0);  t1 = f + sigma1(c) + ch(c, d, e) + 0x0fc19dc6u + w2;  b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        w3  += s0(w4)  + w12 + s1(w1);  t1 = e + sigma1(b) + ch(b, c, d) + 0x240ca1ccu + w3;  a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        w4  += s0(w5)  + w13 + s1(w2);  t1 = d + sigma1(a) + ch(a, b, c) + 0x2de92c6fu + w4;  h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        w5  += s0(w6)  + w14 + s1(w3);  t1 = c + sigma1(h) + ch(h, a, b) + 0x4a7484aau + w5;  g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        w6  += s0(w7)  + w15 + s1(w4);  t1 = b + sigma1(g) + ch(g, h, a) + 0x5cb0a9dcu + w6;  f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        w7  += s0(w8)  + w0  + s1(w5);  t1 = a + sigma1(f) + ch(f, g, h) + 0x76f988dau + w7;  e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        w8  += s0(w9)  + w1  + s1(w6);  t1 = h + sigma1(e) + ch(e, f, g) + 0x983e5152u + w8;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        w9  += s0(w10) + w2  + s1(w7);  t1 = g + sigma1(d) + ch(d, e, f) + 0xa831c66du + w9;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        w10 += s0(w11) + w3  + s1(w8);  t1 = f + sigma1(c) + ch(c, d, e) + 0xb00327c8u + w10; b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        w11 += s0(w12) + w4  + s1(w9);  t1 = e + sigma1(b) + ch(b, c, d) + 0xbf597fc7u + w11; a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        w12 += s0(w13) + w5  + s1(w10); t1 = d + sigma1(a) + ch(a, b, c) + 0xc6e00bf3u + w12; h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        w13 += s0(w14) + w6  + s1(w11); t1 = c + sigma1(h) + ch(h, a, b) + 0xd5a79147u + w13; g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        w14 += s0(w15) + w7  + s1(w12); t1 = b + sigma1(g) + ch(g, h, a) + 0x06ca6351u + w14; f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        w15 += s0(w0)  + w8  + s1(w13); t1 = a + sigma1(f) + ch(f, g, h) + 0x14292967u + w15; e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        // Rounds 32..47
        w0  += s0(w1)  + w9  + s1(w14); t1 = h + sigma1(e) + ch(e, f, g) + 0x27b70a85u + w0;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        w1  += s0(w2)  + w10 + s1(w15); t1 = g + sigma1(d) + ch(d, e, f) + 0x2e1b2138u + w1;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        w2  += s0(w3)  + w11 + s1(w0);  t1 = f + sigma1(c) + ch(c, d, e) + 0x4d2c6dfcu + w2;  b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        w3  += s0(w4)  + w12 + s1(w1);  t1 = e + sigma1(b) + ch(b, c, d) + 0x53380d13u + w3;  a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        w4  += s0(w5)  + w13 + s1(w2);  t1 = d + sigma1(a) + ch(a, b, c) + 0x650a7354u + w4;  h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        w5  += s0(w6)  + w14 + s1(w3);  t1 = c + sigma1(h) + ch(h, a, b) + 0x766a0abbu + w5;  g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        w6  += s0(w7)  + w15 + s1(w4);  t1 = b + sigma1(g) + ch(g, h, a) + 0x81c2c92eu + w6;  f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        w7  += s0(w8)  + w0  + s1(w5);  t1 = a + sigma1(f) + ch(f, g, h) + 0x92722c85u + w7;  e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        w8  += s0(w9)  + w1  + s1(w6);  t1 = h + sigma1(e) + ch(e, f, g) + 0xa2bfe8a1u + w8;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        w9  += s0(w10) + w2  + s1(w7);  t1 = g + sigma1(d) + ch(d, e, f) + 0xa81a664bu + w9;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        w10 += s0(w11) + w3  + s1(w8);  t1 = f + sigma1(c) + ch(c, d, e) + 0xc24b8b70u + w10; b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        w11 += s0(w12) + w4  + s1(w9);  t1 = e + sigma1(b) + ch(b, c, d) + 0xc76c51a3u + w11; a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        w12 += s0(w13) + w5  + s1(w10); t1 = d + sigma1(a) + ch(a, b, c) + 0xd192e819u + w12; h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        w13 += s0(w14) + w6  + s1(w11); t1 = c + sigma1(h) + ch(h, a, b) + 0xd6990624u + w13; g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        w14 += s0(w15) + w7  + s1(w12); t1 = b + sigma1(g) + ch(g, h, a) + 0xf40e3585u + w14; f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        w15 += s0(w0)  + w8  + s1(w13); t1 = a + sigma1(f) + ch(f, g, h) + 0x106aa070u + w15; e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        // Rounds 48..63
        w0  += s0(w1)  + w9  + s1(w14); t1 = h + sigma1(e) + ch(e, f, g) + 0x19a4c116u + w0;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        w1  += s0(w2)  + w10 + s1(w15); t1 = g + sigma1(d) + ch(d, e, f) + 0x1e376c08u + w1;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        w2  += s0(w3)  + w11 + s1(w0);  t1 = f + sigma1(c) + ch(c, d, e) + 0x2748774cu + w2;  b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        w3  += s0(w4)  + w12 + s1(w1);  t1 = e + sigma1(b) + ch(b, c, d) + 0x34b0bcb5u + w3;  a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        w4  += s0(w5)  + w13 + s1(w2);  t1 = d + sigma1(a) + ch(a, b, c) + 0x391c0cb3u + w4;  h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        w5  += s0(w6)  + w14 + s1(w3);  t1 = c + sigma1(h) + ch(h, a, b) + 0x4ed8aa4au + w5;  g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        w6  += s0(w7)  + w15 + s1(w4);  t1 = b + sigma1(g) + ch(g, h, a) + 0x5b9cca4fu + w6;  f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        w7  += s0(w8)  + w0  + s1(w5);  t1 = a + sigma1(f) + ch(f, g, h) + 0x682e6ff3u + w7;  e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        w8  += s0(w9)  + w1  + s1(w6);  t1 = h + sigma1(e) + ch(e, f, g) + 0x748f82eeu + w8;  d += t1; h = t1 + sigma0(a) + maj(a, b, c);
        w9  += s0(w10) + w2  + s1(w7);  t1 = g + sigma1(d) + ch(d, e, f) + 0x78a5636fu + w9;  c += t1; g = t1 + sigma0(h) + maj(h, a, b);
        w10 += s0(w11) + w3  + s1(w8);  t1 = f + sigma1(c) + ch(c, d, e) + 0x84c87814u + w10; b += t1; f = t1 + sigma0(g) + maj(g, h, a);
        w11 += s0(w12) + w4  + s1(w9);  t1 = e + sigma1(b) + ch(b, c, d) + 0x8cc70208u + w11; a += t1; e = t1 + sigma0(f) + maj(f, g, h);
        w12 += s0(w13) + w5  + s1(w10); t1 = d + sigma1(a) + ch(a, b, c) + 0x90befffau + w12; h += t1; d = t1 + sigma0(e) + maj(e, f, g);
        w13 += s0(w14) + w6  + s1(w11); t1 = c + sigma1(h) + ch(h, a, b) + 0xa4506cebu + w13; g += t1; c = t1 + sigma0(d) + maj(d, e, f);
        w14 += s0(w15) + w7  + s1(w12); t1 = b + sigma1(g) + ch(g, h, a) + 0xbef9a3f7u + w14; f += t1; b = t1 + sigma0(c) + maj(c, d, e);
        w15 += s0(w0)  + w8  + s1(w13); t1 = a + sigma1(f) + ch(f, g, h) + 0xc67178f2u + w15; e += t1; a = t1 + sigma0(b) + maj(b, c, d);

        h0 += a; h1 += b; h2 += c; h3 += d;
        h4 += e; h5 += f; h6 += g; h7 += h;
    }

    let out_base = idx * 8u;
    out_digests[out_base + 0u] = h0;
    out_digests[out_base + 1u] = h1;
    out_digests[out_base + 2u] = h2;
    out_digests[out_base + 3u] = h3;
    out_digests[out_base + 4u] = h4;
    out_digests[out_base + 5u] = h5;
    out_digests[out_base + 6u] = h6;
    out_digests[out_base + 7u] = h7;
}
