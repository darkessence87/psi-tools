/**
 * https://csrc.nist.gov/files/pubs/fips/180-4/upd1/final/docs/fips180-4-draft-aug2014.pdf
 * https://datatracker.ietf.org/doc/html/rfc4231#page-4
 * 
 */
#include "sha.h"

#include "cpu.h"

namespace psi::tools::crypt {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

const uint32_t sha::K[64] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
                             0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
                             0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
                             0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
                             0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
                             0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
                             0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
                             0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                             0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
                             0xc67178f2};
const uint32_t sha::H[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
const uint8_t sha::INN_PAD[64] = {0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
                                  0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
                                  0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
                                  0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36,
                                  0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36};
const uint8_t sha::OUT_PAD[64] = {0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c,
                                  0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c,
                                  0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c,
                                  0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c,
                                  0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c, 0x5c};

ByteBuffer sha::padMessage(const ByteBuffer &data)
{
    // 0x80 and the 8 bytes of the length must fit: otherwise one more block
    size_t requiredBytes = 64u - (data.size() % 64u);
    if (requiredBytes < 9u) {
        requiredBytes += 64u;
    }
    ByteBuffer result(data.size() + requiredBytes);
    result.writeArray(data.data(), data.size());
    result.write(uint8_t(0x80));
    result.skipWrite(requiredBytes - 1u - 8u);
    result.writeSwapped(uint64_t(data.size()) << 3);
    return result;
}

void sha::prepareMessageSchedule(const uint8_t *block, uint32_t *w)
{
    for (uint8_t i = 0; i < 16u; ++i) {
        uint32_t a = uint32_t(*block++) << 24;
        uint32_t b = uint32_t(*block++) << 16;
        uint32_t c = uint32_t(*block++) << 8;
        uint32_t d = uint32_t(*block++);
        w[i] = a | b | c | d;
    }

    for (uint8_t i = 16; i < 64; ++i) {
        uint32_t s0 = rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
}

uint32_t sha::rightRotate(uint32_t v, uint8_t n)
{
    n %= 32u;
    if (n == 0) {
        return v;
    }
    return (v << (32u - n)) | (v >> n);
}

void sha::hashInit(uint32_t h[8u])
{
    std::memcpy(&h[0], &H[0], sizeof(H));
}

namespace {

inline uint32_t rotr(uint32_t v, int n)
{
    return (v >> n) | (v << (32 - n));
}

void compressPortable(const uint32_t *k, uint32_t state[8], const uint8_t *data, size_t blocks)
{
    while (blocks--) {
        uint32_t w[64];
        for (size_t i = 0; i < 16u; ++i) {
            w[i] = (uint32_t(data[4 * i]) << 24) | (uint32_t(data[4 * i + 1]) << 16) | (uint32_t(data[4 * i + 2]) << 8)
                   | uint32_t(data[4 * i + 3]);
        }
        for (size_t i = 16; i < 64u; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (size_t i = 0; i < 64u; ++i) {
            const uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            const uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;

        data += 64;
    }
}

#if PSI_TOOLS_X86_CRYPTO

/// The processor's SHA instructions: four rounds per step, the message schedule in two instructions.
PSI_TOOLS_TARGET_SHA void compressHardware(const uint32_t *k, uint32_t state[8], const uint8_t *data, size_t blocks)
{
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bll, 0x0405060700010203ll);

    __m128i tmp = _mm_loadu_si128(reinterpret_cast<const __m128i *>(state));
    __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i *>(state + 4));
    tmp = _mm_shuffle_epi32(tmp, 0xb1);          // CDAB
    s1 = _mm_shuffle_epi32(s1, 0x1b);            // EFGH
    __m128i s0 = _mm_alignr_epi8(tmp, s1, 8);    // ABEF
    s1 = _mm_blend_epi16(s1, tmp, 0xf0);         // CDGH

    while (blocks--) {
        const __m128i save0 = s0;
        const __m128i save1 = s1;

        __m128i m[4];
        for (int i = 0; i < 4; ++i) {
            m[i] = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data + 16 * i)), swap);
        }

        for (int i = 0; i < 16; ++i) {
            __m128i w;
            if (i < 4) {
                w = m[i];
            } else {
                // W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16], four at a time
                __m128i t = _mm_sha256msg1_epu32(m[i & 3], m[(i + 1) & 3]);
                t = _mm_add_epi32(t, _mm_alignr_epi8(m[(i + 3) & 3], m[(i + 2) & 3], 4));
                w = _mm_sha256msg2_epu32(t, m[(i + 3) & 3]);
                m[i & 3] = w;
            }
            __m128i msg = _mm_add_epi32(w, _mm_loadu_si128(reinterpret_cast<const __m128i *>(k + 4 * i)));
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0e);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
        }

        s0 = _mm_add_epi32(s0, save0);
        s1 = _mm_add_epi32(s1, save1);
        data += 64;
    }

    tmp = _mm_shuffle_epi32(s0, 0x1b);       // FEBA
    s1 = _mm_shuffle_epi32(s1, 0xb1);        // DCHG
    s0 = _mm_blend_epi16(tmp, s1, 0xf0);     // DCBA
    s1 = _mm_alignr_epi8(s1, tmp, 8);        // HGFE
    _mm_storeu_si128(reinterpret_cast<__m128i *>(state), s0);
    _mm_storeu_si128(reinterpret_cast<__m128i *>(state + 4), s1);
}

#endif // PSI_TOOLS_X86_CRYPTO

} // namespace

/// A hash computed part by part: no copy of the message is made, only its last block is padded.
struct sha::Context {
    uint32_t state[8];
    uint8_t pending[64];
    size_t pendingLen = 0;
    uint64_t total = 0;

    Context()
    {
        sha::hashInit(state);
    }

    void compress(const uint8_t *data, size_t blocks)
    {
#if PSI_TOOLS_X86_CRYPTO
        if (cpu::features().sha) {
            compressHardware(sha::K, state, data, blocks);
            return;
        }
#endif
        compressPortable(sha::K, state, data, blocks);
    }

    void update(const uint8_t *data, size_t len)
    {
        total += len;
        if (pendingLen) {
            const size_t take = len < 64u - pendingLen ? len : 64u - pendingLen;
            std::memcpy(pending + pendingLen, data, take);
            pendingLen += take;
            data += take;
            len -= take;
            if (pendingLen < 64u) {
                return;
            }
            compress(pending, 1);
            pendingLen = 0;
        }
        if (const size_t blocks = len / 64u) {
            compress(data, blocks);
            data += blocks * 64u;
            len -= blocks * 64u;
        }
        if (len) {
            std::memcpy(pending, data, len);
            pendingLen = len;
        }
    }

    void finish(uint8_t out[32])
    {
        uint8_t last[128] = {};
        std::memcpy(last, pending, pendingLen);
        last[pendingLen] = 0x80;
        // 0x80 and the 8 bytes of the length must fit: otherwise one more block
        const size_t lastLen = pendingLen + 9u <= 64u ? 64u : 128u;
        const uint64_t bits = total << 3;
        for (size_t i = 0; i < 8u; ++i) {
            last[lastLen - 1u - i] = uint8_t(bits >> (8 * i));
        }
        compress(last, lastLen / 64u);

        for (size_t i = 0; i < 8u; ++i) {
            out[4 * i] = uint8_t(state[i] >> 24);
            out[4 * i + 1] = uint8_t(state[i] >> 16);
            out[4 * i + 2] = uint8_t(state[i] >> 8);
            out[4 * i + 3] = uint8_t(state[i]);
        }
    }
};

ByteBuffer sha::encode256(const ByteBuffer &data)
{
    Context ctx;
    if (data.size()) {
        ctx.update(data.data(), data.size());
    }

    ByteBuffer out(32u);
    ctx.finish(out.data());
    out.skipWrite(32u);
    return out;
}

ByteBuffer sha::hmac256(const ByteBuffer &key, const ByteBuffer &data)
{
    key.resetRead();
    data.resetRead();

    uint8_t paddedKey[64] = {};
    if (key.size() > 64u) {
        Context keyHash;
        keyHash.update(key.data(), key.size());
        keyHash.finish(paddedKey);
    } else if (key.size()) {
        std::memcpy(paddedKey, key.data(), key.size());
    }

    uint8_t iKeyPad[64];
    uint8_t oKeyPad[64];
    for (size_t i = 0; i < 64u; ++i) {
        iKeyPad[i] = INN_PAD[i] ^ paddedKey[i];
        oKeyPad[i] = OUT_PAD[i] ^ paddedKey[i];
    }

    // H(oKeyPad || H(iKeyPad || data)), the parts hashed one after another instead of concatenated
    uint8_t innerHash[32];
    Context inner;
    inner.update(iKeyPad, 64u);
    if (data.size()) {
        inner.update(data.data(), data.size());
    }
    inner.finish(innerHash);

    Context outer;
    outer.update(oKeyPad, 64u);
    outer.update(innerHash, 32u);

    ByteBuffer out(32u);
    outer.finish(out.data());
    out.skipWrite(32u);
    return out;
}

ByteBuffer sha::hkdf256Extract(const ByteBuffer &kMat, const ByteBuffer &seed)
{
    return sha::hmac256(seed, kMat);
};

ByteBuffer sha::hkdf256Expand(const ByteBuffer &prk, const ByteBuffer &info, size_t len)
{
    const auto blocks = len / 32u + 1;
    ByteBuffer okm(blocks * 32u);
    ByteBuffer temp(32u + info.size() + 1u);

    uint8_t i = 1;
    while (okm.length() < len) {
        prk.resetRead();
        info.resetRead();
        info.readToByteBuffer(temp, info.size());
        temp.write(i);

        temp.resetRead();
        auto t = hmac256(prk, temp.readToByteBuffer(temp.length()));
        t.readToByteBuffer(okm, t.size());

        temp.clear();
        t.resetRead();
        t.readToByteBuffer(temp, t.size());
        ++i;
    }

    return okm.readToByteBuffer(len);
};

ByteBuffer sha::hkdf256(const ByteBuffer &key, const ByteBuffer &seed, const ByteBuffer &info, size_t len)
{
    auto prk = hkdf256Extract(key, seed);
    return hkdf256Expand(prk, info, len);
};

#pragma clang diagnostic pop

} // namespace psi::tools::crypt
