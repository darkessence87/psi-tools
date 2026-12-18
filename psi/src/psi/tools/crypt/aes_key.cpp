#include "aes_key.h"

#include "aes.h"
#include "cpu.h"

#include <cstring>

namespace psi::tools::crypt {

cpu::Features &cpu::mutableFeatures()
{
    static Features f = detect();
    return f;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

namespace {

inline uint32_t load32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline void store32(uint8_t *p, uint32_t v)
{
    p[0] = uint8_t(v >> 24);
    p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8);
    p[3] = uint8_t(v);
}

inline uint32_t ror32(uint32_t v, int n)
{
    return n == 0 ? v : (v >> n) | (v << (32 - n));
}

inline uint8_t xtime(uint8_t v)
{
    return uint8_t(uint8_t(v << 1) ^ ((v & 0x80) ? 0x1b : 0x00));
}

inline uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

/// One table lookup per byte does SubBytes, ShiftRows and MixColumns of a round at once.
struct Tables {
    uint32_t te[4][256];
    uint32_t td[4][256];

    Tables()
    {
        for (int i = 0; i < 256; ++i) {
            const uint8_t s = aes::m_sBox[static_cast<size_t>(i)];
            const uint32_t e = (uint32_t(gmul(s, 2)) << 24) | (uint32_t(s) << 16) | (uint32_t(s) << 8) | uint32_t(gmul(s, 3));
            const uint8_t si = aes::m_iBox[static_cast<size_t>(i)];
            const uint32_t d = (uint32_t(gmul(si, 14)) << 24) | (uint32_t(gmul(si, 9)) << 16) | (uint32_t(gmul(si, 13)) << 8)
                               | uint32_t(gmul(si, 11));
            for (int k = 0; k < 4; ++k) {
                te[k][i] = ror32(e, 8 * k);
                td[k][i] = ror32(d, 8 * k);
            }
        }
    }
};

const Tables &tables()
{
    static const Tables t;
    return t;
}

inline uint32_t subWord(uint32_t w)
{
    const auto &s = aes::m_sBox;
    return (uint32_t(s[w >> 24]) << 24) | (uint32_t(s[(w >> 16) & 0xff]) << 16) | (uint32_t(s[(w >> 8) & 0xff]) << 8)
           | uint32_t(s[w & 0xff]);
}

/// Big-endian increment of the whole block, as GCM counts.
inline void incrementCounter(uint8_t counter[16])
{
    for (size_t i = 16; i != 0; --i) {
        if (++counter[i - 1] != 0) {
            break;
        }
    }
}

#if PSI_TOOLS_X86_CRYPTO

PSI_TOOLS_TARGET_AES void hwPrepareDecrypt(const uint8_t *enc, uint8_t *dec, int rounds)
{
    _mm_storeu_si128(reinterpret_cast<__m128i *>(dec), _mm_loadu_si128(reinterpret_cast<const __m128i *>(enc + 16 * rounds)));
    for (int r = 1; r < rounds; ++r) {
        const __m128i k = _mm_loadu_si128(reinterpret_cast<const __m128i *>(enc + 16 * (rounds - r)));
        _mm_storeu_si128(reinterpret_cast<__m128i *>(dec + 16 * r), _mm_aesimc_si128(k));
    }
    _mm_storeu_si128(reinterpret_cast<__m128i *>(dec + 16 * rounds), _mm_loadu_si128(reinterpret_cast<const __m128i *>(enc)));
}

PSI_TOOLS_TARGET_AES void hwEncryptBlock(const uint8_t *keys, int rounds, const uint8_t *in, uint8_t *out)
{
    const auto *rk = reinterpret_cast<const __m128i *>(keys);
    __m128i s = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i *>(in)), _mm_loadu_si128(rk));
    for (int r = 1; r < rounds; ++r) {
        s = _mm_aesenc_si128(s, _mm_loadu_si128(rk + r));
    }
    s = _mm_aesenclast_si128(s, _mm_loadu_si128(rk + rounds));
    _mm_storeu_si128(reinterpret_cast<__m128i *>(out), s);
}

PSI_TOOLS_TARGET_AES void hwDecryptBlock(const uint8_t *keys, int rounds, const uint8_t *in, uint8_t *out)
{
    const auto *rk = reinterpret_cast<const __m128i *>(keys);
    __m128i s = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i *>(in)), _mm_loadu_si128(rk));
    for (int r = 1; r < rounds; ++r) {
        s = _mm_aesdec_si128(s, _mm_loadu_si128(rk + r));
    }
    s = _mm_aesdeclast_si128(s, _mm_loadu_si128(rk + rounds));
    _mm_storeu_si128(reinterpret_cast<__m128i *>(out), s);
}

/// Four blocks at a time: the processor works on them in parallel.
PSI_TOOLS_TARGET_AES void hwCtrXor(const uint8_t *keys, int rounds, uint8_t counter[16], const uint8_t *in, uint8_t *out, size_t len)
{
    const auto *rk = reinterpret_cast<const __m128i *>(keys);
    const __m128i k0 = _mm_loadu_si128(rk);
    const __m128i kLast = _mm_loadu_si128(rk + rounds);

    while (len >= 64) {
        __m128i s[4];
        for (auto &b : s) {
            incrementCounter(counter);
            b = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i *>(counter)), k0);
        }
        for (int r = 1; r < rounds; ++r) {
            const __m128i k = _mm_loadu_si128(rk + r);
            s[0] = _mm_aesenc_si128(s[0], k);
            s[1] = _mm_aesenc_si128(s[1], k);
            s[2] = _mm_aesenc_si128(s[2], k);
            s[3] = _mm_aesenc_si128(s[3], k);
        }
        for (int b = 0; b < 4; ++b) {
            const __m128i stream = _mm_aesenclast_si128(s[b], kLast);
            const __m128i data = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + 16 * b));
            _mm_storeu_si128(reinterpret_cast<__m128i *>(out + 16 * b), _mm_xor_si128(data, stream));
        }
        in += 64;
        out += 64;
        len -= 64;
    }

    while (len) {
        incrementCounter(counter);
        uint8_t stream[16];
        hwEncryptBlock(keys, rounds, counter, stream);
        const size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; ++i) {
            out[i] = in[i] ^ stream[i];
        }
        in += n;
        out += n;
        len -= n;
    }
}

#endif // PSI_TOOLS_X86_CRYPTO

} // namespace

bool AesKey::usesHardware()
{
    return cpu::features().aes;
}

AesKey::AesKey(const uint8_t *key, size_t keyLen, bool forDecrypt)
{
    const int nk = keyLen == 32 ? 8 : 4;
    m_rounds = nk + 6;
    const int words = 4 * (m_rounds + 1);

    static constexpr uint8_t RCON[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

    for (int i = 0; i < nk; ++i) {
        m_enc[i] = load32(key + 4 * i);
    }
    for (int i = nk; i < words; ++i) {
        uint32_t temp = m_enc[i - 1];
        if (i % nk == 0) {
            temp = subWord((temp << 8) | (temp >> 24)) ^ (uint32_t(RCON[i / nk - 1]) << 24);
        } else if (nk > 6 && i % nk == 4) {
            temp = subWord(temp);
        }
        m_enc[i] = m_enc[i - nk] ^ temp;
    }
    for (int i = 0; i < words; ++i) {
        store32(m_encBytes + 4 * i, m_enc[i]);
    }

    if (!forDecrypt) {
        return;
    }

#if PSI_TOOLS_X86_CRYPTO
    if (cpu::features().aes) {
        hwPrepareDecrypt(m_encBytes, m_decBytes, m_rounds);
        return;
    }
#endif

    // The equivalent inverse cipher: the round keys in reverse, the middle ones through InvMixColumns.
    const auto &t = tables();
    for (int k = 0; k < 4; ++k) {
        m_dec[k] = m_enc[4 * m_rounds + k];
        m_dec[4 * m_rounds + k] = m_enc[k];
    }
    for (int r = 1; r < m_rounds; ++r) {
        for (int k = 0; k < 4; ++k) {
            const uint32_t w = m_enc[4 * (m_rounds - r) + k];
            const auto &s = aes::m_sBox;
            m_dec[4 * r + k] = t.td[0][s[w >> 24]] ^ t.td[1][s[(w >> 16) & 0xff]] ^ t.td[2][s[(w >> 8) & 0xff]]
                               ^ t.td[3][s[w & 0xff]];
        }
    }
}

void AesKey::encryptBlock(const uint8_t *in, uint8_t *out) const
{
#if PSI_TOOLS_X86_CRYPTO
    if (cpu::features().aes) {
        hwEncryptBlock(m_encBytes, m_rounds, in, out);
        return;
    }
#endif

    const auto &t = tables();
    const uint32_t *rk = m_enc;
    uint32_t s0 = load32(in) ^ rk[0];
    uint32_t s1 = load32(in + 4) ^ rk[1];
    uint32_t s2 = load32(in + 8) ^ rk[2];
    uint32_t s3 = load32(in + 12) ^ rk[3];

    for (int r = 1; r < m_rounds; ++r) {
        rk += 4;
        const uint32_t t0 = t.te[0][s0 >> 24] ^ t.te[1][(s1 >> 16) & 0xff] ^ t.te[2][(s2 >> 8) & 0xff] ^ t.te[3][s3 & 0xff] ^ rk[0];
        const uint32_t t1 = t.te[0][s1 >> 24] ^ t.te[1][(s2 >> 16) & 0xff] ^ t.te[2][(s3 >> 8) & 0xff] ^ t.te[3][s0 & 0xff] ^ rk[1];
        const uint32_t t2 = t.te[0][s2 >> 24] ^ t.te[1][(s3 >> 16) & 0xff] ^ t.te[2][(s0 >> 8) & 0xff] ^ t.te[3][s1 & 0xff] ^ rk[2];
        const uint32_t t3 = t.te[0][s3 >> 24] ^ t.te[1][(s0 >> 16) & 0xff] ^ t.te[2][(s1 >> 8) & 0xff] ^ t.te[3][s2 & 0xff] ^ rk[3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    rk += 4;
    static const auto &s = aes::m_sBox;
    const auto last = [](uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
        return (uint32_t(s[a >> 24]) << 24) | (uint32_t(s[(b >> 16) & 0xff]) << 16) | (uint32_t(s[(c >> 8) & 0xff]) << 8)
               | uint32_t(s[d & 0xff]);
    };
    store32(out, last(s0, s1, s2, s3) ^ rk[0]);
    store32(out + 4, last(s1, s2, s3, s0) ^ rk[1]);
    store32(out + 8, last(s2, s3, s0, s1) ^ rk[2]);
    store32(out + 12, last(s3, s0, s1, s2) ^ rk[3]);
}

void AesKey::decryptBlock(const uint8_t *in, uint8_t *out) const
{
#if PSI_TOOLS_X86_CRYPTO
    if (cpu::features().aes) {
        hwDecryptBlock(m_decBytes, m_rounds, in, out);
        return;
    }
#endif

    const auto &t = tables();
    const uint32_t *rk = m_dec;
    uint32_t s0 = load32(in) ^ rk[0];
    uint32_t s1 = load32(in + 4) ^ rk[1];
    uint32_t s2 = load32(in + 8) ^ rk[2];
    uint32_t s3 = load32(in + 12) ^ rk[3];

    for (int r = 1; r < m_rounds; ++r) {
        rk += 4;
        const uint32_t t0 = t.td[0][s0 >> 24] ^ t.td[1][(s3 >> 16) & 0xff] ^ t.td[2][(s2 >> 8) & 0xff] ^ t.td[3][s1 & 0xff] ^ rk[0];
        const uint32_t t1 = t.td[0][s1 >> 24] ^ t.td[1][(s0 >> 16) & 0xff] ^ t.td[2][(s3 >> 8) & 0xff] ^ t.td[3][s2 & 0xff] ^ rk[1];
        const uint32_t t2 = t.td[0][s2 >> 24] ^ t.td[1][(s1 >> 16) & 0xff] ^ t.td[2][(s0 >> 8) & 0xff] ^ t.td[3][s3 & 0xff] ^ rk[2];
        const uint32_t t3 = t.td[0][s3 >> 24] ^ t.td[1][(s2 >> 16) & 0xff] ^ t.td[2][(s1 >> 8) & 0xff] ^ t.td[3][s0 & 0xff] ^ rk[3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    rk += 4;
    static const auto &s = aes::m_iBox;
    const auto last = [](uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
        return (uint32_t(s[a >> 24]) << 24) | (uint32_t(s[(b >> 16) & 0xff]) << 16) | (uint32_t(s[(c >> 8) & 0xff]) << 8)
               | uint32_t(s[d & 0xff]);
    };
    store32(out, last(s0, s3, s2, s1) ^ rk[0]);
    store32(out + 4, last(s1, s0, s3, s2) ^ rk[1]);
    store32(out + 8, last(s2, s1, s0, s3) ^ rk[2]);
    store32(out + 12, last(s3, s2, s1, s0) ^ rk[3]);
}

void AesKey::ctrXor(uint8_t counter[16], const uint8_t *in, uint8_t *out, size_t len) const
{
#if PSI_TOOLS_X86_CRYPTO
    if (cpu::features().aes) {
        hwCtrXor(m_encBytes, m_rounds, counter, in, out, len);
        return;
    }
#endif

    while (len) {
        incrementCounter(counter);
        uint8_t stream[16];
        encryptBlock(counter, stream);
        const size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; ++i) {
            out[i] = in[i] ^ stream[i];
        }
        in += n;
        out += n;
        len -= n;
    }
}

#pragma clang diagnostic pop

} // namespace psi::tools::crypt
