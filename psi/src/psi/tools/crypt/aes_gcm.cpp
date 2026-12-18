/**
 * @brief https://luca-giuzzi.unibs.it/corsi/Support/papers-cryptography/gcm-spec.pdf
 * 
 */
#include "aes_gcm.h"
#include "aes.h"
#include "aes_key.h"
#include "cpu.h"

#include <array>

#ifdef PSI_LOGGER
#include "psi/logger/Logger.h"
#else
#include <iostream>
#include <sstream>
#define LOG_TRACE_STATIC(x)                                                                                            \
    do {                                                                                                               \
        std::ostringstream os;                                                                                         \
        os << x;                                                                                                       \
        std::cout << os.str() << std::endl;                                                                            \
    } while (0)
#define LOG_ERROR_STATIC(x) LOG_TRACE_STATIC(x)
#endif

namespace psi::tools::crypt {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

namespace {

inline uint64_t loadBe64(const uint8_t *p)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

inline void storeBe64(uint8_t *p, uint64_t v)
{
    for (size_t i = 8; i != 0; --i) {
        p[i - 1] = uint8_t(v);
        v >>= 8;
    }
}

#if PSI_TOOLS_X86_CRYPTO

/// Carry-less multiplication in GF(2^128) with the GCM polynomial; operands with the bytes reversed.
PSI_TOOLS_TARGET_AES inline __m128i hwGfMul(__m128i a, __m128i b)
{
    __m128i tmp3 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i tmp4 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i tmp5 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i tmp6 = _mm_clmulepi64_si128(a, b, 0x11);

    tmp4 = _mm_xor_si128(tmp4, tmp5);
    tmp5 = _mm_slli_si128(tmp4, 8);
    tmp4 = _mm_srli_si128(tmp4, 8);
    tmp3 = _mm_xor_si128(tmp3, tmp5);
    tmp6 = _mm_xor_si128(tmp6, tmp4);

    // the product is shifted left by one bit: the bits of GCM are reflected
    __m128i tmp7 = _mm_srli_epi32(tmp3, 31);
    __m128i tmp8 = _mm_srli_epi32(tmp6, 31);
    tmp3 = _mm_slli_epi32(tmp3, 1);
    tmp6 = _mm_slli_epi32(tmp6, 1);

    __m128i tmp9 = _mm_srli_si128(tmp7, 12);
    tmp8 = _mm_slli_si128(tmp8, 4);
    tmp7 = _mm_slli_si128(tmp7, 4);
    tmp3 = _mm_or_si128(tmp3, tmp7);
    tmp6 = _mm_or_si128(tmp6, tmp8);
    tmp6 = _mm_or_si128(tmp6, tmp9);

    // reduction
    tmp7 = _mm_slli_epi32(tmp3, 31);
    tmp8 = _mm_slli_epi32(tmp3, 30);
    tmp9 = _mm_slli_epi32(tmp3, 25);

    tmp7 = _mm_xor_si128(tmp7, tmp8);
    tmp7 = _mm_xor_si128(tmp7, tmp9);
    tmp8 = _mm_srli_si128(tmp7, 4);
    tmp7 = _mm_slli_si128(tmp7, 12);
    tmp3 = _mm_xor_si128(tmp3, tmp7);

    __m128i tmp2 = _mm_srli_epi32(tmp3, 1);
    tmp4 = _mm_srli_epi32(tmp3, 2);
    tmp5 = _mm_srli_epi32(tmp3, 7);
    tmp2 = _mm_xor_si128(tmp2, tmp4);
    tmp2 = _mm_xor_si128(tmp2, tmp5);
    tmp2 = _mm_xor_si128(tmp2, tmp8);
    tmp3 = _mm_xor_si128(tmp3, tmp2);
    return _mm_xor_si128(tmp6, tmp3);
}

PSI_TOOLS_TARGET_AES void hwGhashUpdate(const uint8_t h[16], const uint8_t *data, size_t len, uint8_t x[16])
{
    const __m128i swap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    const __m128i hh = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(h)), swap);
    __m128i acc = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(x)), swap);

    while (len >= 16) {
        const __m128i block = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(data)), swap);
        acc = hwGfMul(_mm_xor_si128(acc, block), hh);
        data += 16;
        len -= 16;
    }
    if (len) {
        uint8_t last[16] = {};
        std::memcpy(last, data, len);
        const __m128i block = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(last)), swap);
        acc = hwGfMul(_mm_xor_si128(acc, block), hh);
    }

    _mm_storeu_si128(reinterpret_cast<__m128i *>(x), _mm_shuffle_epi8(acc, swap));
}

#endif // PSI_TOOLS_X86_CRYPTO

/**
 * The hash key of GCM, prepared once for a message: X <- (X xor block) * H for every block.
 * Without the processor's carry-less multiplication, 16 multiples of H are tabulated and a block
 * takes 32 lookups (4 bits at a time) instead of 128 shift-and-xor steps.
 */
class GHashKey
{
public:
    explicit GHashKey(const uint8_t h[16])
    {
        std::memcpy(m_h, h, 16);
#if PSI_TOOLS_X86_CRYPTO
        m_hw = cpu::features().aes;
        if (m_hw) {
            return;
        }
#endif
        uint64_t hi = loadBe64(h);
        uint64_t lo = loadBe64(h + 8);

        m_hl[0] = 0;
        m_hh[0] = 0;
        m_hl[8] = lo;
        m_hh[8] = hi;
        for (size_t i = 4; i > 0; i >>= 1) {
            const uint64_t t = (lo & 1u) ? 0xe100000000000000ull : 0ull;
            lo = (hi << 63) | (lo >> 1);
            hi = (hi >> 1) ^ t;
            m_hl[i] = lo;
            m_hh[i] = hi;
        }
        for (size_t i = 2; i <= 8; i *= 2) {
            for (size_t j = 1; j < i; ++j) {
                m_hh[i + j] = m_hh[i] ^ m_hh[j];
                m_hl[i + j] = m_hl[i] ^ m_hl[j];
            }
        }
    }

    /// @p x is hashed on with @p len bytes; a last incomplete block is padded with zeros.
    void update(const uint8_t *data, size_t len, uint8_t x[16]) const
    {
#if PSI_TOOLS_X86_CRYPTO
        if (m_hw) {
            hwGhashUpdate(m_h, data, len, x);
            return;
        }
#endif
        while (len >= 16) {
            for (size_t i = 0; i < 16; ++i) {
                x[i] ^= data[i];
            }
            multiply(x);
            data += 16;
            len -= 16;
        }
        if (len) {
            for (size_t i = 0; i < len; ++i) {
                x[i] ^= data[i];
            }
            multiply(x);
        }
    }

private:
    void multiply(uint8_t x[16]) const
    {
        static constexpr uint64_t LAST4[16] = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                               0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};

        uint8_t lo = x[15] & 0x0f;
        uint64_t zh = m_hh[lo];
        uint64_t zl = m_hl[lo];

        for (size_t i = 16; i != 0; --i) {
            lo = x[i - 1] & 0x0f;
            const uint8_t hi = uint8_t(x[i - 1] >> 4);

            if (i != 16) {
                const uint8_t rem = uint8_t(zl & 0x0f);
                zl = (zh << 60) | (zl >> 4);
                zh = (zh >> 4) ^ (LAST4[rem] << 48);
                zh ^= m_hh[lo];
                zl ^= m_hl[lo];
            }

            const uint8_t rem = uint8_t(zl & 0x0f);
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ (LAST4[rem] << 48);
            zh ^= m_hh[hi];
            zl ^= m_hl[hi];
        }

        storeBe64(x, zh);
        storeBe64(x + 8, zl);
    }

    uint8_t m_h[16];
    uint64_t m_hl[16];
    uint64_t m_hh[16];
    bool m_hw = false;
};

/// X <- GHASH(H, A, C) continued with the block of lengths.
void ghashAll(const GHashKey &hashKey, const uint8_t *acc, size_t accLen, const uint8_t *cipher, size_t cipherLen, uint8_t x[16])
{
    hashKey.update(acc, accLen, x);
    hashKey.update(cipher, cipherLen, x);

    uint8_t lengths[16];
    storeBe64(lengths, uint64_t(accLen) * 8u);
    storeBe64(lengths + 8, uint64_t(cipherLen) * 8u);
    hashKey.update(lengths, 16, x);
}

/// Differs in time only by the length, never by where the first different byte is.
bool sameBytes(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= uint8_t(a[i] ^ b[i]);
    }
    return diff == 0;
}

} // namespace

inline void rightshiftBlock(std::array<uint8_t, 16> &a)
{
    for (size_t k = 15; k > 0; --k) {
        a[k] = uint8_t(a[k] >> 1) | uint8_t(a[k - 1] << 7);
    }
    a[0] >>= 1;
}

void aes_gcm::xorBlocks(const DataBlock16 &a, const DataBlock16 &b, DataBlock16 &result)
{
    for (size_t i = 0; i < 16u; ++i) {
        result[i] = a[i] ^ b[i];
    }
}

void aes_gcm::xorBlocksInPlace(const uint8_t *src, DataBlock16 &dst)
{
    for (size_t i = 0; i < 16u; ++i) {
        dst[i] ^= src[i];
    }
}

void aes_gcm::incr(DataBlock16 &counter)
{
    for (size_t i = 16; i != 0; --i) {
        if (++counter[i - 1] != 0) {
            break;
        }
    }
}

/*
    Z ← 0, V ← X
    for i = 0 to 127 do
        if Yi = 1 then
            Z ← Z ⊕ V
        end if
        if V127 = 0 then
            V ← rightshift(V )
        else
            V ← rightshift(V ) ⊕ R
        end if
    end for
    return Z
*/
const uint8_t aes_gcm::R_POLY = 0xe1;
void aes_gcm::gfMultBlock(const DataBlock16 &x, const DataBlock16 &y, DataBlock16 &z)
{
    DataBlock16 p = {};
    auto v = x;

    for (size_t i = 0; i < 16; ++i) {
        for (size_t j = 0; j < 8; ++j) {
            if (y[i] & (1 << (7 - j))) {
                for (size_t k = 0; k < 16; ++k) {
                    p[k] ^= v[k];
                }
            }

            const bool lsb = v[15] & 0x01;
            rightshiftBlock(v);
            if (lsb) {
                v[0] ^= R_POLY;
            }
        }
    }

    z = p;
}

// GHASH(H,A,C) = X[m+n+1]
// X[i] = 0                                 // for i = 0
// (X[i-1] XOR A[i]) mul H                  // for i = 1, ..., m - 1
// (X[m-1] XOR (A*[m] || 0^128-v)) mul H    // for i = m
// (X[i-1] XOR C[i]) mul H                  // for i = m + 1, ..., m + n - 1
// (X[m+n-1] XOR (C*[m] || 0^128-u)) mul H  // for i = m + n
// (X[m+n] XOR (len(A) || len(C))) mul H    // for i = m + n + 1
void aes_gcm::ghashBlock(const DataBlock16 &h, const uint8_t *data, size_t dataLen, DataBlock16 &result)
{
    const GHashKey hashKey(h.data());
    hashKey.update(data, dataLen, result.data());
}

void aes_gcm::ghash(const DataBlock16 &h, const uint8_t *acc, size_t accLen, const uint8_t *cipher, size_t cipherLen, DataBlock16 &result)
{
    const GHashKey hashKey(h.data());
    DataBlock16 x = {};
    ghashAll(hashKey, acc, accLen, cipher, cipherLen, x.data());
    result = x;
}

ByteBuffer aes_gcm::encrypt(const ByteBuffer &data, const ByteBuffer &key, const ByteBuffer &iv, Tag &tag, const ByteBuffer &acc)
{
    if (key.size() != 16u && key.size() != 32u) {
        LOG_ERROR_STATIC("AES-GCM key of " << key.size() << " bytes, expected 16 or 32");
        return {};
    }

    // the round keys and the hash key are prepared once for the whole message
    const AesKey aesKey(key.data(), key.size());

    // H: E(K, 0^128);
    DataBlock16 h = {};
    aesKey.encryptBlock(DataBlock16().data(), h.data());
    const GHashKey hashKey(h.data());

    // Y[0]: IV || 0^31;            // if len(IV) = 96 bits
    // Y[0]: GHASH(H,{},IV);        // otherwise
    DataBlock16 counter = {};
    if (iv.length() == 12u) {
        std::memcpy(counter.data(), iv.data(), 12u);
        counter[15] = 0x01;
    } else {
        ghashAll(hashKey, nullptr, 0, iv.data(), iv.length(), counter.data());
    }

    DataBlock16 y0_encrypted = {};
    aesKey.encryptBlock(counter.data(), y0_encrypted.data());

    // Y[i]: incr(Y[i-1])                       // for i = 1, ..., n
    // C[i]: P[i] XOR E(K, Y[i])                // for i = 1, ..., n - 1
    // C*[n]: P*[n] XOR MSB[u](E(K, Y[n]))      // u - number of bits in final block
    const size_t len = data.length();
    ByteBuffer out(data.size());
    aesKey.ctrXor(counter.data(), data.data(), out.data(), len);
    out.skipWrite(len);

    // T: MSB[t](GHASH(H,A,C) XOR E(K, Y[0]))
    DataBlock16 x = {};
    ghashAll(hashKey, acc.data(), acc.length(), out.data(), len, x.data());
    xorBlocks(x, y0_encrypted, tag);

    return out;
}

ByteBuffer aes_gcm::encrypt(const ByteBuffer &data, const ByteBuffer &key, const ByteBuffer &iv)
{
    Tag t = {};
    return encrypt(data, key, iv, t);
}

ByteBuffer aes_gcm::decrypt(const ByteBuffer &data,
                            const ByteBuffer &key,
                            const ByteBuffer &iv,
                            const ByteBuffer &tag,
                            const ByteBuffer &acc)
{
    if (key.size() != 16u && key.size() != 32u) {
        LOG_ERROR_STATIC("AES-GCM key of " << key.size() << " bytes, expected 16 or 32");
        return {};
    }

    const AesKey aesKey(key.data(), key.size());

    // H: E(K, 0^128);
    DataBlock16 h = {};
    aesKey.encryptBlock(DataBlock16().data(), h.data());
    const GHashKey hashKey(h.data());

    // Y[0]: IV || 0^31;            // if len(IV) = 96 bits
    // Y[0]: GHASH(H,{},IV);        // otherwise
    DataBlock16 counter = {};
    if (iv.length() == 12u) {
        std::memcpy(counter.data(), iv.data(), 12u);
        counter[15] = 0x01;
    } else {
        ghashAll(hashKey, nullptr, 0, iv.data(), iv.length(), counter.data());
    }

    DataBlock16 y0_encrypted = {};
    aesKey.encryptBlock(counter.data(), y0_encrypted.data());

    const size_t len = data.length();

    // T: MSB[t](GHASH(H,A,C) XOR E(K, Y[0]))
    // The tag is checked before anything is decrypted, and compared without a data-dependent exit.
    if (tag.size()) {
        DataBlock16 deTag = {};
        ghashAll(hashKey, acc.data(), acc.length(), data.data(), len, deTag.data());
        xorBlocks(deTag, y0_encrypted, deTag);
        if (tag.size() != deTag.size() || !sameBytes(deTag.data(), tag.data(), deTag.size())) {
            LOG_ERROR_STATIC("AES-GCM: the tag does not match the data");
            return {};
        }
    }

    // Y[i]: incr(Y[i-1])                       // for i = 1, ..., n
    // C[i]: P[i] XOR E(K, Y[i])                // for i = 1, ..., n - 1
    // C*[n]: P*[n] XOR MSB[u](E(K, Y[n]))      // u - number of bits in final block
    ByteBuffer out(data.size());
    aesKey.ctrXor(counter.data(), data.data(), out.data(), len);
    out.skipWrite(len);

    return out;
}

ByteBuffer aes_gcm::decrypt(const ByteBuffer &data, const ByteBuffer &key, const ByteBuffer &tag)
{
    return decrypt(data, key, {}, tag);
}

#pragma clang diagnostic pop

} // namespace psi::tools::crypt
