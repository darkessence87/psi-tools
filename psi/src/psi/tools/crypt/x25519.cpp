#include "x25519.h"

#include "random.h"

#include <cstring>

namespace psi::tools::crypt {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

static constexpr std::array<uint8_t, 32> _9 = {9};
const x25519::field_elem x25519::_121665 = {0xdb41, 1};

#if defined(__SIZEOF_INT128__)

// The field 2^255 - 19 in five limbs of 51 bits: a multiplication is 25 products of 64 x 64 -> 128
// bits instead of the 256 products of the 16-limb form below, and the inversion uses the usual
// chain of 254 squarings and 11 multiplications instead of 254 + 252.
namespace {

using u128 = unsigned __int128;

struct Fe {
    uint64_t v[5];
};

constexpr uint64_t MASK51 = (uint64_t(1) << 51) - 1;

inline uint64_t load64(const uint8_t *p)
{
    uint64_t r = 0;
    for (size_t i = 0; i < 8; ++i) {
        r |= uint64_t(p[i]) << (8 * i);
    }
    return r;
}

inline void store64(uint8_t *p, uint64_t v)
{
    for (size_t i = 0; i < 8; ++i) {
        p[i] = uint8_t(v >> (8 * i));
    }
}

inline void feFromBytes(Fe &h, const uint8_t *s)
{
    h.v[0] = load64(s) & MASK51;
    h.v[1] = (load64(s + 6) >> 3) & MASK51;
    h.v[2] = (load64(s + 12) >> 6) & MASK51;
    h.v[3] = (load64(s + 19) >> 1) & MASK51;
    h.v[4] = (load64(s + 24) >> 12) & MASK51; // the top bit of the point is ignored, as RFC 7748 says
}

inline void feAdd(Fe &out, const Fe &a, const Fe &b)
{
    for (size_t i = 0; i < 5; ++i) {
        out.v[i] = a.v[i] + b.v[i];
    }
}

/// out = a - b; 2p is added first so no limb goes below zero (b is a result of a multiplication).
inline void feSub(Fe &out, const Fe &a, const Fe &b)
{
    out.v[0] = a.v[0] + 0xfffffffffffdaull - b.v[0];
    out.v[1] = a.v[1] + 0xffffffffffffeull - b.v[1];
    out.v[2] = a.v[2] + 0xffffffffffffeull - b.v[2];
    out.v[3] = a.v[3] + 0xffffffffffffeull - b.v[3];
    out.v[4] = a.v[4] + 0xffffffffffffeull - b.v[4];
}

inline void feCarry(Fe &out, u128 t0, u128 t1, u128 t2, u128 t3, u128 t4)
{
    t1 += uint64_t(t0 >> 51);
    t2 += uint64_t(t1 >> 51);
    t3 += uint64_t(t2 >> 51);
    t4 += uint64_t(t3 >> 51);
    uint64_t r0 = uint64_t(t0) & MASK51;
    uint64_t r1 = uint64_t(t1) & MASK51;
    const uint64_t r2 = uint64_t(t2) & MASK51;
    const uint64_t r3 = uint64_t(t3) & MASK51;
    const uint64_t r4 = uint64_t(t4) & MASK51;
    r0 += uint64_t(t4 >> 51) * 19u;
    r1 += r0 >> 51;
    r0 &= MASK51;
    out.v[0] = r0;
    out.v[1] = r1;
    out.v[2] = r2;
    out.v[3] = r3;
    out.v[4] = r4;
}

inline void feMul(Fe &out, const Fe &a, const Fe &b)
{
    const uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
    const uint64_t b0 = b.v[0], b1 = b.v[1], b2 = b.v[2], b3 = b.v[3], b4 = b.v[4];
    const uint64_t b1_19 = b1 * 19u, b2_19 = b2 * 19u, b3_19 = b3 * 19u, b4_19 = b4 * 19u;

    const u128 t0 = u128(a0) * b0 + u128(a1) * b4_19 + u128(a2) * b3_19 + u128(a3) * b2_19 + u128(a4) * b1_19;
    const u128 t1 = u128(a0) * b1 + u128(a1) * b0 + u128(a2) * b4_19 + u128(a3) * b3_19 + u128(a4) * b2_19;
    const u128 t2 = u128(a0) * b2 + u128(a1) * b1 + u128(a2) * b0 + u128(a3) * b4_19 + u128(a4) * b3_19;
    const u128 t3 = u128(a0) * b3 + u128(a1) * b2 + u128(a2) * b1 + u128(a3) * b0 + u128(a4) * b4_19;
    const u128 t4 = u128(a0) * b4 + u128(a1) * b3 + u128(a2) * b2 + u128(a3) * b1 + u128(a4) * b0;

    feCarry(out, t0, t1, t2, t3, t4);
}

inline void feSquare(Fe &out, const Fe &a)
{
    const uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
    const uint64_t a0_2 = a0 * 2u, a1_2 = a1 * 2u;
    const uint64_t a3_19 = a3 * 19u, a4_19 = a4 * 19u;

    const u128 t0 = u128(a0) * a0 + u128(a1_2) * a4_19 + u128(a2 * 2u) * a3_19;
    const u128 t1 = u128(a0_2) * a1 + u128(a2 * 2u) * a4_19 + u128(a3) * a3_19;
    const u128 t2 = u128(a0_2) * a2 + u128(a1) * a1 + u128(a3 * 2u) * a4_19;
    const u128 t3 = u128(a0_2) * a3 + u128(a1_2) * a2 + u128(a4) * a4_19;
    const u128 t4 = u128(a0_2) * a4 + u128(a1_2) * a3 + u128(a2) * a2;

    feCarry(out, t0, t1, t2, t3, t4);
}

inline void feSquareTimes(Fe &out, const Fe &a, int times)
{
    feSquare(out, a);
    for (int i = 1; i < times; ++i) {
        feSquare(out, out);
    }
}

inline void feMul121665(Fe &out, const Fe &a)
{
    feCarry(out, u128(a.v[0]) * 121665u, u128(a.v[1]) * 121665u, u128(a.v[2]) * 121665u, u128(a.v[3]) * 121665u,
            u128(a.v[4]) * 121665u);
}

/// Swaps when @p bit is 1, with the same instructions either way.
inline void feSwap(Fe &p, Fe &q, uint64_t bit)
{
    const uint64_t mask = 0u - bit;
    for (size_t i = 0; i < 5; ++i) {
        const uint64_t t = mask & (p.v[i] ^ q.v[i]);
        p.v[i] ^= t;
        q.v[i] ^= t;
    }
}

/// out = z^(p - 2) = 1 / z
void feInvert(Fe &out, const Fe &z)
{
    Fe z2, z9, z11, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t;

    feSquare(z2, z);
    feSquareTimes(t, z2, 2);
    feMul(z9, t, z);
    feMul(z11, z9, z2);
    feSquare(t, z11);
    feMul(z2_5_0, t, z9);

    feSquareTimes(t, z2_5_0, 5);
    feMul(z2_10_0, t, z2_5_0);

    feSquareTimes(t, z2_10_0, 10);
    feMul(z2_20_0, t, z2_10_0);

    feSquareTimes(t, z2_20_0, 20);
    feMul(t, t, z2_20_0);

    feSquareTimes(t, t, 10);
    feMul(z2_50_0, t, z2_10_0);

    feSquareTimes(t, z2_50_0, 50);
    feMul(z2_100_0, t, z2_50_0);

    feSquareTimes(t, z2_100_0, 100);
    feMul(t, t, z2_100_0);

    feSquareTimes(t, t, 50);
    feMul(t, t, z2_50_0);

    feSquareTimes(t, t, 5);
    feMul(out, t, z11);
}

/// The one representation below p, as 32 bytes.
void feToBytes(uint8_t *out, const Fe &in)
{
    uint64_t t0 = in.v[0], t1 = in.v[1], t2 = in.v[2], t3 = in.v[3], t4 = in.v[4];

    const auto carryAndFold = [&]() {
        t1 += t0 >> 51;
        t0 &= MASK51;
        t2 += t1 >> 51;
        t1 &= MASK51;
        t3 += t2 >> 51;
        t2 &= MASK51;
        t4 += t3 >> 51;
        t3 &= MASK51;
        t0 += 19u * (t4 >> 51);
        t4 &= MASK51;
    };
    carryAndFold();
    carryAndFold();

    // now between 0 and 2^255 - 1; adding 19 carries out of the top exactly when the value is >= p
    t0 += 19u;
    carryAndFold();

    // now offset by 19; take it back by adding 2^255 - 19 and dropping bit 255
    t0 += (uint64_t(1) << 51) - 19u;
    t1 += (uint64_t(1) << 51) - 1u;
    t2 += (uint64_t(1) << 51) - 1u;
    t3 += (uint64_t(1) << 51) - 1u;
    t4 += (uint64_t(1) << 51) - 1u;

    t1 += t0 >> 51;
    t0 &= MASK51;
    t2 += t1 >> 51;
    t1 &= MASK51;
    t3 += t2 >> 51;
    t2 &= MASK51;
    t4 += t3 >> 51;
    t3 &= MASK51;
    t4 &= MASK51;

    store64(out, t0 | (t1 << 51));
    store64(out + 8, (t1 >> 13) | (t2 << 38));
    store64(out + 16, (t2 >> 26) | (t3 << 25));
    store64(out + 24, (t3 >> 39) | (t4 << 12));
}

void scalarmultFast(uint8_t *out, const uint8_t *scalar, const uint8_t *point)
{
    uint8_t clamped[32];
    for (size_t i = 0; i < 32; ++i) {
        clamped[i] = scalar[i];
    }
    clamped[0] &= 0xf8;
    clamped[31] = uint8_t((clamped[31] & 0x7f) | 0x40);

    // the same ladder as x25519::scalarmult_portable
    Fe x, a, b, c, d, e, f;
    feFromBytes(x, point);
    b = x;
    a = Fe {{1, 0, 0, 0, 0}};
    c = Fe {{0, 0, 0, 0, 0}};
    d = Fe {{1, 0, 0, 0, 0}};

    for (int i = 254; i >= 0; --i) {
        const uint64_t bit = (clamped[size_t(i) >> 3] >> (i & 7)) & 1u;
        feSwap(a, b, bit);
        feSwap(c, d, bit);
        feAdd(e, a, c);
        feSub(a, a, c);
        feAdd(c, b, d);
        feSub(b, b, d);
        feSquare(d, e);
        feSquare(f, a);
        feMul(a, c, a);
        feMul(c, b, e);
        feAdd(e, a, c);
        feSub(a, a, c);
        feSquare(b, a);
        feSub(c, d, f);
        feMul121665(a, c);
        feAdd(a, a, d);
        feMul(c, c, a);
        feMul(a, d, f);
        feMul(d, b, x);
        feSquare(b, e);
        feSwap(a, b, bit);
        feSwap(c, d, bit);
    }
    feInvert(c, c);
    feMul(a, a, c);
    feToBytes(out, a);
}

} // namespace

#endif // __SIZEOF_INT128__

void x25519::unpack25519(field_elem &out, const uint8_t *in)
{
    for (uint8_t i = 0; i < 16; ++i) {
        out[i] = int64_t(in[0]) | (int64_t(*(in + 1)) << 8);
        in = in + 2;
    }
    out[15] &= 0x7fff;
}

void x25519::carry25519(field_elem &elem)
{
    int64_t carry = 0;
    for (uint8_t i = 0; i < 16; ++i) {
        carry = elem[i] >> 16;
        elem[i] -= carry << 16;
        if (i < 15) {
            elem[i + 1] += carry;
        } else {
            elem[0] += 38 * carry;
        }
    }
}

/* out = a + b */
void x25519::fadd(field_elem &out, const field_elem &a, const field_elem &b)
{
    for (uint8_t i = 0; i < 16; ++i) {
        out[i] = a[i] + b[i];
    }
}

/* out = a - b */
void x25519::fsub(field_elem &out, const field_elem &a, const field_elem &b)
{
    for (uint8_t i = 0; i < 16; ++i) {
        out[i] = a[i] - b[i];
    }
}

/* out = a * b */
void x25519::fmul(field_elem &out, const field_elem &a, const field_elem &b)
{
    std::array<int64_t, 31> product;
    for (uint8_t i = 0; i < 31; ++i) {
        product[i] = 0;
    }
    for (uint8_t i = 0; i < 16; ++i) {
        for (uint8_t j = 0; j < 16; ++j) {
            product[i + j] += a[i] * b[j];
        }
    }
    for (uint8_t i = 0; i < 15; ++i) {
        product[i] += 38 * product[i + 16];
    }
    for (uint8_t i = 0; i < 16; ++i) {
        out[i] = product[i];
    }
    carry25519(out);
    carry25519(out);
}

void x25519::finverse(field_elem &out, const field_elem &in)
{
    field_elem c;
    for (uint8_t i = 0; i < 16; ++i) {
        c[i] = in[i];
    }
    for (int16_t i = 253; i >= 0; i--) {
        fmul(c, c, c);
        if (i != 2 && i != 4) {
            fmul(c, c, in);
        }
    }
    for (uint8_t i = 0; i < 16; ++i) {
        out[i] = c[i];
    }
}

void x25519::swap25519(field_elem &p, field_elem &q, int64_t bit)
{
    const int64_t c = ~(bit - 1);
    int64_t t;
    for (uint8_t i = 0; i < 16; ++i) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void x25519::pack25519(uint8_t *out, const field_elem &in)
{
    int carry;
    field_elem m, t;
    for (uint8_t i = 0; i < 16; ++i) {
        t[i] = in[i];
    }
    carry25519(t);
    carry25519(t);
    carry25519(t);
    for (uint8_t j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (uint8_t i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        carry = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        swap25519(t, m, 1 - carry);
    }
    for (uint8_t i = 0; i < 16; ++i) {
        *out = t[i] & 0xff;
        *(out + 1) = static_cast<uint8_t>(t[i] >> 8);
        out = out + 2;
    }
}

void x25519::scalarmult_base(uint8_t *out, const uint8_t *scalar)
{
    scalarmult(out, scalar, _9.data());
}

void x25519::generate_keypair(uint8_t *pk, uint8_t *sk)
{
    randomBytes(sk, 32u);
    scalarmult_base(pk, sk);
}

void x25519::scalarmult(uint8_t *out, const uint8_t *scalar, const uint8_t *point)
{
#if defined(__SIZEOF_INT128__)
    scalarmultFast(out, scalar, point);
#else
    scalarmult_portable(out, scalar, point);
#endif
}

void x25519::scalarmult_portable(uint8_t *out, const uint8_t *scalar, const uint8_t *point)
{
    std::array<uint8_t, 32> clamped;
    field_elem a, b, c, d, e, f, x;
    for (uint8_t i = 0; i < 32; ++i) {
        clamped[i] = *(scalar + i);
    }
    clamped[0] &= 0xf8;
    clamped[31] = (clamped[31] & 0x7f) | 0x40;
    unpack25519(x, point);
    for (uint8_t i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    int64_t bit;
    for (int16_t i = 254; i >= 0; --i) {
        bit = (clamped[size_t(i) >> 3] >> (i & 7)) & 1;
        swap25519(a, b, bit);
        swap25519(c, d, bit);
        fadd(e, a, c);
        fsub(a, a, c);
        fadd(c, b, d);
        fsub(b, b, d);
        fmul(d, e, e);
        fmul(f, a, a);
        fmul(a, c, a);
        fmul(c, b, e);
        fadd(e, a, c);
        fsub(a, a, c);
        fmul(b, a, a);
        fsub(c, d, f);
        fmul(a, c, _121665);
        fadd(a, a, d);
        fmul(c, c, a);
        fmul(a, d, f);
        fmul(d, b, x);
        fmul(b, e, e);
        swap25519(a, b, bit);
        swap25519(c, d, bit);
    }
    finverse(c, c);
    fmul(a, a, c);
    pack25519(out, a);
}

#pragma clang diagnostic pop

} // namespace psi::tools::crypt
