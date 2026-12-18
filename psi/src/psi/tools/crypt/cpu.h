#pragma once

// Whether the processor has the instructions the fast paths of the ciphers use, and the
// attribute a function needs to be compiled with them while the rest of the library is not.

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__clang__) || defined(__GNUC__))
#define PSI_TOOLS_X86_CRYPTO 1
#define PSI_TOOLS_TARGET_AES __attribute__((target("aes,sse4.1,ssse3,pclmul")))
#define PSI_TOOLS_TARGET_SHA __attribute__((target("sha,sse4.1,ssse3")))
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#else
#define PSI_TOOLS_X86_CRYPTO 0
#endif

namespace psi::tools::crypt::cpu {

struct Features {
    bool aes = false; // AES-NI, PCLMULQDQ, SSSE3, SSE4.1
    bool sha = false; // SHA extensions, SSSE3, SSE4.1
};

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
inline Features detect()
{
    Features f;
#if PSI_TOOLS_X86_CRYPTO
    unsigned int regs1[4] = {0, 0, 0, 0};
    unsigned int regs7[4] = {0, 0, 0, 0};
    unsigned int maxLeaf = 0;
#if defined(_MSC_VER)
    int out[4];
    __cpuid(out, 0);
    maxLeaf = static_cast<unsigned int>(out[0]);
    __cpuid(out, 1);
    for (int i = 0; i < 4; ++i) {
        regs1[i] = static_cast<unsigned int>(out[i]);
    }
    if (maxLeaf >= 7) {
        __cpuidex(out, 7, 0);
        for (int i = 0; i < 4; ++i) {
            regs7[i] = static_cast<unsigned int>(out[i]);
        }
    }
#else
    maxLeaf = __get_cpuid_max(0, nullptr);
    __get_cpuid(1, &regs1[0], &regs1[1], &regs1[2], &regs1[3]);
    if (maxLeaf >= 7) {
        __get_cpuid_count(7, 0, &regs7[0], &regs7[1], &regs7[2], &regs7[3]);
    }
#endif
    const unsigned int ecx = regs1[2];
    const bool pclmul = (ecx & (1u << 1)) != 0;
    const bool ssse3 = (ecx & (1u << 9)) != 0;
    const bool sse41 = (ecx & (1u << 19)) != 0;
    const bool aesni = (ecx & (1u << 25)) != 0;
    const bool shani = (regs7[1] & (1u << 29)) != 0;
    f.aes = aesni && pclmul && ssse3 && sse41;
    f.sha = shani && ssse3 && sse41;
#endif
    return f;
}
#pragma clang diagnostic pop

/// Detected once; cheap to ask afterwards. Tests switch the fast paths off through this to check the
/// portable code on a processor that has the instructions.
Features &mutableFeatures();

inline const Features &features()
{
    return mutableFeatures();
}

} // namespace psi::tools::crypt::cpu
