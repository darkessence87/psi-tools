#include "random.h"

#include <stdexcept>

#if defined(_WIN32)
#include <Windows.h>

#include <bcrypt.h>
// The library is static: this makes whatever links it pull bcrypt in, with nothing to configure.
#pragma comment(lib, "bcrypt")
#else
#include <cerrno>
#include <cstdio>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

namespace psi::tools::crypt {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

void randomBytes(uint8_t *out, size_t len)
{
    if (!len) {
        return;
    }

#if defined(_WIN32)
    while (len) {
        const ULONG part = len > 0x40000000u ? 0x40000000u : static_cast<ULONG>(len);
        if (BCryptGenRandom(nullptr, out, part, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            throw std::runtime_error("psi::tools: the system gave no random bytes (BCryptGenRandom)");
        }
        out += part;
        len -= part;
    }
#else
#if defined(__linux__)
    while (len) {
        const auto got = getrandom(out, len, 0);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            break; // a kernel without the call: the device below
        }
        out += got;
        len -= static_cast<size_t>(got);
    }
    if (!len) {
        return;
    }
#endif
    std::FILE *device = std::fopen("/dev/urandom", "rb");
    if (!device) {
        throw std::runtime_error("psi::tools: the system gave no random bytes (/dev/urandom)");
    }
    const size_t got = std::fread(out, 1, len, device);
    std::fclose(device);
    if (got != len) {
        throw std::runtime_error("psi::tools: the system gave no random bytes (/dev/urandom)");
    }
#endif
}

#pragma clang diagnostic pop

} // namespace psi::tools::crypt
