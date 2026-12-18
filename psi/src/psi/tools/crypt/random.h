#pragma once

#include <cstddef>
#include <cstdint>

namespace psi::tools::crypt {

/**
 * @brief Fills @p out with @p len bytes from the operating system's generator for keys
 * (BCryptGenRandom on Windows, getrandom or /dev/urandom elsewhere).
 *
 * @throws std::runtime_error if the system gives no random bytes: a key must never be made
 * from anything weaker.
 */
void randomBytes(uint8_t *out, size_t len);

} // namespace psi::tools::crypt
