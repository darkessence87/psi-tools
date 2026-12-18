#pragma once

#include <cstddef>
#include <cstdint>

namespace psi::tools::crypt {

/**
 * @brief An AES key that is expanded once and then encrypts or decrypts any number of blocks.
 *
 * The step-by-step functions of class aes follow the standard literally (one byte at a time,
 * the round keys computed again for every call); this is what the ciphers use to do the work.
 * With a processor that has AES instructions the blocks are done by them, otherwise by table
 * lookups. Both give the same result.
 */
class AesKey final
{
public:
    /// @param keyLen 16 (AES-128) or 32 (AES-256) bytes
    /// @param forDecrypt also prepare the keys decryptBlock() needs
    AesKey(const uint8_t *key, size_t keyLen, bool forDecrypt = false);

    void encryptBlock(const uint8_t *in, uint8_t *out) const;
    void decryptBlock(const uint8_t *in, uint8_t *out) const;

    /// @brief Counter mode: XOR @p len bytes of @p in with the encrypted counter, which is
    ///        incremented (big-endian, the whole block) before every block.
    void ctrXor(uint8_t counter[16], const uint8_t *in, uint8_t *out, size_t len) const;

    /// @return true if the processor's AES instructions are used.
    static bool usesHardware();

private:
    static constexpr size_t MAX_ROUNDS = 14;

    /// Round keys as bytes, in the order of the standard: (rounds + 1) x 16.
    alignas(16) uint8_t m_encBytes[(MAX_ROUNDS + 1) * 16];
    /// The same for the equivalent inverse cipher (hardware), first to last.
    alignas(16) uint8_t m_decBytes[(MAX_ROUNDS + 1) * 16];
    /// Round keys as big-endian words (tables).
    uint32_t m_enc[(MAX_ROUNDS + 1) * 4];
    uint32_t m_dec[(MAX_ROUNDS + 1) * 4];
    int m_rounds = 0;
};

} // namespace psi::tools::crypt
