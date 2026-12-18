#include "psi/test/TestHelper.h"
#include "psi/test/psi_mock.h"

#include "psi/tools/crypt/aes.h"
#include "psi/tools/crypt/aes_gcm.h"
#include "psi/tools/crypt/aes_key.h"
#include "psi/tools/crypt/cpu.h"

#include <vector>

using namespace psi::tools;
using namespace psi::tools::crypt;
using namespace psi::test;

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wglobal-constructors"

namespace {

/// Switches the processor's AES instructions off for a scope, so the portable code is what runs.
struct HardwareOff {
    const cpu::Features saved = cpu::features();
    HardwareOff()
    {
        cpu::mutableFeatures() = {};
    }
    ~HardwareOff()
    {
        cpu::mutableFeatures() = saved;
    }
};

/// A copy of the bytes. (ByteBuffer(uint8_t *, size) would take the memory over and free it.)
ByteBuffer copyOf(const uint8_t *data, size_t len)
{
    return ByteBuffer(data, len);
}

std::string hex(const uint8_t *data, size_t len)
{
    return copyOf(data, len).asHexString();
}

/// Reproducible bytes.
std::vector<uint8_t> bytes(size_t n, uint32_t seed)
{
    std::vector<uint8_t> v(n);
    uint32_t s = seed * 2654435761u + 1u;
    for (auto &b : v) {
        s = s * 1664525u + 1013904223u;
        b = uint8_t(s >> 24);
    }
    return v;
}

// The cipher exactly as the standard writes it, from the step functions of class aes.
template <uint8_t Nk, uint8_t Nr>
void referenceEncryptBlock(const uint8_t *key, const uint8_t *in, uint8_t *out)
{
    aes::SubKeys<Nr + 1u> subKeys = {};
    std::vector<uint8_t> keyCopy(key, key + Nk * 4u);
    aes::generateSubKeys_impl<Nk, Nr>(keyCopy.data(), subKeys);

    aes::DataBlock16 block = {};
    aes::writeBlock(in, 16u, block);
    aes::applySubKey(subKeys[0], block);
    for (uint8_t round = 1; round <= Nr; ++round) {
        aes::subBytes(aes::m_sBox, block);
        aes::shiftRows(block);
        if (round != Nr) {
            aes::mixColumns(block);
        }
        aes::applySubKey(subKeys[round], block);
    }
    aes::readBlock(block, out, 16u);
}

void referenceEncryptBlock(const std::vector<uint8_t> &key, const uint8_t *in, uint8_t *out)
{
    if (key.size() == 16u) {
        referenceEncryptBlock<4, 10>(key.data(), in, out);
    } else {
        referenceEncryptBlock<8, 14>(key.data(), in, out);
    }
}

/// GCM written from the specification with the bit-by-bit multiplication.
std::vector<uint8_t> referenceGcm(const std::vector<uint8_t> &key,
                                  const std::vector<uint8_t> &iv12,
                                  const std::vector<uint8_t> &acc,
                                  const std::vector<uint8_t> &plain,
                                  aes_gcm::Tag &tag)
{
    aes_gcm::DataBlock16 zero = {};
    aes_gcm::DataBlock16 h = {};
    referenceEncryptBlock(key, zero.data(), h.data());

    aes_gcm::DataBlock16 counter = {};
    std::memcpy(counter.data(), iv12.data(), 12u);
    counter[15] = 1;
    aes_gcm::DataBlock16 y0 = {};
    referenceEncryptBlock(key, counter.data(), y0.data());

    std::vector<uint8_t> cipher(plain.size());
    for (size_t pos = 0; pos < plain.size(); pos += 16u) {
        aes_gcm::incr(counter);
        aes_gcm::DataBlock16 stream = {};
        referenceEncryptBlock(key, counter.data(), stream.data());
        for (size_t i = 0; i < 16u && pos + i < plain.size(); ++i) {
            cipher[pos + i] = plain[pos + i] ^ stream[i];
        }
    }

    aes_gcm::DataBlock16 x = {};
    const auto hashOn = [&](const std::vector<uint8_t> &data) {
        for (size_t pos = 0; pos < data.size(); pos += 16u) {
            aes_gcm::DataBlock16 block = {};
            for (size_t i = 0; i < 16u && pos + i < data.size(); ++i) {
                block[i] = data[pos + i];
            }
            aes_gcm::xorBlocks(x, block, x);
            aes_gcm::gfMultBlock(x, h, x);
        }
    };
    hashOn(acc);
    hashOn(cipher);
    std::vector<uint8_t> lengths(16u, 0);
    const uint64_t accBits = acc.size() * 8u;
    const uint64_t cipherBits = cipher.size() * 8u;
    for (size_t i = 0; i < 8u; ++i) {
        lengths[7 - i] = uint8_t(accBits >> (8 * i));
        lengths[15 - i] = uint8_t(cipherBits >> (8 * i));
    }
    hashOn(lengths);
    aes_gcm::xorBlocks(x, y0, tag);
    return cipher;
}

void checkBlocks(size_t keyLen)
{
    for (uint32_t n = 0; n < 50u; ++n) {
        const auto key = bytes(keyLen, 100u + n);
        const auto plain = bytes(16u, 200u + n);

        uint8_t expected[16];
        referenceEncryptBlock(key, plain.data(), expected);

        const AesKey aesKey(key.data(), key.size(), true);
        uint8_t encrypted[16];
        aesKey.encryptBlock(plain.data(), encrypted);
        EXPECT_EQ(hex(encrypted, 16u),
                  hex(expected, 16u));

        uint8_t decrypted[16];
        aesKey.decryptBlock(encrypted, decrypted);
        EXPECT_EQ(hex(decrypted, 16u), hex(plain.data(), 16u));
    }
}

void checkGcm(size_t keyLen)
{
    // lengths around the block size and around the four blocks the counter mode does at once
    for (const size_t len : {0u, 1u, 15u, 16u, 17u, 31u, 32u, 63u, 64u, 65u, 127u, 128u, 129u, 255u, 1000u, 4099u}) {
        for (const size_t accLen : {0u, 5u, 16u, 37u}) {
            const auto key = bytes(keyLen, uint32_t(len) + 1u);
            const auto iv = bytes(12u, uint32_t(len) + 7u);
            const auto acc = bytes(accLen, uint32_t(accLen) + 3u);
            const auto plain = bytes(len, uint32_t(len) * 3u + 11u);

            aes_gcm::Tag expectedTag = {};
            const auto expected = referenceGcm(key, iv, acc, plain, expectedTag);

            const ByteBuffer keyBuffer = copyOf(key.data(), key.size());
            const ByteBuffer ivBuffer = copyOf(iv.data(), iv.size());
            const ByteBuffer accBuffer = copyOf(acc.data(), acc.size());
            const ByteBuffer plainBuffer = copyOf(plain.data(), plain.size());

            aes_gcm::Tag tag = {};
            const auto encrypted = aes_gcm::encrypt(plainBuffer, keyBuffer, ivBuffer, tag, accBuffer);
            EXPECT_EQ(encrypted.asHexString(), hex(expected.data(), expected.size()));
            EXPECT_EQ(hex(tag.data(), 16u), hex(expectedTag.data(), 16u));

            const ByteBuffer tagBuffer = copyOf(tag.data(), 16u);
            const auto decrypted = aes_gcm::decrypt(encrypted, keyBuffer, ivBuffer, tagBuffer, accBuffer);
            EXPECT_EQ(decrypted.asHexString(), plainBuffer.asHexString());

            // the same buffer is encrypted again to the same bytes: the input is not consumed
            aes_gcm::Tag tagAgain = {};
            const auto encryptedAgain = aes_gcm::encrypt(plainBuffer, keyBuffer, ivBuffer, tagAgain, accBuffer);
            EXPECT_EQ(encryptedAgain.asHexString(), encrypted.asHexString());

            if (len) {
                // one changed bit anywhere is refused
                ByteBuffer damaged(encrypted);
                damaged[len / 2] ^= 0x10;
                EXPECT_EQ(aes_gcm::decrypt(damaged, keyBuffer, ivBuffer, tagBuffer, accBuffer).size(), 0u);
            }
            ByteBuffer wrongTag(tagBuffer);
            wrongTag[15] ^= 0x01;
            EXPECT_EQ(aes_gcm::decrypt(encrypted, keyBuffer, ivBuffer, wrongTag, accBuffer).size(), 0u);
        }
    }
}

void checkGhash()
{
    for (const size_t len : {1u, 16u, 20u, 160u, 333u}) {
        const auto hBytes = bytes(16u, uint32_t(len) + 40u);
        const auto data = bytes(len, uint32_t(len) + 41u);

        aes_gcm::DataBlock16 h = {};
        std::memcpy(h.data(), hBytes.data(), 16u);

        aes_gcm::DataBlock16 expected = {};
        for (size_t pos = 0; pos < len; pos += 16u) {
            aes_gcm::DataBlock16 block = {};
            for (size_t i = 0; i < 16u && pos + i < len; ++i) {
                block[i] = data[pos + i];
            }
            aes_gcm::xorBlocks(expected, block, expected);
            aes_gcm::gfMultBlock(expected, h, expected);
        }

        aes_gcm::DataBlock16 result = {};
        aes_gcm::ghashBlock(h, data.data(), len, result);
        EXPECT_EQ(hex(result.data(), 16u), hex(expected.data(), 16u));
    }
}

} // namespace

TEST(aes_key_Tests, known_answers_of_the_standard)
{
    // FIPS 197, appendix C
    const auto check = [](const std::string &keyHex, const std::string &cipherHex) {
        const ByteBuffer key(keyHex, true);
        const ByteBuffer plain("00112233445566778899aabbccddeeff", true);
        const AesKey aesKey(key.data(), key.size(), true);
        ByteBuffer encrypted(16u);
        aesKey.encryptBlock(plain.data(), encrypted.data());
        encrypted.skipWrite(16u);
        EXPECT_EQ(encrypted.asHexString(), cipherHex);
        ByteBuffer decrypted(16u);
        aesKey.decryptBlock(encrypted.data(), decrypted.data());
        decrypted.skipWrite(16u);
        EXPECT_EQ(decrypted.asHexString(), plain.asHexString());
    };

    check("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a");
    check("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089");
    {
        HardwareOff off;
        EXPECT_FALSE(AesKey::usesHardware());
        check("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a");
        check("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089");
    }
}

TEST(aes_key_Tests, blocks_match_the_step_by_step_cipher)
{
    checkBlocks(16u);
    checkBlocks(32u);
}

TEST(aes_key_Tests, blocks_match_the_step_by_step_cipher_without_the_processor_instructions)
{
    HardwareOff off;
    checkBlocks(16u);
    checkBlocks(32u);
}

TEST(aes_key_Tests, gcm_matches_the_specification)
{
    checkGcm(16u);
    checkGcm(32u);
}

TEST(aes_key_Tests, gcm_matches_the_specification_without_the_processor_instructions)
{
    HardwareOff off;
    checkGcm(16u);
    checkGcm(32u);
}

TEST(aes_key_Tests, ghash_matches_the_bit_by_bit_multiplication)
{
    checkGhash();
    HardwareOff off;
    checkGhash();
}

TEST(aes_key_Tests, counter_carries_through_the_whole_block)
{
    const auto key = bytes(16u, 5u);
    const auto data = bytes(200u, 6u);
    const AesKey aesKey(key.data(), key.size());

    for (const bool hardware : {true, false}) {
        HardwareOff *off = hardware ? nullptr : new HardwareOff();

        uint8_t counter[16];
        std::memset(counter, 0xff, 16u);
        counter[0] = 0x12;
        std::vector<uint8_t> out(data.size());
        aesKey.ctrXor(counter, data.data(), out.data(), data.size());

        aes_gcm::DataBlock16 expectedCounter;
        expectedCounter.fill(0xff);
        expectedCounter[0] = 0x12;
        std::vector<uint8_t> expected(data.size());
        for (size_t pos = 0; pos < data.size(); pos += 16u) {
            aes_gcm::incr(expectedCounter);
            uint8_t stream[16];
            referenceEncryptBlock(key, expectedCounter.data(), stream);
            for (size_t i = 0; i < 16u && pos + i < data.size(); ++i) {
                expected[pos + i] = data[pos + i] ^ stream[i];
            }
        }
        EXPECT_EQ(hex(out.data(), out.size()), hex(expected.data(), expected.size()));
        EXPECT_EQ(counter[0], 0x13);

        delete off;
    }
}

#pragma clang diagnostic pop
