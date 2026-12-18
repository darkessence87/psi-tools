#include "psi/test/TestHelper.h"
#include "psi/test/psi_mock.h"

#include "psi/tools/ByteBuffer.h"
#include "psi/tools/crypt/x25519.h"

using namespace psi::tools;
using namespace psi::tools::crypt;
using namespace psi::test;

TEST(x25519_Tests, scalarmult_base)
{
    auto doTest = [](const auto & /*testCaseName*/, const auto &privateKey, const auto &expectedKey) {
        // SCOPED_TRACE(testCaseName);

        ByteBuffer privateKeyBuffer(privateKey, true);
        ByteBuffer publicKeyBuffer(32u);
        x25519::scalarmult_base(publicKeyBuffer.data(), privateKeyBuffer.data());

        EXPECT_EQ(publicKeyBuffer.asHexString(), expectedKey);
    };

    doTest("case 1. sender keys",
           "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
           "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    doTest("case 2. receiver keys",
           "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
           "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    doTest("case 3. client keys",
           "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
           "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254");
    doTest("case 4. server keys",
           "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
           "9fd7ad6dcff4298dd3f96d5b1b2af910a0535b1488d7f8fabb349a982880b615");
}

TEST(x25519_Tests, scalarmult)
{
    auto doTest = [](const auto & /*testCaseName*/, const auto &privateKey, const auto &publicKey, const auto &expectedKey) {
        // SCOPED_TRACE(testCaseName);

        ByteBuffer privateKeyBuffer(privateKey, true);
        ByteBuffer publicKeyBuffer(publicKey, true);
        ByteBuffer sharedKeyBuffer(32u);
        x25519::scalarmult(sharedKeyBuffer.data(), privateKeyBuffer.data(), publicKeyBuffer.data());

        EXPECT_EQ(sharedKeyBuffer.asHexString(), expectedKey);
    };

    doTest("case 1. shared key sender side",
           "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
           "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
           "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    doTest("case 2. shared key receiver side",
           "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
           "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
           "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    doTest("case 3. shared key client side",
           "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
           "9fd7ad6dcff4298dd3f96d5b1b2af910a0535b1488d7f8fabb349a982880b615",
           "df4a291baa1eb7cfa6934b29b474baad2697e29f1f920dcc77c8a0a088447624");
    doTest("case 4. shared key client side",
           "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
           "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254",
           "df4a291baa1eb7cfa6934b29b474baad2697e29f1f920dcc77c8a0a088447624");
}

#include "psi/tools/Encryptor.h"
#include "psi/tools/crypt/random.h"

#include <set>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

TEST(x25519_Tests, iterated_vectors_of_rfc_7748)
{
    // RFC 7748, section 5.2: k = u = 9; then k, u = X25519(k, u), k
    std::array<uint8_t, 32> k = {9};
    std::array<uint8_t, 32> u = {9};
    for (size_t i = 1; i <= 1000u; ++i) {
        std::array<uint8_t, 32> result;
        x25519::scalarmult(result.data(), k.data(), u.data());
        u = k;
        k = result;
        if (i == 1u) {
            EXPECT_EQ(ByteBuffer(static_cast<const uint8_t *>(k.data()), 32u).asHexString(),
                      "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
        }
    }
    EXPECT_EQ(ByteBuffer(static_cast<const uint8_t *>(k.data()), 32u).asHexString(),
              "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
}

TEST(x25519_Tests, fast_and_portable_arithmetic_agree)
{
    // random keys and points, and the points that stress the reduction: 0, 1, p - 1, p, p + 1, 2^255 - 1, all ones
    std::vector<std::array<uint8_t, 32>> points;
    const auto special = [&](uint8_t first, uint8_t middle, uint8_t last) {
        std::array<uint8_t, 32> p;
        p.fill(middle);
        p[0] = first;
        p[31] = last;
        points.push_back(p);
    };
    special(0x00, 0x00, 0x00);
    special(0x01, 0x00, 0x00);
    special(0xec, 0xff, 0x7f);
    special(0xed, 0xff, 0x7f);
    special(0xee, 0xff, 0x7f);
    special(0xff, 0xff, 0x7f);
    special(0xff, 0xff, 0xff);
    for (size_t i = 0; i < 60u; ++i) {
        std::array<uint8_t, 32> p;
        randomBytes(p.data(), 32u);
        points.push_back(p);
    }

    for (const auto &point : points) {
        std::array<uint8_t, 32> scalar;
        randomBytes(scalar.data(), 32u);

        std::array<uint8_t, 32> fast;
        std::array<uint8_t, 32> portable;
        x25519::scalarmult(fast.data(), scalar.data(), point.data());
        x25519::scalarmult_portable(portable.data(), scalar.data(), point.data());
        EXPECT_EQ(ByteBuffer(static_cast<const uint8_t *>(fast.data()), 32u).asHexString(),
                  ByteBuffer(static_cast<const uint8_t *>(portable.data()), 32u).asHexString());
    }
}

TEST(x25519_Tests, generated_keys_are_different_and_agree_on_a_secret)
{
    std::set<std::string> seen;
    for (size_t i = 0; i < 200u; ++i) {
        ByteBuffer publicA(32u), privateA(32u);
        ByteBuffer publicB, privateB; // empty buffers are made big enough
        Encryptor::x25519_generate_keypair(publicA, privateA);
        Encryptor::x25519_generate_keypair(publicB, privateB);
        EXPECT_EQ(publicB.size(), 32u);
        EXPECT_EQ(privateB.size(), 32u);

        EXPECT_TRUE(seen.insert(privateA.asHexString()).second);
        EXPECT_TRUE(seen.insert(privateB.asHexString()).second);
        EXPECT_EQ(Encryptor::x25519_scalarmult_base(privateA).asHexString(), publicA.asHexString());

        const auto secretA = Encryptor::x25519_scalarmult(privateA, publicB);
        const auto secretB = Encryptor::x25519_scalarmult(privateB, publicA);
        EXPECT_EQ(secretA.asHexString(), secretB.asHexString());
        EXPECT_EQ(secretA.size(), 32u);
    }
}

TEST(x25519_Tests, short_keys_are_refused)
{
    const ByteBuffer good(32u);
    const ByteBuffer shortKey(31u);
    const ByteBuffer none;
    EXPECT_EQ(Encryptor::x25519_scalarmult_base(shortKey).size(), 0u);
    EXPECT_EQ(Encryptor::x25519_scalarmult_base(none).size(), 0u);
    EXPECT_EQ(Encryptor::x25519_scalarmult(shortKey, good).size(), 0u);
    EXPECT_EQ(Encryptor::x25519_scalarmult(good, none).size(), 0u);
}

TEST(x25519_Tests, session_keys_come_from_the_system_generator)
{
    // 1000 keys in a row: with rand() seeded by the time in microseconds, keys made within the
    // same microsecond were equal; and every bit must take both values
    std::set<std::string> seen;
    std::array<uint8_t, 32> ones = {};
    std::array<uint8_t, 32> zeros = {};
    for (size_t i = 0; i < 1000u; ++i) {
        const auto key = Encryptor::generateSessionKey();
        EXPECT_EQ(key.size(), 32u);
        EXPECT_EQ(key.length(), 32u);
        EXPECT_TRUE(seen.insert(key.asHexString()).second);
        for (size_t b = 0; b < 32u; ++b) {
            ones[b] |= key.at(b);
            zeros[b] |= uint8_t(~key.at(b));
        }
    }
    for (size_t b = 0; b < 32u; ++b) {
        EXPECT_EQ(ones[b], 0xff);
        EXPECT_EQ(zeros[b], 0xff);
    }
}

#pragma clang diagnostic pop
