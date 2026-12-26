#include "psi/test/TestHelper.h"
#include "psi/test/psi_mock.h"

#include "psi/tools/ByteBuffer.h"

#include <string>
#include <utility>
#include <vector>

using namespace psi::test;
using namespace psi::tools;

struct ByteBuffer::ByteBuffer_Tests {
    static auto readIndex(ByteBuffer &b)
    {
        return b.m_readIndex;
    }
    static auto writeIndex(ByteBuffer &b)
    {
        return b.m_writeIndex;
    }
};

TEST(ByteBuffer_Tests, default_ctor)
{
    ByteBuffer data;
    EXPECT_EQ(data.size(), size_t {0});
    EXPECT_EQ(data.data(), nullptr);

    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), size_t(0));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), size_t(0));
}

TEST(ByteBuffer_Tests, ctor_customSize)
{
    const size_t N = 47u;
    ByteBuffer data(N);
    EXPECT_EQ(data.size(), N);
    EXPECT_NE(data.data(), nullptr);

    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 0u);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), 0u);
}

TEST(ByteBuffer_Tests, ctor_RValuedData)
{
    const size_t N = 47u;
    uint8_t *buffer = new uint8_t[N] {'a', 'b'};
    ByteBuffer data(buffer, N);
    EXPECT_EQ(data.size(), N);
    EXPECT_EQ(data.data(), buffer);
    // delete[] buffer; // generates error because object is moved into the buffer

    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 0u);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), N);
}

TEST(ByteBuffer_Tests, ctor_LValuedData)
{
    const size_t N = 47u;

    {
        // SCOPED_TRACE("// case 1. moved from a stack");

        uint8_t *buffer = new uint8_t[N]();
        ByteBuffer data(buffer, N);
        EXPECT_EQ(data.size(), N);
        EXPECT_EQ(data.data(), buffer);

        for (size_t i = 0; i < N; ++i) {
            EXPECT_EQ(data.at(i), buffer[i]);
        }

        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 0u);
        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), N);

        // delete[] buffer; // generates error because object is moved into the buffer
    }

    {
        // SCOPED_TRACE("// case 2. moved from a temporary");

        ByteBuffer data(new uint8_t[N] {'a', 'b'}, N);
        EXPECT_EQ(data.size(), N);
        EXPECT_NE(data.data(), nullptr);

        EXPECT_EQ(data.at(0), uint8_t('a'));
        EXPECT_EQ(data.at(1), uint8_t('b'));

        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 0u);
        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), N);
    }
}

TEST(ByteBuffer_Tests, ctor_string)
{
    ByteBuffer data("test");
    EXPECT_EQ(data.asString(), "test");

    ByteBuffer hexData("abcdef0123456789", true);
    EXPECT_EQ(hexData.asHexString(), "abcdef0123456789");
}

TEST(ByteBuffer_Tests, dtor)
{
    const size_t N = 47u;

    {
        ByteBuffer data(new uint8_t[N] {'a', 'b'}, N);
    }
}

TEST(ByteBuffer_Tests, ctor_copy)
{
    const size_t N = 47u;

    {
        // SCOPED_TRACE("// case 1. copy to new buffer via ctor");

        ByteBuffer data1(new uint8_t[N] {'a', 'b'}, N);
        ByteBuffer data2(data1);
        EXPECT_EQ(data2.size(), N);
        EXPECT_NE(data2.data(), data1.data());

        EXPECT_EQ(data2.at(0), uint8_t('a'));
        EXPECT_EQ(data2.at(1), uint8_t('b'));

        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data2), ByteBuffer::ByteBuffer_Tests::readIndex(data1));
        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data2), ByteBuffer::ByteBuffer_Tests::writeIndex(data1));
    }

    {
        // SCOPED_TRACE("// case 2. copy to new buffer via operator");

        ByteBuffer data1(new uint8_t[N] {'a', 'b'}, N);
        ByteBuffer data2 = data1;
        EXPECT_EQ(data2.size(), N);
        EXPECT_NE(data2.data(), data1.data());

        EXPECT_EQ(data2.at(0), uint8_t('a'));
        EXPECT_EQ(data2.at(1), uint8_t('b'));

        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data2), ByteBuffer::ByteBuffer_Tests::readIndex(data1));
        EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data2), ByteBuffer::ByteBuffer_Tests::writeIndex(data1));
    }
}

TEST(ByteBuffer_Tests, ctor_copy_operator)
{
    const size_t N = 47u;

    ByteBuffer data1(new uint8_t[N] {'b', 'a', 'c'}, N - 1);
    data1.skipRead(1);

    ByteBuffer data2(new uint8_t[N] {'a', 'b'}, N);
    data2 = data1;

    EXPECT_EQ(data2.size(), N - 1);
    EXPECT_NE(data2.data(), data1.data());

    EXPECT_EQ(data2.at(0), uint8_t('b'));
    EXPECT_EQ(data2.at(1), uint8_t('a'));
    EXPECT_EQ(data2.at(2), uint8_t('c'));

    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data2), ByteBuffer::ByteBuffer_Tests::readIndex(data1));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data2), ByteBuffer::ByteBuffer_Tests::writeIndex(data1));
}

TEST(ByteBuffer_Tests, clear)
{
    const size_t N = 47u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);
    data.skipRead(1);
    data.skipWrite(2);

    data.clear();

    EXPECT_EQ(data.at(0), uint8_t('\0'));
    EXPECT_EQ(data.at(1), uint8_t('\0'));
    EXPECT_EQ(data.at(2), uint8_t('\0'));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 0u);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), 0u);
}

TEST(ByteBuffer_Tests, reset)
{
    const size_t N = 47u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);
    data.skipRead(1);
    data.skipWrite(2);

    data.reset();

    EXPECT_EQ(data.at(0), uint8_t('b'));
    EXPECT_EQ(data.at(1), uint8_t('a'));
    EXPECT_EQ(data.at(2), uint8_t('c'));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 0u);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), 0u);
}

TEST(ByteBuffer_Tests, skipRead)
{
    const size_t N = 3u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);

    EXPECT_EQ(data.skipRead(2), true);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 2u);

    EXPECT_EQ(data.skipRead(2), false);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), 2u);
}

TEST(ByteBuffer_Tests, skipWrite)
{
    const size_t N = 3u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);
    data.reset();

    EXPECT_EQ(data.skipWrite(2), true);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), 2u);

    EXPECT_EQ(data.skipWrite(2), false);
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), 2u);
}

TEST(ByteBuffer_Tests, at)
{
    const size_t N = 3u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);

    EXPECT_EQ(data.at(0), uint8_t('b'));
    EXPECT_EQ(data.at(1), uint8_t('a'));
    EXPECT_EQ(data.at(2), uint8_t('c'));
}

TEST(ByteBuffer_Tests, data)
{
    constexpr size_t N = 3u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);

    const auto dataPtr = data.data();
    for (size_t i = 0; i < N; ++i) {
        EXPECT_EQ(dataPtr[i], data.at(i));
    }
}

TEST(ByteBuffer_Tests, asVector)
{
    const size_t N = 3u;

    ByteBuffer data(new uint8_t[N] {'b', 'a', 'c'}, N);

    const std::vector<uint8_t> expected {'b', 'a', 'c'};
    EXPECT_EQ(expected, data.asVector());
}

TEST(ByteBuffer_Tests, asHash)
{
    const size_t N = 13u;

    ByteBuffer data(new uint8_t[N] {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', '0', '1', '2', '3', '4'}, N);

    // 'a' = 0x61
    // 'b' = 0x62
    // 'c' = 0x63
    // 'd' = 0x64
    // 'e' = 0x65
    // 'f' = 0x66
    // 'g' = 0x67
    // 'h' = 0x68
    // '0' = 0x30
    // '1' = 0x31
    // '2' = 0x32
    // '3' = 0x33
    // '4' = 0x34
    // 0: uint64_t = 'h' 'g' 'f' 'e' 'd' 'c' 'b' 'a' = 0x 68 67 66 65 64 63 62 61 = 7'523'094'288'207'667'809
    // 1: uint64_t = '4' '3' '2' '1' '0' = 0x 34 33 32 31 30 = 224'197'226'800
    const std::vector<uint64_t> expected {7'523'094'288'207'667'809, 224'197'226'800};
    EXPECT_EQ(expected, data.asHash());
}

TEST(ByteBuffer_Tests, asHexString)
{
    const size_t N = 13u;

    ByteBuffer data(new uint8_t[N] {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', '0', '1', '2', '3', '4'}, N);

    // 'a' = 0x61
    // 'b' = 0x62
    // 'c' = 0x63
    // 'd' = 0x64
    // 'e' = 0x65
    // 'f' = 0x66
    // 'g' = 0x67
    // 'h' = 0x68
    // '0' = 0x30
    // '1' = 0x31
    // '2' = 0x32
    // '3' = 0x33
    // '4' = 0x34
    const std::string expected {"61626364656667683031323334"};
    EXPECT_EQ(expected, data.asHexString());
}

TEST(ByteBuffer_Tests, asHexStringFormatted)
{
    const size_t N = 13u;

    ByteBuffer data(new uint8_t[N] {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', '0', '1', '2', '3', '4'}, N);

    // 'a' = 0x61
    // 'b' = 0x62
    // 'c' = 0x63
    // 'd' = 0x64
    // 'e' = 0x65
    // 'f' = 0x66
    // 'g' = 0x67
    // 'h' = 0x68
    // '0' = 0x30
    // '1' = 0x31
    // '2' = 0x32
    // '3' = 0x33
    // '4' = 0x34
    const std::string expected {"[ 61 62 63 64 65 66 67 68 30 31 32 33 34 ]"};
    EXPECT_EQ(expected, data.asHexStringFormatted());
}

TEST(ByteBuffer_Tests, asString)
{
    const size_t N = 13u;

    ByteBuffer data(new uint8_t[N] {'a', 'b', '\u0023', 'd', '\0', '\7', 'g', '\n', '\r', '1', '\\', '\t', '4'}, N);

    // 'a' = 0x61
    // 'b' = 0x62
    // 'c' = 0x63
    // 'd' = 0x64
    // 'e' = 0x65
    // 'f' = 0x66
    // 'g' = 0x67
    // 'h' = 0x68
    // '0' = 0x30
    // '1' = 0x31
    // '2' = 0x32
    // '3' = 0x33
    // '4' = 0x34
    const std::string expected {"ab#dg\n\r1\\\t4"};
    EXPECT_EQ(expected, data.asString());
}

TEST(ByteBuffer_Tests, asArray)
{
    const size_t N = 13u;

    ByteBuffer data(new uint8_t[N] {'a', 'b', '\u0023', 'd', '\0', '\7', 'g', '\n', '\r', '1', '\\', '\t', '4'}, N);
    const auto test = data.asArray<uint8_t, 13>();

    // 'a' = 0x61
    // 'b' = 0x62
    // 'c' = 0x63
    // 'd' = 0x64
    // 'e' = 0x65
    // 'f' = 0x66
    // 'g' = 0x67
    // 'h' = 0x68
    // '0' = 0x30
    // '1' = 0x31
    // '2' = 0x32
    // '3' = 0x33
    // '4' = 0x34
    const std::array<uint8_t, 13> expected {'a', 'b', '\u0023', 'd', '\0', '\7', 'g', '\n', '\r', '1', '\\', '\t', '4'};
    for (size_t index = 0; index < N; ++index) {
        EXPECT_EQ(expected.at(index), test.at(index));
    }
}

TEST(ByteBuffer_Tests, size)
{
    const size_t N = 13u;

    ByteBuffer data(new uint8_t[N] {'a', 'b', 'c'}, N);
    EXPECT_EQ(data.size(), N);
}

TEST(ByteBuffer_Tests, length)
{
    ByteBuffer data(20);
    data.write(uint16_t(20));
    EXPECT_EQ(data.length(), size_t {2});
}

TEST(ByteBuffer_Tests, remaininglength)
{
    ByteBuffer data(20);
    data.write(uint64_t(20));
    data.write(uint64_t(20));
    EXPECT_EQ(data.remainingLength(), size_t {16});
    data.skipRead(8);
    EXPECT_EQ(data.remainingLength(), size_t {8});
    data.skipRead(8);
    EXPECT_EQ(data.remainingLength(), size_t {0});
}

TEST(ByteBuffer_Tests, writeString)
{
    const size_t N = 10u;
    ByteBuffer data(N);

    EXPECT_EQ(data.writeString("abcdefghijkl"), false);
    EXPECT_EQ(data.writeString("abcdefghij"), true);
    EXPECT_EQ(data.asString(), "abcdefghij");
}

TEST(ByteBuffer_Tests, writeHexString)
{
    const size_t N = 10u;
    ByteBuffer data(N);

    EXPECT_EQ(data.writeHexString("abcdef010203407f7f7fff"), false);
    EXPECT_EQ(data.writeHexString("abcdef010203407f7f7"), false);
    EXPECT_EQ(data.writeHexString("abcdef0102030405067f"), true);
    EXPECT_EQ(data.asHexString(), "abcdef0102030405067f");
}

TEST(ByteBuffer_Tests, readString)
{
    const size_t N = 10u;
    ByteBuffer data(N);
    data.writeString("abcdefghij");

    std::string str;
    EXPECT_EQ(data.readString(str, 11u), false);
    EXPECT_EQ(data.readString(str, 4u), true);
    EXPECT_EQ(str, "abcd");
}

TEST(ByteBuffer_Tests, readLine)
{
    using Expected = std::vector<std::string>;
    using Delims = std::vector<uint8_t>;
    auto doTest = [](const auto &testCaseName, const auto &dataHex, const Expected &expected, const Delims &delims = {}) {
        // SCOPED_TRACE(testCaseName);

        ByteBuffer data(dataHex, true);
        Expected lines;
        std::string line;
        if (delims.empty()) {
            while (data.readLine(line) || !line.empty()) {
                lines.emplace_back(line);
            }
        } else {
            while (data.readLine(line, delims.data(), delims.size()) || !line.empty()) {
                lines.emplace_back(line);
            }
        }
        EXPECT_EQ(lines, expected);
    };

    doTest("case 1. Header delimiter", "0d616263", {std::string{}, "abc"});
    doTest("case 2. Trailed delimiter", "6162630a", {"abc"});
    doTest("case 3. Trailed delimiters", "0d61620d170a630a", {std::string{}, "ab", "c"});
    doTest("case 4. Middle delimiter", "61620d63", {"ab", "c"});
    doTest("case 5. Mixed delimiters", "0d61620d630d", {std::string{}, "ab", "c"});
    doTest("case 6. No delimiters", "616263", {"abc"});
    doTest("case 7. Only delimiters", "0a0d", {});
    doTest("case 8. Empty buffer", std::string{}, {});
    doTest("case 9. Custom delimiters", "6162636465666768", {"a", "c", "e", "g"}, {0x62, 0x64, 0x66, 0x68});
}

TEST(ByteBuffer_Tests, readToByteBuffer)
{
    const size_t N = 10u;
    ByteBuffer data(N);
    data.writeString("abcdefghij");

    ByteBuffer data2 = data.readToByteBuffer(15u);
    EXPECT_EQ(data2.size(), 0u);

    data2 = data.readToByteBuffer(5u);
    ASSERT_EQ(data2.size(), 5u);
    EXPECT_EQ(data2.asString(), "abcde");
}

TEST(ByteBuffer_Tests, write)
{
    const size_t N = 10u;
    ByteBuffer data(N);

    // write uint16_t, success
    EXPECT_EQ(data.write(uint16_t(10u)), true);
    // write uint64_t, success
    EXPECT_EQ(data.write(uint64_t(10u)), true);
    // write uint8_t, failed because buffer is full
    EXPECT_EQ(data.write(uint8_t(10u)), false);
}

TEST(ByteBuffer_Tests, writeSwapped)
{
    const size_t N = 10u;
    ByteBuffer data(N);

    // write uint16_t, success
    EXPECT_EQ(data.writeSwapped(uint16_t(10u)), true);
    uint16_t a;
    data.read(a);
    EXPECT_EQ(a, 2560u);
    // write uint64_t, success
    EXPECT_EQ(data.writeSwapped(uint64_t(10u)), true);
    uint64_t b;
    data.read(b);
    EXPECT_EQ(b, 720'575'940'379'279'360u);
    // write uint8_t, failed because buffer is full
    EXPECT_EQ(data.writeSwapped(uint8_t(10u)), false);
}

TEST(ByteBuffer_Tests, read)
{
    const size_t N = 10u;
    ByteBuffer data(N);
    data.write(uint16_t(10u));
    data.write(uint64_t(10u));

    // read uint16_t, success
    uint16_t a;
    EXPECT_EQ(data.read(a), true);
    EXPECT_EQ(a, 10u);
    // read uint64_t, success
    uint64_t b;
    EXPECT_EQ(data.read(b), true);
    EXPECT_EQ(b, 10u);
    // read uint8_t, failed because nothing to read
    uint8_t c;
    EXPECT_EQ(data.read(c), false);
}

TEST(ByteBuffer_Tests, readSwapped)
{
    const size_t N = 10u;
    ByteBuffer data(N);
    data.write(uint16_t(10u));
    data.write(uint64_t(10u));

    // read uint16_t, success
    uint16_t a;
    EXPECT_EQ(data.readSwapped(a), true);
    EXPECT_EQ(a, 2560u);
    // read uint64_t, success
    uint64_t b;
    EXPECT_EQ(data.readSwapped(b), true);
    EXPECT_EQ(b, 720'575'940'379'279'360u);
    // read uint8_t, failed because nothing to read
    uint8_t c;
    EXPECT_EQ(data.readSwapped(c), false);
}

TEST(ByteBuffer_Tests, writeArray)
{
    const size_t N = 10u;
    ByteBuffer data(N);

    // write uint16_t[2], success
    uint16_t a[2] {10u, 12u};
    EXPECT_EQ(data.writeArray(a, 2), true);
    // write uint64_t[1], failed because array does not match free space of buffer
    uint64_t b[1] {10u};
    EXPECT_EQ(data.writeArray(b, 1), false);
    // write uint8_t[7], failed because array does not match free space of buffer
    uint8_t c[7] = {};
    EXPECT_EQ(data.writeArray(c, 7), false);
    // write uint8_t[6], success
    uint8_t d[6] = {};
    EXPECT_EQ(data.writeArray(d, 6), true);
    EXPECT_EQ(data.asHexString(), "0a000c00000000000000");

    // ByteBuffer data2(N);
    // uint16_t e[2] {11u, 13u};
    // EXPECT_EQ(data2.writeArray(e), true);
    // EXPECT_EQ(data2.asHexString(), "0b000d00000000000000");
}

TEST(ByteBuffer_Tests, readArray)
{
    const size_t N = 10u;
    ByteBuffer data(N);
    data.writeString("0123456789");

    /*
    '0' = 0x30
    '1' = 0x31
    '2' = 0x32
    '3' = 0x33
    '4' = 0x34
    '5' = 0x35
    '6' = 0x36
    '7' = 0x37
    '8' = 0x38
    '9' = 0x39
    */

    // read uint8_t[3], success
    uint8_t a[3];
    EXPECT_EQ(data.readArray(a), true);
    EXPECT_EQ(a[0], uint8_t('0'));
    EXPECT_EQ(a[1], uint8_t('1'));
    EXPECT_EQ(a[2], uint8_t('2'));
    // read uint16_t[3], success
    uint16_t b[3];
    EXPECT_EQ(data.readArray(b), true);
    EXPECT_EQ(b[0], 13363); // 0x34 << 8 | 0x33
    EXPECT_EQ(b[1], 13877); // 0x36 << 8 | 0x35
    EXPECT_EQ(b[2], 14391); // 0x38 << 8 | 0x37
    // read uint8_t[2], failed because requsted data size is larger than left for reading in buffer
    uint8_t c[2];
    EXPECT_EQ(data.readArray(c), false);
}

TEST(ByteBuffer_Tests, readBytes)
{
    ByteBuffer data1(20);
    data1.writeString("123456789a");
    uint8_t data2[10];
    data1.readBytes(data2, 5);
    EXPECT_EQ(data2[0], uint8_t('1'));
    EXPECT_EQ(data2[1], uint8_t('2'));
    EXPECT_EQ(data2[2], uint8_t('3'));
    EXPECT_EQ(data2[3], uint8_t('4'));
    EXPECT_EQ(data2[4], uint8_t('5'));
}

TEST(ByteBuffer_Tests, readToByteBuffer_2)
{
    {
        // SCOPED_TRACE("// case 1. srcBuff no read bytes available");

        ByteBuffer srcBuff("0123456789");
        ByteBuffer tarBuff(20);
        EXPECT_EQ(false, srcBuff.readToByteBuffer(tarBuff, 11));
    }

    {
        // SCOPED_TRACE("// case 2. tarBuff no write space available");

        ByteBuffer srcBuff("0123456789a");
        ByteBuffer tarBuff(20);
        tarBuff.writeString("0123456789");
        EXPECT_EQ(false, srcBuff.readToByteBuffer(tarBuff, 11));
    }

    {
        // SCOPED_TRACE("// case 3. success");

        ByteBuffer srcBuff("0123456789a");
        ByteBuffer tarBuff(20);
        EXPECT_EQ(true, srcBuff.readToByteBuffer(tarBuff, 5));
        EXPECT_EQ(tarBuff.asString(), "01234");
    }
}

TEST(ByteBuffer_Tests, performance)
{
    TestHelper::timeFn(
        "writeString small (64 bytes)",
        []() {
            ByteBuffer buff(4096u);
            buff.writeString("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        },
        100000);

    TestHelper::timeFn(
        "writeString medium (2048 bytes)",
        []() {
            ByteBuffer buff(4096u);
            buff.writeString("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                             "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        },
        100000);

    TestHelper::timeFn(
        "writeHexString small (64 bytes)",
        []() {
            ByteBuffer buff(4096u);
            buff.writeHexString("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        },
        100000);

    TestHelper::timeFn(
        "writeHexString medium (2048 bytes)",
        []() {
            ByteBuffer buff(4096u);
            buff.writeHexString("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        },
        100000);

    TestHelper::timeFn(
        "readLine small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            std::string data;
            while (buff.readLine(data))
                ;
        },
        100000);

    TestHelper::timeFn(
        "readLine medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            std::string data;
            while (buff.readLine(data))
                ;
        },
        100000);

    TestHelper::timeFn(
        "readString small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            std::string data;
            buff.readString(data, 64);
        },
        100000);

    TestHelper::timeFn(
        "readString medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            std::string data;
            buff.readString(data, 2048);
        },
        100000);

    TestHelper::timeFn(
        "asVector small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            buff.asVector();
        },
        100000);

    TestHelper::timeFn(
        "asVector medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            buff.asVector();
        },
        100000);

    TestHelper::timeFn(
        "asHash small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            buff.asHash();
        },
        100000);

    TestHelper::timeFn(
        "asHash medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            buff.asHash();
        },
        100000);

    TestHelper::timeFn(
        "asHexString small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            buff.asHexString();
        },
        100000);

    TestHelper::timeFn(
        "asHexString medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            buff.asHexString();
        },
        100000);

    TestHelper::timeFn(
        "asHexStringFormatted small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            buff.asHexStringFormatted();
        },
        100000);

    TestHelper::timeFn(
        "asHexStringFormatted medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            buff.asHexStringFormatted();
        },
        100000);

    TestHelper::timeFn(
        "asString small (64 bytes)",
        []() {
            ByteBuffer buff("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc");
            buff.asString();
        },
        100000);

    TestHelper::timeFn(
        "asString medium (2048 bytes)",
        []() {
            ByteBuffer buff(
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n"
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\ncd");
            buff.asString();
        },
        100000);
}

TEST(ByteBuffer_Tests, copy_assignment_self)
{
    ByteBuffer data(new uint8_t[3] {'x', 'y', 'z'}, 3);
    data.skipWrite(3);
    data = data; // self-assignment: must be a no-op
    EXPECT_EQ(data.size(), 3u);
    EXPECT_EQ(data.at(0), uint8_t('x'));
}

TEST(ByteBuffer_Tests, operator_plus_equals)
{
    ByteBuffer a(3u);
    a.writeString("abc");
    ByteBuffer b(3u);
    b.writeString("def");

    a += b;

    EXPECT_EQ(a.size(), 6u);
    a.resetRead();
    std::string result;
    a.readString(result, 6u);
    EXPECT_EQ(result, "abcdef");
}

TEST(ByteBuffer_Tests, at_out_of_bounds_returns_zero)
{
    ByteBuffer data(new uint8_t[3] {'a', 'b', 'c'}, 3);
    EXPECT_EQ(data.at(3), uint8_t('\0'));
    EXPECT_EQ(data.at(100), uint8_t('\0'));
}

TEST(ByteBuffer_Tests, readLine_long_line_flushes_cache)
{
    // Line longer than BLOCK_SZ (64) triggers the cache flush path
    std::string longLine(100, 'x');
    ByteBuffer data(100u);
    data.writeString(longLine);

    std::string result;
    data.readLine(result);
    EXPECT_EQ(result.size(), 100u);
    EXPECT_EQ(result, longLine);
}

TEST(ByteBuffer_Tests, readToByteBuffer_no_size_write_overflow)
{
    // readToByteBuffer(ByteBuffer&) no-size overload: target buffer too small
    ByteBuffer src(5u);
    src.writeString("hello");

    ByteBuffer dst(3u); // too small for 5 bytes
    dst.writeString("ab"); // 2 bytes written, only 1 left

    EXPECT_EQ(false, src.readToByteBuffer(dst));
}

TEST(ByteBuffer_Tests, move_ctor_takes_memory_and_empties_source)
{
    ByteBuffer src(std::string("0102030405"), true);
    src.skipRead(2);
    const uint8_t *memory = src.data();

    ByteBuffer dst(std::move(src));

    EXPECT_EQ(dst.data(), memory); // no copy: the very same memory
    EXPECT_EQ(dst.size(), size_t(5));
    EXPECT_EQ(dst.asHexString(), std::string("0102030405"));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(dst), size_t(2));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(dst), size_t(5));

    EXPECT_EQ(src.size(), size_t(0));
    EXPECT_EQ(src.data(), nullptr);
    EXPECT_EQ(src.length(), size_t(0));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(src), size_t(0));
}

TEST(ByteBuffer_Tests, move_assignment_releases_old_memory_and_takes_new)
{
    ByteBuffer dst(std::string("aabb"), true);
    ByteBuffer src(std::string("010203"), true);
    const uint8_t *memory = src.data();

    dst = std::move(src);

    EXPECT_EQ(dst.data(), memory);
    EXPECT_EQ(dst.asHexString(), std::string("010203"));
    EXPECT_EQ(src.size(), size_t(0));
    EXPECT_EQ(src.data(), nullptr);

    // self move-assignment leaves the buffer intact
    ByteBuffer &alias = dst;
    dst = std::move(alias);
    EXPECT_EQ(dst.asHexString(), std::string("010203"));
}

TEST(ByteBuffer_Tests, moved_from_buffer_stays_usable)
{
    ByteBuffer src(std::string("0102"), true);
    ByteBuffer dst(std::move(src));

    // every operation is safe on the empty, memory-less source
    src.clear();
    EXPECT_TRUE(src.asVector().empty());
    EXPECT_EQ(src.asHexString(), std::string());
    EXPECT_FALSE(src.write(uint8_t(1)));
    EXPECT_TRUE(src.writeString(std::string()));
    std::string s;
    EXPECT_TRUE(src.readString(s, 0));
    ByteBuffer copy(src);
    EXPECT_EQ(copy.size(), size_t(0));

    // and it can be reused
    src = ByteBuffer(std::string("ff"), true);
    EXPECT_EQ(src.asHexString(), std::string("ff"));
}

TEST(ByteBuffer_Tests, vector_of_buffers_keeps_contents_when_growing)
{
    std::vector<ByteBuffer> buffers;
    for (uint8_t i = 0; i < 100; ++i) {
        ByteBuffer b(4u);
        b.write(uint32_t(i));
        buffers.push_back(std::move(b));
    }
    for (uint8_t i = 0; i < 100; ++i) {
        uint32_t v = 0;
        buffers[i].resetRead();
        EXPECT_TRUE(buffers[i].read(v));
        EXPECT_EQ(v, uint32_t(i));
    }
}

TEST(ByteBuffer_Tests, copy_assignment_same_size_keeps_indices_and_data)
{
    ByteBuffer dst(std::string("00000000"), true);
    ByteBuffer src(std::string("0a0b0c0d"), true);
    src.skipRead(1);

    dst = src;

    EXPECT_EQ(dst.asHexString(), std::string("0a0b0c0d"));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(dst), size_t(1));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(dst), size_t(4));
    EXPECT_NE(dst.data(), src.data());
}

// Appending the same buffer again used to find its read position at the end, log an ERROR and
// append zeros instead of the data.
TEST(ByteBuffer_Tests, operator_plus_equals_same_buffer_twice)
{
    const ByteBuffer chunk(std::string("0a0b"), true);
    ByteBuffer acc;
    acc += chunk;
    acc += chunk;
    acc += chunk;

    EXPECT_EQ(acc.size(), size_t(6));
    EXPECT_EQ(acc.asHexString(), std::string("0a0b0a0b0a0b"));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(const_cast<ByteBuffer &>(chunk)), size_t(0)); // untouched
}

TEST(ByteBuffer_Tests, operator_plus_equals_ignores_source_read_position)
{
    ByteBuffer src(std::string("010203"), true);
    src.skipRead(2);
    ByteBuffer dst(std::string("ff"), true);
    dst.skipRead(1);

    dst += src;

    EXPECT_EQ(dst.asHexString(), std::string("ff010203"));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(src), size_t(2));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(dst), size_t(1));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(dst), size_t(4));
    EXPECT_EQ(dst.asHexString(), (ByteBuffer(std::string("ff"), true) + ByteBuffer(std::string("010203"), true)).asHexString());
}

TEST(ByteBuffer_Tests, operator_plus_equals_self)
{
    ByteBuffer a(std::string("0102"), true);
    a += a; // grows
    EXPECT_EQ(a.asHexString(), std::string("01020102"));
    a += a;
    EXPECT_EQ(a.asHexString(), std::string("0102010201020102"));
}

TEST(ByteBuffer_Tests, operator_plus_equals_many_appends)
{
    ByteBuffer acc;
    std::string expected;
    for (int i = 0; i < 1000; ++i) {
        const uint8_t v = static_cast<uint8_t>(i);
        ByteBuffer one(1u);
        one.write(v);
        acc += one;
        expected += psi::tools::to_hex_string(const_cast<uint8_t *>(&v), 1);
    }
    EXPECT_EQ(acc.size(), size_t(1000));
    EXPECT_EQ(acc.length(), size_t(1000));
    EXPECT_EQ(acc.asHexString(), expected);

    // reading back works across the appended parts
    acc.resetRead();
    uint8_t first = 0, second = 0;
    EXPECT_TRUE(acc.read(first));
    EXPECT_TRUE(acc.read(second));
    EXPECT_EQ(first, uint8_t(0));
    EXPECT_EQ(second, uint8_t(1));
}

TEST(ByteBuffer_Tests, operator_plus_of_a_buffer_with_itself)
{
    const ByteBuffer a(std::string("abcdef"));
    const ByteBuffer sum = a + a;
    EXPECT_EQ(sum.size(), 12u);
    EXPECT_EQ(sum.length(), 12u);
    EXPECT_EQ(sum.asString(), "abcdefabcdef");
}

// A buffer that is only partly written is the usual receive buffer. readLine used to go on into the
// unused zeros and give them as a line.
TEST(ByteBuffer_Tests, readLine_reads_only_written_bytes)
{
    ByteBuffer data(100u);
    data.writeString("abc\ndef");

    std::vector<std::string> lines;
    std::string line;
    size_t rounds = 0;
    while ((data.readLine(line) || !line.empty()) && rounds < 10) {
        lines.emplace_back(line);
        ++rounds;
    }

    EXPECT_EQ(lines, (std::vector<std::string> {"abc", "def"}));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), size_t(7));
    EXPECT_EQ(data.remainingLength(), size_t(0));
}

TEST(ByteBuffer_Tests, remainingLength_is_zero_when_read_index_is_past_written_bytes)
{
    ByteBuffer data(10u);
    data.writeString("abc");
    EXPECT_TRUE(data.skipRead(5));
    EXPECT_EQ(data.remainingLength(), size_t(0)); // was 2^64 - 2
}

// The checks were "index + size > bufferSize": with a huge size the sum wrapped around and passed.
TEST(ByteBuffer_Tests, huge_sizes_are_refused)
{
    const size_t huge = static_cast<size_t>(-1);

    ByteBuffer data(10u);
    data.writeString("0123");
    EXPECT_TRUE(data.skipRead(4));

    EXPECT_FALSE(data.skipRead(huge - 1));
    EXPECT_FALSE(data.skipWrite(huge - 1));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), size_t(4));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), size_t(4));

    std::string s;
    EXPECT_FALSE(data.readString(s, huge - 1));
    uint8_t bytes[1] = {};
    EXPECT_FALSE(data.readBytes(bytes, huge - 1));
    EXPECT_EQ(data.readToByteBuffer(huge - 1).size(), size_t(0));
    ByteBuffer target(10u);
    EXPECT_FALSE(data.readToByteBuffer(target, huge - 1));

    // sizeof(uint64_t) * N wraps around to 0
    const uint64_t values[1] = {1};
    EXPECT_FALSE(data.writeArray(values, huge / 8 + 1));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), size_t(4));
}

TEST(ByteBuffer_Tests, readToByteBuffer_all_takes_what_is_left_to_read)
{
    ByteBuffer src("0123456789");
    EXPECT_TRUE(src.skipRead(1));
    ByteBuffer dst(20u);

    EXPECT_TRUE(src.readToByteBuffer(dst)); // was refused after any read
    EXPECT_EQ(dst.length(), size_t(9));
    EXPECT_EQ(dst.asString(), "123456789");
    EXPECT_EQ(src.remainingLength(), size_t(0));

    // nothing was read yet: the whole buffer, as before
    ByteBuffer whole("abc");
    ByteBuffer dst2(3u);
    EXPECT_TRUE(whole.readToByteBuffer(dst2));
    EXPECT_EQ(dst2.asString(), "abc");
}

TEST(ByteBuffer_Tests, writeHexString_refuses_symbols_that_are_no_hex_digits)
{
    ByteBuffer data(4u);
    EXPECT_TRUE(data.writeHexString("0a"));

    EXPECT_FALSE(data.writeHexString("zz0g")); // was true, with ff ff written
    EXPECT_FALSE(data.writeHexString("0b0x"));
    EXPECT_FALSE(data.writeHexString(" 1"));
    EXPECT_EQ(data.length(), size_t(1));
    EXPECT_EQ(data.asHexString(), "0a000000"); // nothing was written

    EXPECT_TRUE(data.writeHexString("AbCdEf"));
    EXPECT_EQ(data.asHexString(), "0aabcdef");
}

TEST(ByteBuffer_Tests, resize_gives_zeroed_memory_and_resets_indices)
{
    ByteBuffer data("abcd");
    EXPECT_TRUE(data.skipRead(2));

    data.resize(8u);
    EXPECT_EQ(data.size(), size_t(8));
    EXPECT_EQ(data.asHexString(), "0000000000000000");
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::readIndex(data), size_t(0));
    EXPECT_EQ(ByteBuffer::ByteBuffer_Tests::writeIndex(data), size_t(0));

    data.resize(0u);
    EXPECT_EQ(data.size(), size_t(0));
    EXPECT_FALSE(data.write(uint8_t(1)));
}
