// Benchmark of psi-tools: how fast the buffer, the encoders and the ciphers are.
//
//   PSI_EXAMPLE_2_Benchmark [crypt] [buffer] [tools] [http]
//
// Without arguments every part runs. Each line is one operation on data of the given size:
// the time of one call and the megabytes of data it handles per second.

#include "psi/tools/BigInteger.h"
#include "psi/tools/BitSet.h"
#include "psi/tools/ByteBuffer.h"
#include "psi/tools/Encryptor.h"
#include "psi/tools/HttpParser.h"
#include "psi/tools/Tools.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#if defined(__clang__)
// printf with literal formats and the argv of main.
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#endif

using namespace psi::tools;
using Clock = std::chrono::steady_clock;

namespace {

// Something every result goes into, so the compiler cannot drop the work.
uint64_t g_sink = 0;

void keep(const ByteBuffer &b)
{
    g_sink += b.size();
    if (b.size()) {
        g_sink += b.at(0) + b.at(b.size() - 1);
    }
}

void keep(const std::string &s)
{
    g_sink += s.size() + (s.empty() ? 0u : static_cast<uint8_t>(s.back()));
}

ByteBuffer bytes(size_t sz, uint8_t seed = 1)
{
    std::vector<uint8_t> v(sz);
    uint32_t x = 2463534242u + seed;
    for (auto &b : v) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b = static_cast<uint8_t>(x);
    }
    const uint8_t *p = v.data();
    return ByteBuffer(p, sz);
}

std::string text(size_t sz)
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789";
    std::string s(sz, ' ');
    uint32_t x = 88172645u;
    for (auto &c : s) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        c = alphabet[x % (sizeof(alphabet) - 1)];
    }
    return s;
}

/// Runs @p fn for about 0.2 s and prints the time of one call; @p dataSz bytes per call give MB/s.
template <typename Fn>
void measure(const char *what, size_t dataSz, Fn &&fn)
{
    // One call first: it tells how many fit, and warms up.
    auto t = Clock::now();
    fn();
    double one = std::chrono::duration<double>(Clock::now() - t).count();
    size_t rounds = one > 0 ? static_cast<size_t>(0.2 / one) : 1'000'000;
    rounds = (std::max<size_t>)(1, (std::min<size_t>)(rounds, 5'000'000));

    t = Clock::now();
    for (size_t i = 0; i < rounds; ++i) {
        fn();
    }
    one = std::chrono::duration<double>(Clock::now() - t).count() / static_cast<double>(rounds);

    char size[32] = "";
    if (dataSz >= 1024 * 1024) {
        std::snprintf(size, sizeof(size), "%zu MB", dataSz / (1024 * 1024));
    } else if (dataSz >= 1024) {
        std::snprintf(size, sizeof(size), "%zu KB", dataSz / 1024);
    } else if (dataSz) {
        std::snprintf(size, sizeof(size), "%zu B", dataSz);
    }

    if (dataSz) {
        std::printf("%-34s %8s %12.3f us %10.1f MB/s\n", what, size, one * 1e6,
                    static_cast<double>(dataSz) / one / (1024.0 * 1024.0));
    } else {
        std::printf("%-34s %8s %12.3f us\n", what, size, one * 1e6);
    }
    std::fflush(stdout);
}

const size_t SIZES[] = {64, 1024, 64 * 1024, 1024 * 1024};

void benchCrypt()
{
    std::printf("\n== Encoders and ciphers ==\n");
    const ByteBuffer key128 = bytes(16, 7);
    const ByteBuffer key256 = bytes(32, 8);
    const ByteBuffer iv = bytes(12, 9);

    for (size_t sz : SIZES) {
        const ByteBuffer data = bytes(sz);

        measure("base64 encode", sz, [&]() {
            data.resetRead(); // it reads from where the buffer was left
            keep(Encryptor::encryptBase64(data));
        });
        data.resetRead();
        const ByteBuffer b64 = Encryptor::encryptBase64(data);
        measure("base64 decode", sz, [&]() {
            b64.resetRead();
            keep(Encryptor::decryptBase64(b64));
        });

        measure("sha256", sz, [&]() { keep(Encryptor::sha256(data)); });
        measure("hmac256", sz, [&]() { keep(Encryptor::hmac256(key256, data)); });

        measure("aes128 encrypt", sz, [&]() { keep(Encryptor::encryptAes128(data, key128)); });
        const ByteBuffer aes128 = Encryptor::encryptAes128(data, key128);
        measure("aes128 decrypt", sz, [&]() { keep(Encryptor::decryptAes128(aes128, key128)); });

        measure("aes256 encrypt", sz, [&]() { keep(Encryptor::encryptAes256(data, key256)); });
        const ByteBuffer aes256 = Encryptor::encryptAes256(data, key256);
        measure("aes256 decrypt", sz, [&]() { keep(Encryptor::decryptAes256(aes256, key256)); });

        measure("aes128-gcm encrypt", sz, [&]() {
            ByteBuffer tag;
            data.resetRead();
            iv.resetRead();
            keep(Encryptor::encryptAes128Gcm(data, key128, iv, tag));
            keep(tag);
        });
        ByteBuffer tag;
        data.resetRead();
        iv.resetRead();
        const ByteBuffer gcm = Encryptor::encryptAes128Gcm(data, key128, iv, tag);
        measure("aes128-gcm decrypt", sz, [&]() {
            gcm.resetRead();
            iv.resetRead();
            keep(Encryptor::decryptAes128Gcm(gcm, key128, iv, tag));
        });
        std::printf("\n");
    }

    const ByteBuffer seed = bytes(32, 3);
    const ByteBuffer info = bytes(16, 4);
    measure("hkdf256, 32 bytes out", 0, [&]() { keep(Encryptor::hkdf256(key256, seed, info, 32)); });
    measure("hkdf256 expand label", 0, [&]() { keep(Encryptor::hkdf256ExpandLabel(key256, "key", seed, 16)); });

    ByteBuffer publicKey(32);
    ByteBuffer privateKey(32);
    Encryptor::x25519_generate_keypair(publicKey, privateKey);
    measure("x25519 key pair", 0, [&]() {
        ByteBuffer pk(32);
        ByteBuffer sk(32);
        Encryptor::x25519_generate_keypair(pk, sk);
        keep(pk);
    });
    measure("x25519 shared secret", 0, [&]() { keep(Encryptor::x25519_scalarmult(privateKey, publicKey)); });
}

void benchBuffer()
{
    std::printf("\n== ByteBuffer ==\n");
    for (size_t sz : SIZES) {
        const ByteBuffer data = bytes(sz);
        const std::string str = text(sz);
        const std::string hex = data.asHexString();
        std::vector<uint8_t> raw(sz, 0x5a);

        measure("memcpy (for comparison)", sz, [&]() {
            std::vector<uint8_t> copy(sz);
            std::memcpy(copy.data(), raw.data(), sz);
            g_sink += copy[sz - 1];
        });
        measure("from bytes", sz, [&]() {
            const uint8_t *p = raw.data();
            keep(ByteBuffer(p, sz));
        });
        measure("copy", sz, [&]() { keep(ByteBuffer(data)); });
        measure("from string", sz, [&]() { keep(ByteBuffer(str)); });
        measure("from hex string", sz, [&]() { keep(ByteBuffer(hex, true)); });
        measure("asHexString", sz, [&]() { keep(data.asHexString()); });
        measure("asString", sz, [&]() { keep(data.asString()); });
        measure("asVector", sz, [&]() { g_sink += data.asVector().size(); });
        measure("readToByteBuffer(N)", sz, [&]() {
            data.resetRead();
            keep(data.readToByteBuffer(sz));
        });
        measure("a + b", sz, [&]() { keep(data + data); });
        std::printf("\n");
    }

    {
        const ByteBuffer piece = bytes(64);
        measure("64 B appended 1000 times (+=)", 64 * 1000, [&]() {
            ByteBuffer all;
            for (int i = 0; i < 1000; ++i) {
                all += piece;
            }
            keep(all);
        });
    }
    {
        ByteBuffer fields(8 * 1000);
        measure("1000 uint64 written and read", 8 * 1000, [&]() {
            fields.reset();
            for (uint64_t i = 0; i < 1000; ++i) {
                fields.write(i);
            }
            uint64_t v = 0;
            uint64_t sum = 0;
            while (fields.read(v)) {
                sum += v;
            }
            g_sink += sum;
        });
    }
    {
        std::string lines;
        for (int i = 0; i < 1000; ++i) {
            lines += text(60) + "\r\n";
        }
        const ByteBuffer data(lines);
        measure("readLine, 1000 lines of 60", lines.size(), [&]() {
            data.resetRead();
            std::string line;
            size_t n = 0;
            while (data.readLine(line) || !line.empty()) {
                n += line.size();
                if (line.empty()) {
                    break;
                }
            }
            g_sink += n;
        });
    }
}

void benchTools()
{
    std::printf("\n== Tools, BigInteger, BitSet ==\n");
    for (size_t sz : {size_t(64), size_t(64 * 1024)}) {
        std::vector<uint8_t> raw(sz, 0x5a);
        const std::string str = text(sz);
        measure("to_hex_string(bytes)", sz, [&]() { keep(to_hex_string(raw.data(), sz)); });
        measure("to_upper", sz, [&]() { keep(to_upper(str)); });
        measure("utf8_to_wstring", sz, [&]() { g_sink += utf8_to_wstring(str).size(); });
        const std::wstring wide = utf8_to_wstring(str);
        measure("wstring_to_utf8", sz, [&]() { keep(wstring_to_utf8(wide)); });
        measure("parse_to_vector by ' '", sz, [&]() { g_sink += parse_to_vector(str, ' ').size(); });
    }
    {
        std::string headers;
        for (int i = 0; i < 20; ++i) {
            headers += "Header-Name-" + std::to_string(i) + ":value of the header " + std::to_string(i) + "\n";
        }
        measure("parse_to_map, 20 lines", headers.size(), [&]() { g_sink += parse_to_map(headers, ':').size(); });
    }
    measure("to_hex_string(uint64)", 0, [&]() { keep(to_hex_string(uint64_t(0x1234567890abcdefull) + g_sink)); });
    measure("to_iso_8601", 0, [&]() { keep(to_iso_8601(std::chrono::system_clock::now())); });
    measure("from_iso_8601", 0, [&]() {
        g_sink += static_cast<uint64_t>(from_iso_8601("2026-12-18T10:11:12Z").time_since_epoch().count());
    });
    measure("generateTimeStamp", 0, [&]() { keep(generateTimeStamp()); });

    {
        const BigInteger big(std::vector<uint64_t>(16, 0xfedcba9876543210ull));
        measure("BigInteger 1024 bit: a + b", 0, [&]() { keep((big + big).toString()); });
        measure("BigInteger 1024 bit: toString", 0, [&]() { keep(big.toString()); });
        BigInteger sum(1);
        measure("BigInteger 1024 bit: a += b", 0, [&]() {
            sum += big;
            g_sink += 1;
        });
    }
    {
        measure("BitSet 4096: set every bit", 0, [&]() {
            BitSet bits(4096);
            for (size_t i = 0; i < 4096; ++i) {
                bits.set(i, (i & 1) != 0);
            }
            g_sink += bits.test(1) ? 1 : 0;
        });
        BitSet bits(4096);
        for (size_t i = 0; i < 4096; i += 3) {
            bits.set(i);
        }
        measure("BitSet 4096: test every bit", 0, [&]() {
            size_t n = 0;
            for (size_t i = 0; i < 4096; ++i) {
                n += bits.test(i) ? 1 : 0;
            }
            g_sink += n;
        });
        measure("BitSet 4096: toString", 0, [&]() { keep(bits.toString()); });
        measure("BitSet 4096: reverse", 0, [&]() {
            bits.reverse();
            g_sink += 1;
        });
        measure("BitSet 4096: inverse", 0, [&]() {
            bits.inverse();
            g_sink += 1;
        });
    }
}

void benchHttp()
{
    std::printf("\n== HttpParser ==\n");
    for (size_t bodySz : {size_t(1024), size_t(64 * 1024)}) {
        std::ostringstream msg;
        msg << "HTTP/1.1 200 OK\r\n";
        for (int i = 0; i < 12; ++i) {
            msg << "X-Header-" << i << ": value of the header number " << i << "\r\n";
        }
        msg << "Transfer-Encoding: chunked\r\n\r\n";
        const std::string chunk = text(1000);
        size_t written = 0;
        while (written < bodySz) {
            msg << std::hex << chunk.size() << "\r\n" << chunk << "\r\n";
            written += chunk.size();
        }
        msg << "0\r\n\r\n";
        const std::string raw = msg.str();
        const ByteBuffer data(raw);

        measure("chunked message", raw.size(), [&]() {
            data.resetRead();
            std::string header;
            std::map<std::string, std::string> meta;
            size_t remaining = 0;
            std::ostringstream body;
            HttpParser::parseHttpChunkedMessage(data, header, meta, remaining, body);
            g_sink += meta.size() + header.size() + static_cast<size_t>(body.tellp());
        });
        measure("skipToHttpData", raw.size(), [&]() {
            data.resetRead();
            HttpParser::skipToHttpData(data);
            g_sink += data.remainingLength();
        });
    }
}

} // namespace

int main(int argc, char **argv)
{
    std::vector<std::string> parts(argv + 1, argv + argc);
    auto wanted = [&parts](const char *name) {
        return parts.empty() || std::find(parts.begin(), parts.end(), name) != parts.end();
    };

    if (wanted("crypt")) {
        benchCrypt();
    }
    if (wanted("buffer")) {
        benchBuffer();
    }
    if (wanted("tools")) {
        benchTools();
    }
    if (wanted("http")) {
        benchHttp();
    }
    std::printf("\n(checksum %llu)\n", static_cast<unsigned long long>(g_sink));
    return 0;
}
