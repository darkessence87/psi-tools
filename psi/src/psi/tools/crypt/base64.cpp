#include "psi/tools/Encryptor.h"

#include "base64.h"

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

const std::array<uint8_t, 64u> base64::m_base64Table = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M',
                                                        'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
                                                        'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
                                                        'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                                                        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/'};

const uint8_t base64::m_base64Pad = '=';

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

namespace {

constexpr uint8_t INVALID = 0xff;

/// The value of every character, built once: decoding is one lookup per character instead of a
/// chain of range checks (which the processor cannot predict on real data).
struct DecodeTable {
    uint8_t value[256];

    DecodeTable()
    {
        for (auto &v : value) {
            v = INVALID;
        }
        for (size_t i = 0; i < 64u; ++i) {
            value[base64::m_base64Table[i]] = uint8_t(i);
        }
    }
};

const DecodeTable &decodeTable()
{
    static const DecodeTable table;
    return table;
}

} // namespace

ByteBuffer base64::encryptBase64(const ByteBuffer &in)
{
    const size_t inSize = in.size();
    const size_t outSize = ((inSize / 3) + (inSize % 3 > 0)) * 4;
    ByteBuffer out(outSize);
    if (!inSize) {
        return out;
    }

    const uint8_t *src = in.data();
    uint8_t *dst = out.data();
    const uint8_t *table = m_base64Table.data();

    const size_t triples = inSize / 3;
    for (size_t idx = 0; idx < triples; ++idx) {
        const uint32_t temp = (uint32_t(src[0]) << 16) | (uint32_t(src[1]) << 8) | uint32_t(src[2]);
        dst[0] = table[temp >> 18];
        dst[1] = table[(temp >> 12) & 0x3f];
        dst[2] = table[(temp >> 6) & 0x3f];
        dst[3] = table[temp & 0x3f];
        src += 3;
        dst += 4;
    }

    switch (inSize % 3) {
    case 1: {
        const uint32_t temp = uint32_t(src[0]) << 16;
        dst[0] = table[temp >> 18];
        dst[1] = table[(temp >> 12) & 0x3f];
        dst[2] = m_base64Pad;
        dst[3] = m_base64Pad;
        break;
    }
    case 2: {
        const uint32_t temp = (uint32_t(src[0]) << 16) | (uint32_t(src[1]) << 8);
        dst[0] = table[temp >> 18];
        dst[1] = table[(temp >> 12) & 0x3f];
        dst[2] = table[(temp >> 6) & 0x3f];
        dst[3] = m_base64Pad;
        break;
    }
    default:
        break;
    }

    out.skipWrite(outSize);
    in.skipRead(in.remainingLength()); // as before: the input is read to its end
    return out;
}

ByteBuffer base64::decryptBase64(const ByteBuffer &in)
{
    ByteBuffer out(0u);

    const size_t inputLen = in.size();
    if (inputLen % 4 || inputLen == 0) {
        LOG_ERROR_STATIC("Incorrect incoming buffer length: " << inputLen << " for data:" << in.asString());
        return out;
    }

    const uint8_t *src = in.data();

    // '=' may only be the last character or the last two
    size_t padding = 0;
    if (m_base64Pad == src[inputLen - 1]) {
        ++padding;
        if (m_base64Pad == src[inputLen - 2]) {
            ++padding;
        }
    }

    const size_t outSize = ((inputLen / 4) * 3) - padding;
    out.resize(outSize);
    uint8_t *dst = out.data();
    const uint8_t *value = decodeTable().value;

    // every group of four except the last: no padding can be there. The check for an invalid
    // character is gathered over the group, so the loop has one well-predicted branch.
    const size_t fullGroups = inputLen / 4 - 1;
    for (size_t idx = 0; idx < fullGroups; ++idx) {
        const uint8_t a = value[src[0]];
        const uint8_t b = value[src[1]];
        const uint8_t c = value[src[2]];
        const uint8_t d = value[src[3]];
        if ((a | b | c | d) & 0x80) {
            LOG_ERROR_STATIC((src[0] == m_base64Pad || src[1] == m_base64Pad || src[2] == m_base64Pad || src[3] == m_base64Pad
                                  ? "Invalid padding in Base64!"
                                  : "Non-valid character in Base64!"));
            out.resize(0u);
            return out;
        }
        const uint32_t temp = (uint32_t(a) << 18) | (uint32_t(b) << 12) | (uint32_t(c) << 6) | uint32_t(d);
        dst[0] = uint8_t(temp >> 16);
        dst[1] = uint8_t(temp >> 8);
        dst[2] = uint8_t(temp);
        src += 4;
        dst += 3;
    }

    // the last group, with 0, 1 or 2 characters of padding
    uint32_t temp = 0;
    for (size_t q = 0; q < 4u - padding; ++q) {
        const uint8_t v = value[src[q]];
        if (v == INVALID) {
            LOG_ERROR_STATIC((src[q] == m_base64Pad ? "Invalid padding in Base64!" : "Non-valid character in Base64!"));
            out.resize(0u);
            return out;
        }
        temp = (temp << 6) | v;
    }
    switch (padding) {
    case 0:
        dst[0] = uint8_t(temp >> 16);
        dst[1] = uint8_t(temp >> 8);
        dst[2] = uint8_t(temp);
        break;
    case 1:
        dst[0] = uint8_t(temp >> 10);
        dst[1] = uint8_t(temp >> 2);
        break;
    default:
        dst[0] = uint8_t(temp >> 4);
        break;
    }

    out.skipWrite(outSize);
    in.skipRead(in.remainingLength()); // as before: the input is read to its end
    return out;
}

#pragma clang diagnostic pop

} // namespace psi::tools::crypt
