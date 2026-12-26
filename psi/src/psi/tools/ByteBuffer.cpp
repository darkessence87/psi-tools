#include "psi/tools/ByteBuffer.h"
#include "psi/tools/Tools.h"

#include <algorithm>
#include <array>

#ifdef PSI_LOGGER
#include "psi/logger/Logger.h"
#else
#include <iostream>
#include <sstream>
#define LOG_ERROR(x)                                                                                                   \
    do {                                                                                                               \
        std::ostringstream os;                                                                                         \
        os << x;                                                                                                       \
        std::cout << os.str() << std::endl;                                                                            \
    } while (0)
#endif

namespace psi::tools {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"

ByteBuffer::ByteBuffer()
    : m_bufferSz(0u)
    , m_buffer(new uint8_t[m_bufferSz]())
{
}

ByteBuffer::ByteBuffer(size_t sz)
    : m_bufferSz(sz)
    , m_capacity(sz)
    , m_buffer(new uint8_t[m_bufferSz]())
{
}

ByteBuffer::ByteBuffer(uint8_t &&arr, size_t sz)
    : m_bufferSz(sz)
    , m_capacity(sz)
    , m_buffer(&arr)
    , m_writeIndex(sz)
{
}

ByteBuffer::ByteBuffer(uint8_t *arr, size_t sz)
    : m_bufferSz(sz)
    , m_capacity(sz)
    , m_buffer(arr)
    , m_writeIndex(sz)
{
}

ByteBuffer::ByteBuffer(const uint8_t *arr, size_t sz)
    : ByteBuffer(sz)
{
    writeArray(arr, sz);
}

ByteBuffer::ByteBuffer(const std::string &data, bool isHex)
    : m_bufferSz(data.size() / (isHex ? 2 : 1))
    , m_capacity(m_bufferSz)
    , m_buffer(new uint8_t[m_bufferSz]())
{
    if (isHex) {
        writeHexString(data);
    } else {
        writeString(data);
    }
}

ByteBuffer::ByteBuffer(const ByteBuffer &bb)
    : m_bufferSz(bb.m_bufferSz)
    , m_capacity(bb.m_bufferSz)
    , m_buffer(new uint8_t[m_bufferSz])
    , m_readIndex(bb.m_readIndex)
    , m_writeIndex(bb.m_writeIndex)
{
    if (m_bufferSz) {
        std::memcpy(m_buffer, bb.m_buffer, m_bufferSz);
    }
}

ByteBuffer::ByteBuffer(ByteBuffer &&bb) noexcept
    : m_bufferSz(bb.m_bufferSz)
    , m_capacity(bb.m_capacity)
    , m_buffer(bb.m_buffer)
    , m_readIndex(bb.m_readIndex)
    , m_writeIndex(bb.m_writeIndex)
{
    bb.m_bufferSz = 0;
    bb.m_capacity = 0;
    bb.m_buffer = nullptr;
    bb.m_readIndex = 0;
    bb.m_writeIndex = 0;
}

ByteBuffer::~ByteBuffer()
{
    if (m_buffer) {
        delete[] m_buffer;
        m_buffer = nullptr;
    }
}

ByteBuffer &ByteBuffer::operator=(const ByteBuffer &bb)
{
    if (this == &bb) {
        return *this;
    }

    // Same size: reuse the memory we already own.
    if (!m_buffer || m_bufferSz != bb.m_bufferSz) {
        // New memory first: if it cannot be given, this buffer stays as it was.
        auto *newBuffer = new uint8_t[bb.m_bufferSz];
        delete[] m_buffer;
        m_buffer = newBuffer;
        m_bufferSz = bb.m_bufferSz;
        m_capacity = m_bufferSz;
    }
    if (m_bufferSz) {
        std::memcpy(m_buffer, bb.m_buffer, m_bufferSz);
    }

    m_readIndex = bb.m_readIndex;
    m_writeIndex = bb.m_writeIndex;

    return *this;
}

ByteBuffer &ByteBuffer::operator=(ByteBuffer &&bb) noexcept
{
    if (this == &bb) {
        return *this;
    }

    delete[] m_buffer;

    m_bufferSz = bb.m_bufferSz;
    m_capacity = bb.m_capacity;
    m_buffer = bb.m_buffer;
    m_readIndex = bb.m_readIndex;
    m_writeIndex = bb.m_writeIndex;

    bb.m_bufferSz = 0;
    bb.m_capacity = 0;
    bb.m_buffer = nullptr;
    bb.m_readIndex = 0;
    bb.m_writeIndex = 0;

    return *this;
}

ByteBuffer &ByteBuffer::operator+=(const ByteBuffer &bb)
{
    // Appends the whole of bb (like operator+), without touching bb. It used to read bb from bb's
    // current read position and advance it: appending the same buffer twice found nothing left to
    // read, logged an ERROR and appended zeros.
    const size_t appendSz = bb.m_bufferSz;
    const size_t newBufferSz = m_bufferSz + appendSz;

    if (newBufferSz > m_capacity) {
        // Grow geometrically: a series of appends is amortized O(n) instead of a full copy each.
        const size_t newCapacity = std::max(newBufferSz, m_capacity * 2);
        auto *newBuffer = new uint8_t[newCapacity];
        if (m_bufferSz) {
            std::memcpy(newBuffer, m_buffer, m_bufferSz);
        }
        delete[] m_buffer;
        m_buffer = newBuffer;
        m_capacity = newCapacity;
    }

    if (appendSz) {
        // bb may be *this: its first m_bufferSz bytes are unchanged at this point.
        std::memcpy(m_buffer + m_bufferSz, bb.m_buffer, appendSz);
    }
    m_bufferSz = newBufferSz;
    m_writeIndex = newBufferSz;

    return *this;
}

ByteBuffer ByteBuffer::operator+(const ByteBuffer &bb) const
{
    this->resetRead();
    bb.resetRead();

    // Copied directly, not read through the read index: for a + a the second read found the index
    // at the end, logged an ERROR and left zeros in the second half.
    ByteBuffer newBuffer(this->m_bufferSz + bb.m_bufferSz);
    newBuffer.writeArray(m_buffer, m_bufferSz);
    newBuffer.writeArray(bb.m_buffer, bb.m_bufferSz);
    return newBuffer;
}

void ByteBuffer::clear()
{
    if (m_bufferSz) {
        std::memset(m_buffer, 0, m_bufferSz);
    }
    reset();
}

void ByteBuffer::reset()
{
    resetRead();
    resetWrite();
}

void ByteBuffer::resetRead() const
{
    m_readIndex = 0;
}

void ByteBuffer::resetWrite() const
{
    m_writeIndex = 0;
}

void ByteBuffer::resize(size_t sz)
{
    // New memory first: if it cannot be given, this buffer stays as it was.
    auto *newBuffer = new uint8_t[sz]();
    delete[] m_buffer;
    m_buffer = newBuffer;
    m_bufferSz = sz;
    m_capacity = sz;
    reset();
}

bool ByteBuffer::skipRead(const size_t N) const
{
    if (!fits(m_readIndex, N)) {
        LOG_ERROR("Data (size: " << N << ") cannot be skipped. " << (m_bufferSz - m_readIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    m_readIndex += N;
    return true;
}

bool ByteBuffer::skipWrite(const size_t N) const
{
    if (!fits(m_writeIndex, N)) {
        LOG_ERROR("Data (size: " << N << ") cannot be skipped. " << (m_bufferSz - m_writeIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    m_writeIndex += N;
    return true;
}

uint8_t ByteBuffer::at(const size_t pos) const
{
    if (pos >= m_bufferSz) {
        return '\0';
    }
    return m_buffer[pos];
}

uint8_t &ByteBuffer::operator[](const size_t pos) const
{
    return m_buffer[pos];
}

uint8_t *ByteBuffer::data() const
{
    if (m_bufferSz == 0) {
        return nullptr;
    }

    return m_buffer;
}

std::vector<uint8_t> ByteBuffer::asVector() const
{
    std::vector<uint8_t> result;
    result.resize(m_bufferSz);
    if (m_bufferSz) {
        std::memcpy(result.data(), m_buffer, m_bufferSz);
    }
    return result;
}

std::vector<uint64_t> ByteBuffer::asHash() const
{
    const size_t blocks = m_bufferSz / 8;
    const size_t remain = m_bufferSz % 8;
    std::vector<uint64_t> result;
    result.reserve(blocks + (remain ? 1 : 0));

    const uint8_t *ptr = m_buffer;

    for (size_t b = 0; b < blocks; ++b) {
        uint64_t v = 0;
        for (uint8_t k = 0; k < 8; ++k) {
            v |= uint64_t(ptr[k]) << (8 * k);
        }
        result.emplace_back(v);
        ptr += 8;
    }

    if (remain) {
        uint64_t v = 0;
        for (size_t i = 0; i < remain; ++i) {
            v |= uint64_t(ptr[i]) << (8 * i);
        }
        result.emplace_back(v);
    }

    return result;
}

std::string ByteBuffer::asHexString() const
{
    return tools::to_hex_string(m_buffer, m_bufferSz);
}

std::string ByteBuffer::asHexStringFormatted() const
{
    std::string result;
    result.resize(m_bufferSz * 3 + 3);

    char *dst = result.data();
    size_t index = 0;
    dst[index++] = '[';
    dst[index++] = ' ';
    for (size_t i = 0; i < m_bufferSz; ++i) {
        const uint8_t c = m_buffer[i];
        dst[index++] = g_hex_lookup_table[c >> 4];
        dst[index++] = g_hex_lookup_table[c & 0xf];
        dst[index++] = ' ';
    }
    dst[index++] = ']';

    return result;
}

std::string ByteBuffer::asString() const
{
    std::string result;
    result.reserve(m_bufferSz);

    for (size_t i = 0; i < m_bufferSz; ++i) {
        const uint8_t c = m_buffer[i];
        if ((c >= 0x20 && c <= 0x7e) || c == '\n' || c == '\t' || c == '\r') {
            result.push_back(static_cast<char>(c));
        }
    }

    return result;
}

size_t ByteBuffer::size() const
{
    return m_bufferSz;
}

size_t ByteBuffer::length() const
{
    return m_writeIndex;
}

size_t ByteBuffer::remainingLength() const
{
    return m_writeIndex > m_readIndex ? m_writeIndex - m_readIndex : 0;
}

bool ByteBuffer::writeString(const std::string &data)
{
    const auto sz = data.size();
    if (!fits(m_writeIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be written to buffer. " << (m_bufferSz - m_writeIndex)
                                 << " free bytes left. Cannot write!");
        return false;
    }

    if (sz) {
        std::memcpy(m_buffer + m_writeIndex, data.data(), sz);
    }
    m_writeIndex += sz;

    return true;
}

bool ByteBuffer::writeHexString(const std::string &data)
{
    const size_t input_sz = data.size();
    if ((input_sz & 0x1) != 0) {
        LOG_ERROR("Incorrect hex string size, should be % 2, data:" << data);
        return false;
    }

    const auto sz = input_sz / 2;
    if (!fits(m_writeIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be written to buffer. " << (m_bufferSz - m_writeIndex)
                                 << " free bytes left. Cannot write!");
        return false;
    }

    static constexpr std::array<uint8_t, 256> s_stoul_lookup_table = [] {
        std::array<uint8_t, 256> lut {};
        for (auto &v : lut) {
            v = 0xff;
        }
        for (uint8_t c = '0'; c <= '9'; ++c) {
            lut[c] = c - '0';
        }
        for (uint8_t c = 'a'; c <= 'f'; ++c) {
            lut[c] = c - 'a' + 10;
        }
        for (uint8_t c = 'A'; c <= 'F'; ++c) {
            lut[c] = c - 'A' + 10;
        }
        return lut;
    }();

    // Checked before the first byte is written: a wrong symbol used to give 0xff bytes and 'true'.
    uint8_t wrong = 0;
    for (const char c : data) {
        wrong |= s_stoul_lookup_table[static_cast<uint8_t>(c)];
    }
    if (wrong & 0xf0) {
        LOG_ERROR("Incorrect hex string, there is a symbol that is no hex digit, data:" << data);
        return false;
    }

    for (size_t i = 0; i < input_sz; i += 2) {
        const uint8_t hi = s_stoul_lookup_table[static_cast<uint8_t>(data[i])];
        const uint8_t lo = s_stoul_lookup_table[static_cast<uint8_t>(data[i + 1])];
        m_buffer[m_writeIndex++] = uint8_t(hi << 4) | lo;
    }

    return true;
}

bool ByteBuffer::readString(std::string &data, const size_t N) const
{
    const auto sz = N;
    if (!fits(m_readIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    data.clear();
    data.resize(sz);
    if (sz) {
        std::memcpy(data.data(), m_buffer + m_readIndex, sz);
    }
    m_readIndex += sz;

    return true;
}

bool ByteBuffer::readLine(std::string &data, const uint8_t *delimiters, size_t N) const
{
    constexpr uint8_t delims[3] = {0x0a, 0x0d, 0x17};
    if (!delimiters) {
        delimiters = delims;
        N = 3;
    }
    constexpr size_t BLOCK_SZ = 64u;
    char cache[BLOCK_SZ];
    size_t index = 0;

    data.clear();
    data.reserve(BLOCK_SZ);

    // Only the written bytes: the rest of the memory is no data. It used to be read up to size(),
    // so a half-filled buffer gave its unused zeros as a line.
    const size_t end = std::min(m_writeIndex, m_bufferSz);
    size_t trailedDelimiters = 0;
    while (m_readIndex < end) {
        const uint8_t b = m_buffer[m_readIndex++];
        bool isDelimiter = false;
        for (uint8_t k = 0; k < N; ++k) {
            if (delimiters[k] == b) {
                isDelimiter = true;
                break;
            }
        }
        if (isDelimiter) {
            ++trailedDelimiters;
        } else {
            if (trailedDelimiters) {
                --m_readIndex;
                break;
            }
            cache[index++] = static_cast<char>(b);
            if (index == BLOCK_SZ) {
                data.append(cache, BLOCK_SZ);
                index = 0;
            }
        }
    }
    if (index) {
        data.append(cache, index);
    }

    return remainingLength() > 0;
}

ByteBuffer ByteBuffer::readToByteBuffer(const size_t N) const
{
    const auto sz = N;
    if (!fits(m_readIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex)
                                 << " bytes left to reach the end.");
        return ByteBuffer(0u);
    }

    uint8_t *temp = new uint8_t[sz]();
    if (sz) {
        std::memcpy(temp, m_buffer + m_readIndex, sz);
    }
    m_readIndex += sz;

    return ByteBuffer(std::move(*temp), sz);
}

bool ByteBuffer::readToByteBuffer(ByteBuffer &buffer, const size_t N) const
{
    const auto sz = N;
    if (!fits(m_readIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    if (!buffer.fits(buffer.m_writeIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be written. " << (buffer.m_bufferSz - buffer.m_writeIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    readBytes(buffer.m_buffer + buffer.m_writeIndex, sz);
    buffer.m_writeIndex += sz;

    return true;
}

bool ByteBuffer::readToByteBuffer(ByteBuffer &buffer) const
{
    const auto sz = remainingLength();
    if (!fits(m_readIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    if (!buffer.fits(buffer.m_writeIndex, sz)) {
        LOG_ERROR("Data (size: " << sz << ") cannot be written. " << (buffer.m_bufferSz - buffer.m_writeIndex)
                                 << " bytes left to reach the end.");
        return false;
    }

    readBytes(buffer.m_buffer + buffer.m_writeIndex, sz);
    buffer.m_writeIndex += sz;

    return true;
}

#pragma clang diagnostic pop

} // namespace psi::tools
