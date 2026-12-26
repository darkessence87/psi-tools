#pragma once

#include <array>
#include <cstring>
#include <stdint.h>
#include <string>
#include <type_traits>
#include <vector>

#include "psi/tools/Tools.h"

namespace psi::tools {

/**
 * @brief ByteBuffer class represents a wrapper of C-style 1-byte buffer.
 * Automatically manages memory. Provides interface to read/write/convert operations on a byte buffer.
 * 
 */
class ByteBuffer final
{
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-libc-call"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
public:
    /**
     * @brief Construct a new ByteBuffer object. Default size: 0 bytes.
     * 
     */
    ByteBuffer();

    /**
     * @brief Construct a new ByteBuffer object using provided size.
     * 
     * @param sz number of bytes
     */
    explicit ByteBuffer(size_t sz);

    /**
     * @brief Construct a new ByteBuffer object by moving an existing array into ByteBuffer as r-value.
     * 
     * @param arr existing array
     * @param sz size of existing array
     */
    explicit ByteBuffer(uint8_t &&arr, size_t sz);

    /**
     * @brief Construct a new ByteBuffer object by moving an existing array into ByteBuffer as l-value.
     * 
     * @param arr existing array
     * @param sz size of existing array
     */
    explicit ByteBuffer(uint8_t *arr, size_t sz);

    /**
     * @brief Construct a new ByteBuffer object by copying an existing array into ByteBuffer.
     * 
     * @param arr existing array
     * @param sz size of existing array
     */
    explicit ByteBuffer(const uint8_t *arr, size_t sz);

    /**
     * @brief Construct a new ByteBuffer object by string
     * 
     * @param data string
     * @param isHex if 'true' buffer interprets data as hex input
     * default value: false
     */
    ByteBuffer(const std::string &data, bool isHex = false);

    /**
     * @brief Construct a new ByteBuffer object from another ByteBuffer object.
     * 
     * @param bb another byte buffer
     */
    ByteBuffer(const ByteBuffer &bb);

    /**
     * @brief Construct a new ByteBuffer object by taking over the memory of another one.
     * No copy is made; @p bb is left empty (size 0, no memory).
     *
     * @param bb another byte buffer
     */
    ByteBuffer(ByteBuffer &&bb) noexcept;

    /**
     * @brief Destroy the ByteBuffer object. Free's memory.
     *
     */
    ~ByteBuffer();

    /**
     * @brief Replace existing ByteBuffer object with provided ByteBuffer object.
     *
     * @param bb another byte buffer
     * @return ByteBuffer& reference to existing ByteBuffer object
     */
    ByteBuffer &operator=(const ByteBuffer &bb);

    /**
     * @brief Replace existing ByteBuffer object by taking over the memory of another one.
     * No copy is made; @p bb is left empty (size 0, no memory).
     *
     * @param bb another byte buffer
     * @return ByteBuffer& reference to existing ByteBuffer object
     */
    ByteBuffer &operator=(ByteBuffer &&bb) noexcept;

    /**
     * @brief Append existing ByteBuffer object by another ByteBuffer object.
     * The whole of @p bb (all size() bytes) is appended, whatever its read position; @p bb is not
     * changed (it may be this buffer itself). The write index moves to the new end, the read index
     * stays. Memory grows geometrically, so a series of appends is amortized linear.
     *
     * @param bb another byte buffer
     * @return ByteBuffer& reference to existing ByteBuffer object
     */
    ByteBuffer &operator+=(const ByteBuffer &bb);

    /**
     * @brief Concatenate one ByteBuffer object with another ByteBuffer object.
     * 
     * @param bb another byte buffer
     * @return ByteBuffer new concatenated ByteBuffer object
     */
    ByteBuffer operator+(const ByteBuffer &bb) const;

    /**
     * @brief Clear the data without freeing or resizing the memory.
     * Set the buffer to default state. ByteBuffer might be read/write like after first creation.
     * 
     */
    void clear();

    /**
     * @brief Set the buffer to default state. ByteBuffer might be read/write like after first creation.
     * This method does not change the data already written to buffer.
     * 
     */
    void reset();

    /**
     * @brief Set read index to default value. ByteBuffer might be read like after first creation.
     * This method does not change the data already written to buffer.
     * 
     */
    void resetRead() const;

    /**
     * @brief Set write index to default value. ByteBuffer might be written like after first creation.
     * This method does not change the data already written to buffer.
     * 
     */
    void resetWrite() const;

    /**
     * @brief Give the buffer new memory of exactly @p sz bytes, filled with zeros.
     * The data written before is not kept; read and write indices are set to 0.
     * 
     * @param sz new size in bytes
     */
    void resize(size_t sz);

    /**
     * @brief Write custom data into ByteBuffer.
     * 
     * @tparam T type of custom data
     * @param data custom data
     * @return true if operation is successful, writeIndex is increased by size of custom data type
     * @return false if operation is failed, writeIndex is not changed
     */
    template <typename T>
    bool write(const T &data)
    {
        static_assert(std::is_trivially_copyable_v<T>, "ByteBuffer copies the bytes of T: T must be trivially copyable");
        const auto sz = sizeof(T);
        if (!fits(m_writeIndex, sz)) {
            //LOG_ERROR("Data (size: " << sz << ") cannot be written to buffer. " << (m_bufferSz - m_writeIndex) << " free bytes left. Cannot write!");
            return false;
        }

        std::memcpy(m_buffer + m_writeIndex, &data, sz);
        m_writeIndex += sz;

        return true;
    }

    /**
     * @brief Write custom data into ByteBuffer in opposite endian.
     * 
     * @tparam T type of custom data
     * @param data custom data
     * @return true if operation is successful, writeIndex is increased by size of custom data type
     * @return false if operation is failed, writeIndex is not changed
     */
    template <typename T>
    bool writeSwapped(const T &data)
    {
        return write(swapEndian(data));
    }

    /**
     * @brief Read custom data from ByteBuffer.
     * 
     * @tparam T type of custom data
     * @param data custom data
     * @return true if operation is successful, readIndex is increased by size of custom data type
     * @return false if operation is failed, readIndex is not changed
     */
    template <typename T>
    bool read(T &data) const
    {
        static_assert(std::is_trivially_copyable_v<T>, "ByteBuffer copies the bytes of T: T must be trivially copyable");
        const auto sz = sizeof(T);
        if (!fits(m_readIndex, sz)) {
            //LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex) << " bytes left to reach the end.");
            return false;
        }

        std::memcpy(&data, m_buffer + m_readIndex, sz);
        m_readIndex += sz;

        return true;
    }

    /**
     * @brief Read custom data from ByteBuffer in opposite endian.
     * 
     * @tparam T type of custom data
     * @param data custom data
     * @return true if operation is successful, readIndex is increased by size of custom data type
     * @return false if operation is failed, readIndex is not changed
     */
    template <typename T>
    bool readSwapped(T &data) const
    {
        if (read(data)) {
            data = swapEndian(data);
            return true;
        }

        return false;
    }

    /**
     * @brief Write custom data array into ByteBuffer.
     * 
     * @tparam T type of custom data array
     * @param data custom data array
     * @param N number of elements in a custom data array
     * @return true if operation is successful, writeIndex is increased by total size of custom data type
     * @return false if operation is failed, writeIndex is not changed
     */
    template <typename T>
    bool writeArray(const T *data, const size_t N)
    {
        static_assert(std::is_trivially_copyable_v<T>, "ByteBuffer copies the bytes of T: T must be trivially copyable");
        // N is checked before the multiplication: sizeof(T) * N may wrap around.
        if (m_writeIndex > m_bufferSz || N > (m_bufferSz - m_writeIndex) / sizeof(T)) {
            //LOG_ERROR("Data (size: " << sz << ") cannot be written to buffer. " << (m_bufferSz - m_writeIndex) << " free bytes left. Cannot write!");
            return false;
        }

        const auto sz = sizeof(T) * N;
        if (sz) { // a buffer without memory (moved-from, size 0) has a null pointer
            std::memcpy(m_buffer + m_writeIndex, data, sz);
        }
        m_writeIndex += sz;

        return true;
    }

    /**
     * @brief Read custom data array from ByteBuffer.
     * 
     * @tparam T element type of the data array
     * @tparam N number of elements in the data array
     * @param data reference to the destination array to read into
     * @return true if operation is successful, readIndex is increased by total size of custom data type
     * @return false if operation is failed, readIndex is not changed
     */
    template <typename T, size_t N>
    bool readArray(T (&data)[N]) const
    {
        static_assert(std::is_trivially_copyable_v<T>, "ByteBuffer copies the bytes of T: T must be trivially copyable");
        const auto sz = sizeof(T) * N;
        if (!fits(m_readIndex, sz)) {
            //LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex) << " bytes left to reach the end.");
            return false;
        }

        std::memcpy(&data, m_buffer + m_readIndex, sz);
        m_readIndex += sz;

        return true;
    }

    /**
     * @brief Read @p sz bytes from ByteBuffer into @p data.
     * 
     * @tparam T element type of the destination buffer
     * @param data pointer to the destination buffer
     * @param sz number of bytes to read
     * @return true if operation is successful, readIndex is increased by @p sz
     * @return false if operation is failed, readIndex is not changed
     */
    template <typename T>
    bool readBytes(T *data, const size_t sz) const
    {
        if (!fits(m_readIndex, sz)) {
            //LOG_ERROR("Data (size: " << sz << ") cannot be read. " << (m_bufferSz - m_readIndex) << " bytes left to reach the end.");
            return false;
        }

        if (sz) {
            std::memcpy(data, m_buffer + m_readIndex, sz);
        }
        m_readIndex += sz;

        return true;
    }

    /**
     * @brief Write string data into ByteBuffer.
     * 
     * @param data string data
     * @return true if operation is successful, writeIndex is increased by length of string
     * @return false if operation is failed, writeIndex is not changed
     */
    bool writeString(const std::string &data);

    /**
     * @brief Write string data represented as hex into ByteBuffer.
     * A string of odd length or with a symbol that is no hex digit is refused; nothing is written then.
     * 
     * @param data string data in hex format, for instance "0104fdae00a0"
     * @return true if operation is successful, writeIndex is increased by half length of string
     * @return false if operation is failed, writeIndex is not changed
     */
    bool writeHexString(const std::string &data);

    /**
     * @brief Read string data from ByteBuffer.
     * 
     * @param data reference to string data
     * @param N length of string to be read
     * @return true if operation is successful, readIndex is increased by length of string
     * @return false if operation is failed, readIndex is not changed
     */
    bool readString(std::string &data, const size_t N) const;

    /**
     * @brief Read string data from ByteBuffer until any of delimiters is met.
     * Only the written bytes are read (up to length()), not the unused rest of the memory.
     * 
     * @param data reference to string data
     * @param delimiters list of delimiters. Default: {0x0a, 0x0d, 0x17}
     * @param N number of delimiters in list. Default: 0
     * @return true  if a delimiter was found
     * @return false if end of buffer was reached before a delimiter
     */
    bool readLine(std::string &data, const uint8_t *delimiters = nullptr, size_t N = 0) const;

    /**
     * @brief Read N number of bytes to new ByteBuffer.
     * 
     * @param N number of bytes to be read
     * @return ByteBuffer new ByteBuffer
     */
    ByteBuffer readToByteBuffer(const size_t N) const;

    /**
     * @brief Read N number of bytes to existing ByteBuffer.
     * 
     * @param buffer target buffer
     * @param N number of bytes to be read
     * @return true if operation is successful, readIndex is increased by length of string
     * @return false if operation is failed, readIndex is not changed
     */
    bool readToByteBuffer(ByteBuffer &buffer, const size_t N) const;

    /**
     * @brief Read all bytes left to read (remainingLength()) to existing ByteBuffer.
     * 
     * @param buffer target buffer
     * @return true if operation is successful, readIndex is increased by length of string
     * @return false if operation is failed, readIndex is not changed
     */
    bool readToByteBuffer(ByteBuffer &buffer) const;

    /**
     * @brief Increase readIndex by N.
     * 
     * @param N number of bytes to skip
     * @return true if operation is successful, readIndex is increased by N
     * @return false if operation is failed, readIndex is not changed
     */
    bool skipRead(const size_t N) const;

    /**
     * @brief Increase writeIndex by N.
     * 
     * @param N number of bytes to skip
     * @return true if operation is successful, writeIndex is increased by N
     * @return false if operation is failed, writeIndex is not changed
     */
    bool skipWrite(const size_t N) const;

    /**
     * @brief Return value of specified byte from ByteBuffer.
     * 
     * @param pos position of byte
     * @return uint8_t value
     */
    uint8_t at(const size_t pos) const;

    /**
     * @brief Return a reference to the byte at position @p pos.
     * No bounds checking is performed.
     * 
     * @param pos 0-based position of the byte
     * @return uint8_t& reference to the byte at the given position
     */
    uint8_t& operator[](const size_t pos) const;

    /**
     * @brief Return pointer to memory of buffer.
     * 
     * @return uint8_t* pointer to buffer's data
     */
    uint8_t *data() const;

    /**
     * @brief Convert ByteBuffer to vector of bytes.
     * 
     * @return std::vector<uint8_t> vector of bytes
     */
    std::vector<uint8_t> asVector() const;

    /**
     * @brief Convert ByteBuffer to vector of uint64_t.
     * 
     * @return std::vector<uint64_t> represents full buffer as hexed integers
     */
    std::vector<uint64_t> asHash() const;

    /**
     * @brief Convert ByteBuffer to string in hex format.
     * 
     * @return std::string string in hex format
     */
    std::string asHexString() const;

    /**
     * @brief Convert ByteBuffer to string in hex format more readable for human.
     * Additionally formatted like: "[ 01 04 fd ae 00 a0 ]"
     * 
     * @return std::string string in hex format
     */
    std::string asHexStringFormatted() const;

    /**
     * @brief Convert ByteBuffer to string in a format readable for human.
     * Non-readable symbols are ignored.
     * 
     * @return std::string string in readable format
     */
    std::string asString() const;

    /**
     * @brief Read N elements of type T from the current readIndex into a std::array.
     * 
     * @tparam T element type
     * @tparam N number of elements
     * @return std::array<T, N> array filled with data read from the buffer
     */
    template <typename T, size_t N>
    std::array<T, N> asArray() const
    {
        static_assert(std::is_trivially_copyable_v<T>, "ByteBuffer copies the bytes of T: T must be trivially copyable");
        std::array<T, N> data = {};
        readBytes(data.data(), sizeof(T) * N);
        return data;
    }

    /**
     * @brief Return size of ByteBuffer.
     * Size: memory allocated for buffer.
     * 
     * @return size_t memory allocated for buffer
     */
    size_t size() const;

    /**
     * @brief Return length of data of ByteBuffer.
     * Length: number of bytes written to the buffer.
     * 
     * @return size_t number of bytes written to the buffer
     */
    size_t length() const;

    /**
     * @brief Return remaining length of data of ByteBuffer.
     * Remaining length: number of bytes can be read from buffer.
     * 0 if the read index is already past the written bytes.
     * 
     * @return size_t number of bytes can be read from buffer
     */
    size_t remainingLength() const;

    struct ByteBuffer_Tests;

private:
    /// @brief True if sz bytes starting at index are inside the buffer. Written without a sum, which may wrap around.
    bool fits(size_t index, size_t sz) const
    {
        return index <= m_bufferSz && sz <= m_bufferSz - index;
    }

    size_t m_bufferSz = 0u;
    /// @brief Allocated memory (>= m_bufferSz); grows geometrically only in operator+=.
    size_t m_capacity = 0u;
    uint8_t *m_buffer = nullptr;
    mutable size_t m_readIndex = 0u;
    mutable size_t m_writeIndex = 0u;
#pragma clang diagnostic pop
};

} // namespace psi::tools
