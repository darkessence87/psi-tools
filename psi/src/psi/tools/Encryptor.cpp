#include "psi/tools/Encryptor.h"

#include <chrono>

#include "crypt/aes.h"
#include "crypt/aes_gcm.h"
#include "crypt/base64.h"
#include "crypt/random.h"
#include "crypt/sha.h"
#include "crypt/x25519.h"

namespace psi::tools {

ByteBuffer Encryptor::encryptBase64(const ByteBuffer &inputBuffer)
{
    return crypt::base64::encryptBase64(inputBuffer);
}

ByteBuffer Encryptor::decryptBase64(const ByteBuffer &inputBuffer)
{
    return crypt::base64::decryptBase64(inputBuffer);
}

ByteBuffer Encryptor::encryptAes128(const ByteBuffer &inputData, const ByteBuffer &key)
{
    return crypt::aes::encryptAes_impl<4, 10>(inputData, key);
}

ByteBuffer Encryptor::decryptAes128(const ByteBuffer &inputData, const ByteBuffer &key)
{
    return crypt::aes::decryptAes_impl<4, 10>(inputData, key);
}

ByteBuffer Encryptor::encryptAes128Gcm(const ByteBuffer &inputData,
                                       const ByteBuffer &key,
                                       const ByteBuffer &iv,
                                       ByteBuffer &tagBuffer,
                                       const ByteBuffer &acc)
{
    crypt::aes_gcm::Tag tag;
    auto encoded = crypt::aes_gcm::encrypt(inputData, key, iv, tag, acc);
    tagBuffer.write(tag);
    return encoded;
}

ByteBuffer Encryptor::decryptAes128Gcm(const ByteBuffer &inputData,
                                       const ByteBuffer &key,
                                       const ByteBuffer &iv,
                                       const ByteBuffer &tag,
                                       const ByteBuffer &acc)
{
    return crypt::aes_gcm::decrypt(inputData, key, iv, tag, acc);
}

ByteBuffer Encryptor::encryptAes256(const ByteBuffer &inputData, const ByteBuffer &key)
{
    return crypt::aes::encryptAes_impl<8, 14>(inputData, key);
}

ByteBuffer Encryptor::decryptAes256(const ByteBuffer &inputData, const ByteBuffer &key)
{
    return crypt::aes::decryptAes_impl<8, 14>(inputData, key);
}

ByteBuffer Encryptor::sha256(const ByteBuffer &data)
{
    return crypt::sha::encode256(data);
}

ByteBuffer Encryptor::hmac256(const ByteBuffer &key, const ByteBuffer &data)
{
    return crypt::sha::hmac256(key, data);
}

ByteBuffer Encryptor::hkdf256(const ByteBuffer &key, const ByteBuffer &seed, const ByteBuffer &info, size_t len)
{
    return crypt::sha::hkdf256(key, seed, info, len);
}

ByteBuffer Encryptor::hkdf256Expand(const ByteBuffer &prk, const ByteBuffer &info, size_t len)
{
    return crypt::sha::hkdf256Expand(prk, info, len);
}

ByteBuffer Encryptor::hkdf256ExpandLabel(const ByteBuffer &prk, const std::string &label, const ByteBuffer &hash, size_t len)
{
    prk.resetRead();
    hash.resetRead();

    ByteBuffer info(3u + label.size() + 1u + hash.size());
    info.write(uint8_t(0));
    info.write(uint8_t(len));
    info.write(uint8_t(label.size()));
    info.writeString(label);
    info.write(uint8_t(hash.size()));
    hash.readToByteBuffer(info, hash.size());
    return crypt::sha::hkdf256Expand(prk, info, len);
}

ByteBuffer Encryptor::generateSessionKey()
{
    // From the operating system's generator for keys. It used to be rand() seeded with the time:
    // whoever knew roughly when a key was made could try every seed.
    ByteBuffer sessionKey(32u);
    crypt::randomBytes(sessionKey.data(), 32u);
    sessionKey.skipWrite(32u);
    return sessionKey;
}

void Encryptor::x25519_generate_keypair(ByteBuffer &publicKey, ByteBuffer &privateKey)
{
    // a buffer too small for a key (an empty one has no memory at all) is made 32 bytes
    if (publicKey.size() < 32u) {
        publicKey.resize(32u);
    }
    if (privateKey.size() < 32u) {
        privateKey.resize(32u);
    }
    crypt::x25519::generate_keypair(publicKey.data(), privateKey.data());
}

ByteBuffer Encryptor::x25519_scalarmult_base(const ByteBuffer &privateKey)
{
    if (privateKey.size() < 32u) {
        return ByteBuffer(0u);
    }
    ByteBuffer out(32u);
    crypt::x25519::scalarmult_base(out.data(), privateKey.data());
    return out;
}

ByteBuffer Encryptor::x25519_scalarmult(const ByteBuffer &privateKey, const ByteBuffer &publicKey)
{
    if (privateKey.size() < 32u || publicKey.size() < 32u) {
        return ByteBuffer(0u);
    }
    ByteBuffer out(32u);
    crypt::x25519::scalarmult(out.data(), privateKey.data(), publicKey.data());
    return out;
}

} // namespace psi::tools
