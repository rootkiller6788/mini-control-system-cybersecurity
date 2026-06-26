/**
 * @file iec62443_crypto.h
 * @brief Cryptographic Primitives for IACS — IEC 62443-3-3 SR 3.x/4.x (L5)
 *
 * Implements lightweight cryptographic operations suitable for
 * industrial embedded environments. Includes:
 *   - AES-256-GCM (authenticated encryption for IACS data)
 *   - HMAC-SHA256 (message integrity for fieldbus and SCADA)
 *   - Key derivation (PBKDF2-based for IACS credential storage)
 *   - CRC-16-IBM (industrial data integrity check)
 *   - Simple challenge-response authentication
 *
 * Knowledge Mapping:
 *   L4 - Engineering Laws: NIST SP 800-38D (GCM), FIPS 198-1 (HMAC)
 *   L5 - Algorithms: AES cipher, SHA-256 hash, PBKDF2
 *   L7 - Applications: Industrial protocol security (DNP3 SA, OPC UA)
 */

#ifndef IEC62443_CRYPTO_H
#define IEC62443_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

#define IEC62443_AES_BLOCK_SIZE  16
#define IEC62443_AES256_KEY_SIZE 32
#define IEC62443_GCM_IV_SIZE     12
#define IEC62443_GCM_TAG_SIZE    16
#define IEC62443_SHA256_SIZE     32
#define IEC62443_HMAC_KEY_SIZE   32
#define IEC62443_PBKDF2_SALT_SIZE 16
#define IEC62443_CRC16_POLY      0x8005

/* ──────────────────────────────────────────────
 * 1. AES-256 — Substitution-Permutation Network
 *
 * Implements the full AES-256 cipher:
 *   - Key expansion (14 rounds, 256-bit key)
 *   - SubBytes, ShiftRows, MixColumns, AddRoundKey
 *   - 14 rounds for AES-256
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t round_keys[60];  /**< 15 round keys × 4 words = 60 for AES-256 */
    int rounds;               /**< 14 for AES-256 */
} iec62443_aes256_ctx_t;

/**
 * @brief Initialize AES-256 context and expand key.
 * @param key 32-byte key material
 * @return 0 on success
 */
int iec62443_aes256_init(iec62443_aes256_ctx_t* ctx, const uint8_t key[32]);

/**
 * @brief Encrypt a single 16-byte block (ECB mode primitive).
 */
void iec62443_aes256_encrypt_block(const iec62443_aes256_ctx_t* ctx,
                                    const uint8_t in[16], uint8_t out[16]);

/**
 * @brief Encrypt data using AES-256-GCM (Galois/Counter Mode).
 *        Produces ciphertext + authentication tag.
 *
 * @param ctx          Initialized AES context
 * @param plaintext    Input data
 * @param plaintext_len Length of input
 * @param iv          12-byte initialization vector (nonce)
 * @param aad         Additional authenticated data (can be NULL)
 * @param aad_len     Length of AAD
 * @param ciphertext   Output: same length as plaintext
 * @param tag          Output: 16-byte authentication tag
 */
void iec62443_aes256_gcm_encrypt(const iec62443_aes256_ctx_t* ctx,
                                  const uint8_t* plaintext, size_t plaintext_len,
                                  const uint8_t iv[IEC62443_GCM_IV_SIZE],
                                  const uint8_t* aad, size_t aad_len,
                                  uint8_t* ciphertext,
                                  uint8_t tag[IEC62443_GCM_TAG_SIZE]);

/**
 * @brief Decrypt and verify AES-256-GCM. Returns 0 on success, -1 if tag mismatch.
 */
int iec62443_aes256_gcm_decrypt(const iec62443_aes256_ctx_t* ctx,
                                 const uint8_t* ciphertext, size_t ciphertext_len,
                                 const uint8_t iv[IEC62443_GCM_IV_SIZE],
                                 const uint8_t* aad, size_t aad_len,
                                 uint8_t* plaintext,
                                 const uint8_t tag[IEC62443_GCM_TAG_SIZE]);

/* ──────────────────────────────────────────────
 * 2. SHA-256 — Merkle-Damgård Construction
 *
 * Used as building block for HMAC and digital signatures.
 * ────────────────────────────────────────────── */

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t buffer[64];
    size_t buffer_used;
} iec62443_sha256_ctx_t;

void iec62443_sha256_init(iec62443_sha256_ctx_t* ctx);
void iec62443_sha256_update(iec62443_sha256_ctx_t* ctx,
                             const uint8_t* data, size_t len);
void iec62443_sha256_final(iec62443_sha256_ctx_t* ctx,
                            uint8_t digest[IEC62443_SHA256_SIZE]);

/** One-shot SHA-256 */
void iec62443_sha256(const uint8_t* data, size_t len,
                      uint8_t digest[IEC62443_SHA256_SIZE]);

/* ──────────────────────────────────────────────
 * 3. HMAC-SHA256 — FIPS 198-1 / RFC 2104
 *
 * Keyed-Hash Message Authentication Code used for
 * integrity verification on industrial protocols.
 * ────────────────────────────────────────────── */

/**
 * @brief Compute HMAC-SHA256.
 * @param key   Key material (any length ≤ 32 recommended)
 * @param key_len Key length
 * @param data  Message data
 * @param data_len Message length
 * @param hmac  Output: 32-byte HMAC
 */
void iec62443_hmac_sha256(const uint8_t* key, size_t key_len,
                           const uint8_t* data, size_t data_len,
                           uint8_t hmac[IEC62443_SHA256_SIZE]);

/* ──────────────────────────────────────────────
 * 4. PBKDF2 — Password-Based Key Derivation
 *
 * Used for deriving cryptographic keys from IACS operator
 * passwords. Implements PBKDF2-HMAC-SHA256 per RFC 8018.
 * ────────────────────────────────────────────── */

/**
 * @brief Derive a key using PBKDF2-HMAC-SHA256.
 *
 * @param password    User password
 * @param password_len Password length
 * @param salt        16-byte salt
 * @param iterations  Number of iterations (≥ 100000 recommended)
 * @param dk          Output derived key
 * @param dk_len      Desired key length
 */
void iec62443_pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                                  const uint8_t salt[IEC62443_PBKDF2_SALT_SIZE],
                                  uint32_t iterations,
                                  uint8_t* dk, size_t dk_len);

/* ──────────────────────────────────────────────
 * 5. CRC-16-IBM — Industrial Data Integrity
 *
 * CRC-16-IBM (polynomial 0x8005) is widely used in
 * Modbus RTU and other industrial fieldbus protocols
 * for fast transmission error detection.
 * ────────────────────────────────────────────── */

/**
 * @brief Compute CRC-16-IBM (Modbus compatible).
 *        Polynomial: x^16 + x^15 + x^2 + 1
 */
uint16_t iec62443_crc16_ibm(const uint8_t* data, size_t len);

/* ──────────────────────────────────────────────
 * 6. Challenge-Response Authentication
 *
 * Simple mutual authentication for IACS devices
 * without relying on PKI infrastructure.
 * ────────────────────────────────────────────── */

typedef struct {
    uint8_t secret_key[IEC62443_AES256_KEY_SIZE];
    uint32_t sequence_number;
} iec62443_chalresp_ctx_t;

/**
 * @brief Generate a challenge (random bytes).
 * @param challenge Output: 16-byte random challenge
 */
void iec62443_chalresp_generate_challenge(uint8_t challenge[16]);

/**
 * @brief Compute response = HMAC(secret_key, challenge || sequence_number)
 */
void iec62443_chalresp_compute_response(
    const iec62443_chalresp_ctx_t* ctx,
    const uint8_t challenge[16],
    uint8_t response[IEC62443_SHA256_SIZE]);

/**
 * @brief Verify a challenge-response.
 * @return 1 if valid, 0 if invalid
 */
int iec62443_chalresp_verify(const iec62443_chalresp_ctx_t* ctx,
                              const uint8_t challenge[16],
                              const uint8_t response[IEC62443_SHA256_SIZE]);

#endif /* IEC62443_CRYPTO_H */
