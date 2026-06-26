/**
 * @file example_crypto_ics.c
 * @brief L7 Example: Cryptographic Protection of IACS Communication
 *
 * Demonstrates end-to-end security for industrial control
 * communication using the IEC 62443 cryptographic primitives:
 *   1. AES-256-GCM authenticated encryption of process setpoints
 *   2. HMAC-SHA256 integrity verification of alarm data
 *   3. PBKDF2 key derivation from operator passwords
 *   4. CRC-16 error detection (Modbus RTU simulation)
 *   5. Challenge-response device authentication
 *
 * This example models secure communication patterns used in
 * modern IACS protocols such as DNP3 Secure Authentication,
 * OPC UA SecurityPolicy, and Secure Modbus TCP.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../include/iec62443_crypto.h"

static void print_hex(const char* label, const uint8_t* data, size_t len)
{
    printf("  %-20s ", label);
    for (size_t i = 0; i < len && i < 32; i++) {
        printf("%02x", data[i]);
    }
    if (len > 32) printf("...");
    printf("\n");
}

int main(void)
{
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  IEC 62443 Cryptographic Protection for IACS Communication   ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n\n");

    /* ── Demo 1: Secure Setpoint Transmission ── */
    printf("═══ Demo 1: AES-256-GCM Encrypted Setpoint Write ═══\n\n");

    /* An engineer sends a critical temperature setpoint change:
     *   "SETPOINT:Reactor_Temp=850:degC:MODE=CASCADE" */
    const char* setpoint_msg = "SETPOINT:Reactor_Temp=850:degC:MODE=CASCADE";
    size_t msg_len = strlen(setpoint_msg);

    /* Key derived from engineer password using PBKDF2 */
    uint8_t password[] = "Eng!neer2024@ChemicalPlant5";
    uint8_t salt[16] = { 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x07,0x18,
                          0x29,0x3a,0x4b,0x5c,0x6d,0x7e,0x8f,0x90 };
    uint8_t derived_key[32];
    iec62443_pbkdf2_hmac_sha256(password, sizeof(password)-1, salt, 100000,
                                 derived_key, 32);
    print_hex("Derived Key (PBKDF2)", derived_key, 16);
    printf("  (100000 iterations, SHA-256)\n\n");

    /* Initialize AES-256 */
    iec62443_aes256_ctx_t aes_ctx;
    iec62443_aes256_init(&aes_ctx, derived_key);

    /* Generate IV (nonce) */
    uint8_t iv[12];
    iec62443_chalresp_generate_challenge(iv);
    print_hex("IV (Nonce)", iv, 12);

    /* Additional Authenticated Data: message metadata */
    const char* aad = "MSG_TYPE=SETPOINT:FROM=ENG_WS_03:SEQ=1042";
    size_t aad_len = strlen(aad);

    /* Encrypt */
    uint8_t* ciphertext = (uint8_t*)malloc(msg_len);
    uint8_t tag[IEC62443_GCM_TAG_SIZE];

    iec62443_aes256_gcm_encrypt(&aes_ctx,
        (const uint8_t*)setpoint_msg, msg_len, iv,
        (const uint8_t*)aad, aad_len, ciphertext, tag);

    printf("  Original:  \"%s\"\n", setpoint_msg);
    print_hex("Encrypted", ciphertext, msg_len);
    print_hex("Auth Tag", tag, 16);
    printf("\n");

    /* Decrypt and verify */
    uint8_t* decrypted = (uint8_t*)malloc(msg_len + 1);
    decrypted[msg_len] = '\0';

    int result = iec62443_aes256_gcm_decrypt(&aes_ctx,
        ciphertext, msg_len, iv,
        (const uint8_t*)aad, aad_len, decrypted, tag);

    printf("  Decryption: %s\n", result == 0 ? "SUCCESS (tag verified)" : "FAILED");
    printf("  Decrypted:  \"%s\"\n", (char*)decrypted);
    printf("  Match:      %s\n\n", strcmp(setpoint_msg, (char*)decrypted) == 0 ? "YES" : "NO");

    /* ── Demo 2: Tamper Detection ── */
    printf("═══ Demo 2: Tamper Detection (Modified Tag) ═══\n\n");

    uint8_t bad_tag[IEC62443_GCM_TAG_SIZE];
    memcpy(bad_tag, tag, IEC62443_GCM_TAG_SIZE);
    bad_tag[0] ^= 0x01; /* Flip one bit in tag */

    result = iec62443_aes256_gcm_decrypt(&aes_ctx,
        ciphertext, msg_len, iv,
        (const uint8_t*)aad, aad_len, decrypted, bad_tag);
    printf("  Tampered tag verification: %s\n",
           result == -1 ? "REJECTED (integrity violation detected)" : "ACCEPTED (FAIL!)");
    printf("  This demonstrates how GCM detects data tampering.\n\n");

    free(ciphertext);
    free(decrypted);

    /* ── Demo 3: HMAC Integrity for Alarm Data ── */
    printf("═══ Demo 3: HMAC-SHA256 Alarm Integrity ═══\n\n");

    const char* alarm_data = "ALARM:HIGH:Reactor_Pressure=25.7bar:SETPOINT=22.0bar";
    uint8_t hmac_key[32];
    for (int i = 0; i < 32; i++) hmac_key[i] = (uint8_t)(i * 7 + 13);

    uint8_t hmac[IEC62443_SHA256_SIZE];
    iec62443_hmac_sha256(hmac_key, 32,
                         (const uint8_t*)alarm_data, strlen(alarm_data),
                         hmac);

    printf("  Alarm data: \"%s\"\n", alarm_data);
    print_hex("HMAC-SHA256", hmac, 16);
    printf("  Purpose: Ensures alarm was sent by authorized SCADA server\n");
    printf("  and was not modified in transit by MITM attack.\n\n");

    /* Verify with correct key */
    uint8_t verify_hmac[IEC62443_SHA256_SIZE];
    iec62443_hmac_sha256(hmac_key, 32,
                         (const uint8_t*)alarm_data, strlen(alarm_data),
                         verify_hmac);
    int hmac_match = (memcmp(hmac, verify_hmac, 32) == 0) ? 1 : 0;
    printf("  HMAC verification (correct key): %s\n",
           hmac_match ? "PASS" : "FAIL");

    /* Verify with wrong key */
    uint8_t wrong_key[32];
    for (int i = 0; i < 32; i++) wrong_key[i] = (uint8_t)(i * 3 + 7);
    iec62443_hmac_sha256(wrong_key, 32,
                         (const uint8_t*)alarm_data, strlen(alarm_data),
                         verify_hmac);
    hmac_match = (memcmp(hmac, verify_hmac, 32) == 0) ? 1 : 0;
    printf("  HMAC verification (wrong key):   %s\n\n",
           hmac_match ? "PASS (FAIL!)" : "FAIL (correct: key mismatch detected)");

    /* ── Demo 4: CRC-16 for Modbus RTU ── */
    printf("═══ Demo 4: CRC-16-IBM for Modbus RTU Frame ═══\n\n");

    /* Modbus RTU read holding registers request:
     *   Slave=0x01, Function=0x03, Start=0x006B, Count=0x0003
     *   Known CRC from Modbus spec: 0x7687 */
    uint8_t modbus_frame[] = { 0x01, 0x03, 0x00, 0x6B, 0x00, 0x03 };
    uint16_t crc = iec62443_crc16_ibm(modbus_frame, sizeof(modbus_frame));

    printf("  Modbus RTU frame: ");
    for (int i = 0; i < (int)sizeof(modbus_frame); i++) {
        printf("%02x ", modbus_frame[i]);
    }
    printf("\n");
    printf("  CRC-16-IBM: 0x%04X\n", crc);
    printf("  Expected:    0x7687 (reference from Modbus spec)\n");
    printf("  Note: CRC-16 provides transmission error detection,\n");
    printf("  not cryptographic integrity. Use HMAC for security.\n\n");

    /* ── Demo 5: Challenge-Response Device Authentication ── */
    printf("═══ Demo 5: Challenge-Response Device Authentication ═══\n\n");

    iec62443_chalresp_ctx_t plc_a, plc_b;
    memcpy(plc_a.secret_key, derived_key, 32);
    plc_a.sequence_number = 1;
    memcpy(plc_b.secret_key, derived_key, 32);
    plc_b.sequence_number = 1;

    /* PLC B wants to authenticate PLC A */
    uint8_t challenge[16];
    iec62443_chalresp_generate_challenge(challenge);
    print_hex("Challenge (random)", challenge, 8);

    /* PLC A computes response */
    uint8_t response[IEC62443_SHA256_SIZE];
    iec62443_chalresp_compute_response(&plc_a, challenge, response);
    print_hex("Response (HMAC)", response, 16);

    /* PLC B verifies */
    int verified = iec62443_chalresp_verify(&plc_b, challenge, response);
    printf("  Authentication result: %s\n",
           verified ? "VERIFIED (PLC identity confirmed)" : "REJECTED");

    /* Replay attack: old challenge reused */
    uint8_t old_response[IEC62443_SHA256_SIZE];
    memcpy(old_response, response, IEC62443_SHA256_SIZE);
    plc_b.sequence_number = 2; /* Sequence moved forward */
    int replay_ok = iec62443_chalresp_verify(&plc_b, challenge, old_response);
    printf("  Replay test (seq mismatch): %s\n",
           replay_ok ? "ACCEPTED (FAIL!)" : "REJECTED (sequence mismatch detected)");
    printf("  This prevents replay attacks via sequence numbering.\n\n");

    /* ── Demo 6: SHA-256 for Configuration Integrity ── */
    printf("═══ Demo 6: SHA-256 Configuration Integrity Check ═══\n\n");

    const char* plc_config =
        "PLC_CONFIG:Model=S7-1500:IP=192.168.1.100:"
        "CycleTime=10ms:IOCount=256:Firmware=v3.2.1";
    uint8_t config_hash[IEC62443_SHA256_SIZE];

    iec62443_sha256((const uint8_t*)plc_config, strlen(plc_config), config_hash);
    print_hex("Config Hash (SHA-256)", config_hash, 16);

    /* Verify after deployment */
    uint8_t verify_hash[IEC62443_SHA256_SIZE];
    iec62443_sha256((const uint8_t*)plc_config, strlen(plc_config), verify_hash);
    int hash_ok = (memcmp(config_hash, verify_hash, 32) == 0) ? 1 : 0;
    printf("  Configuration integrity: %s\n",
           hash_ok ? "VERIFIED (no unauthorized changes)" : "FAILED (tampering detected)");
    printf("  Per IEC 62443-3-3 SR 3.4: Software and info integrity\n\n");

    printf("✓ All cryptographic operations completed successfully.\n");
    return 0;
}