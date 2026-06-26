#ifndef SECURE_AUTH_H
#define SECURE_AUTH_H
#include <stdint.h>
#include <stddef.h>

#define SALT_SIZE 16
#define HASH_OUTPUT_SIZE 32
#define PBKDF2_ITERATIONS 100000
#define MAX_FAILED_ATTEMPTS 5
#define RATE_LIMIT_WINDOW_SEC 300
#define BLOCK_DURATION_SEC 1800
typedef struct {
    uint8_t hash[HASH_OUTPUT_SIZE], salt[SALT_SIZE];
    uint32_t iterations, n_factor; uint8_t r_factor, p_factor;
} password_hash_t;

#define TOTP_SECRET_SIZE 20
#define TOTP_DIGITS 6
#define TOTP_PERIOD 30
#define TOTP_WINDOW 1
typedef struct {
    uint8_t secret[TOTP_SECRET_SIZE]; uint32_t period_sec;
    uint8_t digits; char issuer[32], account[32];
} totp_config_t;

#define CERT_MAX_CN 64
#define CERT_FINGERPRINT_SIZE 32
typedef struct {
    char common_name[CERT_MAX_CN], issuer[128], organization[64];
    uint8_t fingerprint[CERT_FINGERPRINT_SIZE];
    uint64_t not_before, not_after; uint8_t is_ca, self_signed;
    uint32_t key_size_bits; uint8_t valid;
} x509_cert_t;

typedef enum { MFA_FACTOR_PASSWORD=0x01, MFA_FACTOR_TOTP=0x02,
               MFA_FACTOR_CERT=0x04, MFA_FACTOR_BIOMETRIC=0x08,
               MFA_FACTOR_HARDWARE=0x10 } mfa_factor_t;
typedef struct {
    uint8_t required_factors, verified_factors;
    password_hash_t pw_hash; totp_config_t totp_cfg; x509_cert_t client_cert;
    uint64_t last_challenge_time; uint32_t challenge_nonce;
} mfa_challenge_t;

#define MAX_RATE_LIMIT_ENTRIES 1024
typedef struct {
    uint32_t ip_address, failed_attempts;
    uint64_t first_failure_time, last_failure_time, blocked_until;
    uint8_t permanently_blocked;
} rate_limit_entry_t;
typedef struct {
    rate_limit_entry_t entries[MAX_RATE_LIMIT_ENTRIES]; int entry_count;
    uint32_t max_attempts, window_sec, block_duration_sec;
} rate_limiter_t;

void auth_hash_password(const char *password, password_hash_t *out_hash);
int auth_verify_password(const char *password, const password_hash_t *stored);
void totp_init(totp_config_t *cfg, const char *issuer, const char *account);
uint32_t totp_generate(const totp_config_t *cfg, uint64_t unix_time);
int totp_verify(const totp_config_t *cfg, uint32_t code, uint64_t unix_time);
int totp_export_secret(const totp_config_t *cfg, char *base32_out, size_t out_size);
int cert_parse_der(const uint8_t *der_data, size_t der_len, x509_cert_t *cert);
int cert_validate_chain(const x509_cert_t *cert, const x509_cert_t *ca_cert);
int cert_check_fingerprint(const x509_cert_t *cert,
    const uint8_t pinned_fingerprint[CERT_FINGERPRINT_SIZE]);
void mfa_init_challenge(mfa_challenge_t *challenge, uint8_t required_factors);
int mfa_check_password(mfa_challenge_t *challenge, const char *password);
int mfa_check_totp(mfa_challenge_t *challenge, uint32_t code, uint64_t time);
int mfa_check_cert(mfa_challenge_t *challenge, const x509_cert_t *cert);
int mfa_is_satisfied(const mfa_challenge_t *challenge);
void rate_limiter_init(rate_limiter_t *rl);
int rate_limiter_check(rate_limiter_t *rl, uint32_t ip, uint64_t now);
void rate_limiter_record_failure(rate_limiter_t *rl, uint32_t ip, uint64_t now);
void rate_limiter_reset(rate_limiter_t *rl, uint32_t ip);
int rate_limiter_is_blocked(const rate_limiter_t *rl, uint32_t ip, uint64_t now);
#endif