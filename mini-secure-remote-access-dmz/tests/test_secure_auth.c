#include "secure_auth.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    password_hash_t hash; auth_hash_password("MyPassword1", &hash);
    assert(auth_verify_password("MyPassword1", &hash) == 1);
    assert(auth_verify_password("WrongPass", &hash) == 0);
    totp_config_t totp; totp_init(&totp, "ICS", "user");
    uint64_t now = 1700000000; uint32_t code = totp_generate(&totp, now);
    assert(totp_verify(&totp, code, now) == 1);
    assert(totp_verify(&totp, code+1, now) == 0);
    char b32[64]; assert(totp_export_secret(&totp, b32, sizeof(b32)) == 0);
    x509_cert_t cert; uint8_t der[256]; memset(der, 0x30, sizeof(der));
    assert(cert_parse_der(der, sizeof(der), &cert) == 0);
    mfa_challenge_t chal; mfa_init_challenge(&chal, MFA_FACTOR_PASSWORD|MFA_FACTOR_TOTP);
    assert(mfa_is_satisfied(&chal) == 0);
    rate_limiter_t rl; rate_limiter_init(&rl);
    assert(rate_limiter_check(&rl, 0x0A000001u, now) == 0);
    rate_limiter_record_failure(&rl, 0x0A000001u, now);
    rate_limiter_reset(&rl, 0x0A000001u);
    assert(rate_limiter_is_blocked(&rl, 0x0A000001u, now) == 0);
    assert(auth_verify_password(NULL, NULL) == 0);
    printf("All secure_auth tests PASSED\n");
    return 0;
}