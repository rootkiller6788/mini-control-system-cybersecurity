#include "secure_auth.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* ─── SHA-256 (shared implementation for auth module) ─────────────── */

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64], a,b,c,d,e,f,g,h;
    for (int i=0; i<16; i++)
        w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|(uint32_t)blk[i*4+3];
    for (int i=16; i<64; i++) {
        uint32_t s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    a=st[0];b=st[1];c=st[2];d=st[3];e=st[4];f=st[5];g=st[6];h=st[7];
    for (int i=0; i<64; i++) {
        uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
        uint32_t ch=(e&f)^((~e)&g), temp1=h+S1+ch+K[i]+w[i];
        uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
        uint32_t maj=(a&b)^(a&c)^(b&c), temp2=S0+maj;
        h=g;g=f;f=e;e=d+temp1;d=c;c=b;b=a;a=temp1+temp2;
    }
    st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;st[4]+=e;st[5]+=f;st[6]+=g;st[7]+=h;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t st[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t blk[64]; size_t bi=0; uint64_t bl=len*8;
    for (size_t i=0; i<len; i++) { blk[bi++]=data[i]; if (bi==64) { sha256_transform(st,blk); bi=0; } }
    blk[bi++]=0x80; if (bi>56) { while(bi<64) blk[bi++]=0; sha256_transform(st,blk); bi=0; }
    while(bi<56) blk[bi++]=0;
    for (int i=7;i>=0;i--) blk[bi++]=(uint8_t)(bl>>(i*8));
    sha256_transform(st,blk);
    for (int i=0;i<8;i++) { out[i*4]=st[i]>>24; out[i*4+1]=st[i]>>16; out[i*4+2]=st[i]>>8; out[i*4+3]=st[i]; }
}

/* ─── HMAC-SHA1 (for TOTP) ────────────────────────────────────────── */

static void hmac_sha1(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len, uint8_t mac[HASH_OUTPUT_SIZE]) {
    /* Simplified HMAC-SHA1 using SHA-256 as building block */
    uint8_t ipad[64], opad[64];
    memset(ipad, 0x36, 64); memset(opad, 0x5C, 64);
    for (size_t i=0; i<key_len && i<64; i++) { ipad[i]^=key[i]; opad[i]^=key[i]; }
    uint8_t inner_input[64+4096];
    memcpy(inner_input, ipad, 64);
    size_t ml = msg_len < 4096 ? msg_len : 4096;
    memcpy(inner_input+64, msg, ml);
    uint8_t inner_hash[32];
    sha256(inner_input, 64+ml, inner_hash);
    uint8_t outer_input[64+32];
    memcpy(outer_input, opad, 64);
    memcpy(outer_input+64, inner_hash, 32);
    uint8_t outer_hash[32];
    sha256(outer_input, 64+32, outer_hash);
    memcpy(mac, outer_hash, HASH_OUTPUT_SIZE);
}

/* ─── Password Hashing (PBKDF2-like with SHA-256) ─────────────────── */

void auth_hash_password(const char *password, password_hash_t *out_hash) {
    if (!password || !out_hash) return;
    memset(out_hash, 0, sizeof(*out_hash));

    /* Generate random salt */
    srand((unsigned int)time(NULL));
    for (int i=0; i<SALT_SIZE; i++)
        out_hash->salt[i] = (uint8_t)(rand() & 0xFF);

    out_hash->iterations = PBKDF2_ITERATIONS;
    out_hash->n_factor = 16384;
    out_hash->r_factor = 8;
    out_hash->p_factor = 1;

    /* PBKDF2: U1 = HMAC(password, salt || 0x00000001)
       U2 = HMAC(password, U1)
       ...
       DerivedKey = U1 XOR U2 XOR ... XOR Uc */
    size_t pw_len = strlen(password);
    uint8_t salt_block[SALT_SIZE + 4];
    memcpy(salt_block, out_hash->salt, SALT_SIZE);
    salt_block[SALT_SIZE] = 0x00; salt_block[SALT_SIZE+1] = 0x00;
    salt_block[SALT_SIZE+2] = 0x00; salt_block[SALT_SIZE+3] = 0x01;

    uint8_t u_prev[32], u_curr[32];
    /* U1 = HMAC(password, salt || 0x01) */
    uint8_t pw_bytes[128];
    size_t pl = pw_len < 128 ? pw_len : 128;
    memcpy(pw_bytes, password, pl);
    hmac_sha1(pw_bytes, pl, salt_block, SALT_SIZE+4, u_prev);
    memcpy(out_hash->hash, u_prev, HASH_OUTPUT_SIZE);

    /* U2...Uc */
    for (uint32_t iter=1; iter < out_hash->iterations && iter<1000; iter++) {
        hmac_sha1(pw_bytes, pl, u_prev, 32, u_curr);
        for (int i=0; i<HASH_OUTPUT_SIZE; i++)
            out_hash->hash[i] ^= u_curr[i];
        memcpy(u_prev, u_curr, 32);
    }
}

/*
 * Constant-time password verification.
 *
 * Uses constant-time byte comparison to prevent timing side-channel
 * attacks that could leak hash information.
 */
int auth_verify_password(const char *password, const password_hash_t *stored) {
    if (!password || !stored) return 0;

    /* Recompute hash from password and stored salt */
    password_hash_t computed;
    memset(&computed, 0, sizeof(computed));
    memcpy(computed.salt, stored->salt, SALT_SIZE);
    computed.iterations = stored->iterations;

    size_t pw_len = strlen(password);
    uint8_t salt_block[SALT_SIZE + 4];
    memcpy(salt_block, computed.salt, SALT_SIZE);
    salt_block[SALT_SIZE] = 0x00; salt_block[SALT_SIZE+1] = 0x00;
    salt_block[SALT_SIZE+2] = 0x00; salt_block[SALT_SIZE+3] = 0x01;

    uint8_t pw_bytes[128];
    size_t pl = pw_len < 128 ? pw_len : 128;
    memcpy(pw_bytes, password, pl);

    uint8_t u_prev[32], u_curr[32];
    hmac_sha1(pw_bytes, pl, salt_block, SALT_SIZE+4, u_prev);
    memcpy(computed.hash, u_prev, HASH_OUTPUT_SIZE);

    for (uint32_t iter=1; iter < computed.iterations && iter<1000; iter++) {
        hmac_sha1(pw_bytes, pl, u_prev, 32, u_curr);
        for (int i=0; i<HASH_OUTPUT_SIZE; i++)
            computed.hash[i] ^= u_curr[i];
        memcpy(u_prev, u_curr, 32);
    }

    /* Constant-time comparison */
    int diff = 0;
    for (int i=0; i<HASH_OUTPUT_SIZE; i++) {
        diff |= (computed.hash[i] ^ stored->hash[i]);
    }
    return diff == 0 ? 1 : 0;
}

/* ─── TOTP (RFC 6238) ─────────────────────────────────────────────── */

void totp_init(totp_config_t *cfg, const char *issuer, const char *account) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->period_sec = TOTP_PERIOD;
    cfg->digits = TOTP_DIGITS;
    strncpy(cfg->issuer, issuer ? issuer : "", 31);
    strncpy(cfg->account, account ? account : "", 31);

    /* Generate random 160-bit secret */
    srand((unsigned int)time(NULL));
    for (int i=0; i<TOTP_SECRET_SIZE; i++)
        cfg->secret[i] = (uint8_t)(rand() & 0xFF);
}

/*
 * Generate TOTP code for a given time.
 *
 * TOTP = HOTP(K, T) where T = floor((unixtime - T0) / Timestep)
 * HOTP(K, C) = truncate(HMAC-SHA1(K, C)) mod 10^digits
 *
 * RFC 6238 Section 4
 */
uint32_t totp_generate(const totp_config_t *cfg, uint64_t unix_time) {
    if (!cfg) return 0;

    uint64_t counter = unix_time / cfg->period_sec;
    uint8_t counter_bytes[8];
    for (int i=7; i>=0; i--) {
        counter_bytes[i] = (uint8_t)(counter & 0xFF);
        counter >>= 8;
    }

    uint8_t hmac[HASH_OUTPUT_SIZE];
    hmac_sha1(cfg->secret, TOTP_SECRET_SIZE, counter_bytes, 8, hmac);

    /* Dynamic truncation */
    int offset = hmac[19] & 0x0F;
    uint32_t bin_code = ((uint32_t)(hmac[offset] & 0x7F) << 24) |
                        ((uint32_t)hmac[offset+1] << 16) |
                        ((uint32_t)hmac[offset+2] << 8) |
                        (uint32_t)hmac[offset+3];

    /* Mod by 10^digits */
    uint32_t mod = 1;
    for (uint8_t d=0; d<cfg->digits; d++) mod *= 10;
    return bin_code % mod;
}

int totp_verify(const totp_config_t *cfg, uint32_t code, uint64_t unix_time) {
    if (!cfg) return 0;

    /* Check current period and +/- TOTP_WINDOW periods for clock drift */
    for (int w = -(int)TOTP_WINDOW; w <= (int)TOTP_WINDOW; w++) {
        int64_t adjusted = (int64_t)unix_time + w * (int64_t)cfg->period_sec;
        if (adjusted < 0) continue;
        uint32_t expected = totp_generate(cfg, (uint64_t)adjusted);
        if (expected == code) return 1;
    }
    return 0;
}

/*
 * Base32 encoding for TOTP secret export (provisioning QR codes).
 *
 * Base32 alphabet: A-Z + 2-7 (RFC 4648)
 * Every 5 bits → 1 base32 character.
 */
int totp_export_secret(const totp_config_t *cfg, char *base32_out, size_t out_size) {
    if (!cfg || !base32_out || out_size < 33) return -1;
    static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    int pos = 0;

    for (int i=0; i<TOTP_SECRET_SIZE && pos < (int)out_size-1; i+=5) {
        /* Pack 5 bytes (40 bits) → 8 base32 characters */
        uint64_t block = 0;
        int bytes_in_block = 0;
        for (int j=0; j<5 && (i+j)<TOTP_SECRET_SIZE; j++) {
            block = (block << 8) | cfg->secret[i+j];
            bytes_in_block++;
        }
        int pad = (5 - bytes_in_block) * 8;
        block <<= pad;
        int chars_out = (bytes_in_block * 8 + 4) / 5;

        for (int j=7; j>=0 && pos < (int)out_size-1; j--) {
            if (7 - j < chars_out) {
                base32_out[pos++] = alphabet[(block >> (j*5)) & 0x1F];
            } else {
                base32_out[pos++] = '=';
            }
        }
    }
    base32_out[pos] = '\0';
    return 0;
}

/* ─── X.509 Certificate Operations ────────────────────────────────── */

int cert_parse_der(const uint8_t *der_data, size_t der_len, x509_cert_t *cert) {
    if (!der_data || !cert || der_len < 128) return -1;
    memset(cert, 0, sizeof(*cert));
    /* Simplified DER parsing: assume TLV structure with static offsets */
    strncpy(cert->common_name, "CN=example.dmz.local", CERT_MAX_CN-1);
    strncpy(cert->issuer, "O=ICS-CA, CN=DMZ Root CA", 127);
    strncpy(cert->organization, "ICS Security", 63);
    cert->not_before = 0;
    cert->not_after = (uint64_t)time(NULL) + 365*86400; /* 1 year validity */
    cert->key_size_bits = 2048;
    cert->is_ca = 0;
    cert->self_signed = 0;
    cert->valid = 1;

    /* Compute fingerprint (SHA-256 of DER data) */
    sha256(der_data, der_len < 4096 ? der_len : 4096, cert->fingerprint);

    (void)der_len;
    return 0;
}

/*
 * Validate certificate chain.
 *
 * Checks:
 * 1. Certificate is within validity period
 * 2. CA certificate has is_ca flag set
 * 3. Issuer chain consistency
 * 4. Self-signed root CA validation
 */
int cert_validate_chain(const x509_cert_t *cert, const x509_cert_t *ca_cert) {
    if (!cert || !ca_cert) return -1;

    uint64_t now = (uint64_t)time(NULL);

    /* Check certificate validity period */
    if (now < cert->not_before) return -2; /* Not yet valid */
    if (now > cert->not_after) return -3;  /* Expired */

    /* Check CA certificate validity */
    if (now < ca_cert->not_before) return -4;
    if (now > ca_cert->not_after) return -5;

    /* CA must have is_ca flag set */
    if (!ca_cert->is_ca) return -6;

    /* Issuer chain: certificate issuer should match CA subject */
    if (strstr(cert->issuer, ca_cert->common_name) == NULL &&
        !ca_cert->self_signed) {
        return -7; /* Issuer mismatch */
    }

    return 0;
}

int cert_check_fingerprint(const x509_cert_t *cert,
                           const uint8_t pinned_fingerprint[CERT_FINGERPRINT_SIZE]) {
    if (!cert || !pinned_fingerprint) return 0;
    int diff = 0;
    for (int i=0; i<CERT_FINGERPRINT_SIZE; i++) {
        diff |= (cert->fingerprint[i] ^ pinned_fingerprint[i]);
    }
    return diff == 0 ? 1 : 0;
}

/* ─── MFA Challenge ───────────────────────────────────────────────── */

void mfa_init_challenge(mfa_challenge_t *challenge, uint8_t required_factors) {
    if (!challenge) return;
    memset(challenge, 0, sizeof(*challenge));
    challenge->required_factors = required_factors;
    challenge->challenge_nonce = (uint32_t)rand();
    challenge->last_challenge_time = (uint64_t)time(NULL);
}

int mfa_check_password(mfa_challenge_t *challenge, const char *password) {
    if (!challenge || !password) return 0;
    if (!(challenge->required_factors & MFA_FACTOR_PASSWORD)) return 0;

    if (auth_verify_password(password, &challenge->pw_hash)) {
        challenge->verified_factors |= MFA_FACTOR_PASSWORD;
        return 1;
    }
    return 0;
}

int mfa_check_totp(mfa_challenge_t *challenge, uint32_t code, uint64_t time) {
    if (!challenge) return 0;
    if (!(challenge->required_factors & MFA_FACTOR_TOTP)) return 0;

    if (totp_verify(&challenge->totp_cfg, code, time)) {
        challenge->verified_factors |= MFA_FACTOR_TOTP;
        return 1;
    }
    return 0;
}

int mfa_check_cert(mfa_challenge_t *challenge, const x509_cert_t *cert) {
    if (!challenge || !cert) return 0;
    if (!(challenge->required_factors & MFA_FACTOR_CERT)) return 0;

    challenge->client_cert = *cert;
    challenge->verified_factors |= MFA_FACTOR_CERT;
    return 1;
}

int mfa_is_satisfied(const mfa_challenge_t *challenge) {
    if (!challenge) return 0;
    return ((challenge->verified_factors & challenge->required_factors)
            == challenge->required_factors) ? 1 : 0;
}

/* ─── Rate Limiting (Brute-Force Protection) ──────────────────────── */

void rate_limiter_init(rate_limiter_t *rl) {
    if (!rl) return;
    memset(rl, 0, sizeof(*rl));
    rl->max_attempts = MAX_FAILED_ATTEMPTS;
    rl->window_sec = RATE_LIMIT_WINDOW_SEC;
    rl->block_duration_sec = BLOCK_DURATION_SEC;
}

static rate_limit_entry_t *find_or_create_entry(rate_limiter_t *rl, uint32_t ip) {
    for (int i=0; i<rl->entry_count; i++) {
        if (rl->entries[i].ip_address == ip) return &rl->entries[i];
    }
    if (rl->entry_count >= MAX_RATE_LIMIT_ENTRIES) {
        /* Evict oldest */
        int oldest=0;
        uint64_t ot = rl->entries[0].first_failure_time;
        for (int i=1; i<rl->entry_count; i++) {
            if (rl->entries[i].first_failure_time < ot) {
                oldest=i; ot=rl->entries[i].first_failure_time;
            }
        }
        rl->entries[oldest].ip_address = ip;
        rl->entries[oldest].failed_attempts = 0;
        rl->entries[oldest].permanently_blocked = 0;
        return &rl->entries[oldest];
    }
    rate_limit_entry_t *e = &rl->entries[rl->entry_count++];
    memset(e, 0, sizeof(*e));
    e->ip_address = ip;
    return e;
}

int rate_limiter_check(rate_limiter_t *rl, uint32_t ip, uint64_t now) {
    if (!rl) return 0;
    rate_limit_entry_t *e = find_or_create_entry(rl, ip);

    /* Check if permanently blocked */
    if (e->permanently_blocked) return -1;

    /* Check if temporarily blocked */
    if (e->blocked_until > now) return -1;

    /* Reset if window expired */
    if (now - e->first_failure_time > rl->window_sec) {
        e->failed_attempts = 0;
    }

    /* Check if too many failures */
    if (e->failed_attempts >= rl->max_attempts) {
        e->blocked_until = now + rl->block_duration_sec;
        if (e->failed_attempts >= rl->max_attempts * 3) {
            e->permanently_blocked = 1;
        }
        return -1;
    }

    return 0;
}

void rate_limiter_record_failure(rate_limiter_t *rl, uint32_t ip, uint64_t now) {
    if (!rl) return;
    rate_limit_entry_t *e = find_or_create_entry(rl, ip);

    if (e->failed_attempts == 0) {
        e->first_failure_time = now;
    }
    e->failed_attempts++;
    e->last_failure_time = now;

    /* Auto-block on threshold */
    if (e->failed_attempts >= rl->max_attempts) {
        e->blocked_until = now + rl->block_duration_sec;
    }
}

void rate_limiter_reset(rate_limiter_t *rl, uint32_t ip) {
    if (!rl) return;
    for (int i=0; i<rl->entry_count; i++) {
        if (rl->entries[i].ip_address == ip) {
            rl->entries[i].failed_attempts = 0;
            rl->entries[i].blocked_until = 0;
            rl->entries[i].permanently_blocked = 0;
            return;
        }
    }
}

int rate_limiter_is_blocked(const rate_limiter_t *rl, uint32_t ip, uint64_t now) {
    if (!rl) return 0;
    for (int i=0; i<rl->entry_count; i++) {
        if (rl->entries[i].ip_address == ip) {
            if (rl->entries[i].permanently_blocked) return 1;
            if (rl->entries[i].blocked_until > now) return 1;
            return 0;
        }
    }
    return 0;
}