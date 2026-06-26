#include "auth_engine.h"
#include "rbac_core.h"
#include "credential_manager.h"
#include "session_manager.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <ctype.h>
#include <math.h>

/*
 * auth_engine.c -- Authentication Engine (IEC 62443-4-2 CR 1.1)
 * Implements password auth, TOTP MFA (RFC 6238), challenge-response.
 * L1: auth_factor_t, password_policy_t typedefs
 * L2: Multi-factor authentication, brute-force protection
 * L4: NIST SP 800-63B, RFC 6238, RFC 2104 (HMAC)
 * L5: TOTP algorithm, SHA-1/SHA-256 HMAC, password strength scoring
 */

/* ---- Global Configuration ---- */
static password_policy_config_t g_policy = {
    .level = PASSWORD_POLICY_STANDARD,
    .min_length = 10,
    .require_uppercase = true,
    .require_lowercase = true,
    .require_digit = true,
    .require_special = false,
    .max_age_days = 90,
    .history_count = 8,
    .max_failed_attempts = RBAC_MAX_FAILED_ATTEMPTS
};

static totp_config_t g_totp = {
    .time_step_sec = 30,
    .code_digits = 6,
    .allowed_drift = 1,
    .use_sha256 = false
};

static bool g_auth_engine_initialized = false;

/* ---- L2: Init ---- */
int auth_engine_init(void) {
    if (g_auth_engine_initialized) return 0;
    g_auth_engine_initialized = true;
    return 0;
}

void auth_engine_set_password_policy(const password_policy_config_t *policy) {
    if (policy) g_policy = *policy;
}

const password_policy_config_t *auth_engine_get_password_policy(void) {
    return &g_policy;
}

void auth_engine_set_totp_config(const totp_config_t *cfg) {
    if (cfg) g_totp = *cfg;
}

/* ================================================================
 * L5: Password Policy Validation (NIST SP 800-63B Sec 5.1.1)
 *
 * Validates password against configurable complexity rules.
 * Also checks against a minimal built-in weak-password list.
 * ================================================================ */

static bool is_weak_common(const char *pwd) {
    const char *weak[] = {
        "password", "12345678", "admin123", "qwerty123",
        "letmein1", "welcome1", "monkey12", "abc12345",
        "changeme", "password1", "football", "iloveyou", NULL
    };
    for (int i = 0; weak[i]; i++) {
        if (strcmp(pwd, weak[i]) == 0) return true;
    }
    return false;
}

bool auth_password_validate_policy(const char *password, char *reason, size_t reason_len) {
    if (!password) {
        if (reason) snprintf(reason, reason_len, "Null password");
        return false;
    }
    size_t len = strlen(password);
    if (len < g_policy.min_length) {
        if (reason) snprintf(reason, reason_len, "Too short (min %u)", g_policy.min_length);
        return false;
    }
    bool has_upper = false, has_lower = false, has_digit = false, has_special = false;
    for (size_t i = 0; i < len; i++) {
        char c = password[i];
        if (isupper((unsigned char)c)) has_upper = true;
        else if (islower((unsigned char)c)) has_lower = true;
        else if (isdigit((unsigned char)c)) has_digit = true;
        else has_special = true;
    }
    if (g_policy.require_uppercase && !has_upper) {
        if (reason) snprintf(reason, reason_len, "Missing uppercase letter");
        return false;
    }
    if (g_policy.require_lowercase && !has_lower) {
        if (reason) snprintf(reason, reason_len, "Missing lowercase letter");
        return false;
    }
    if (g_policy.require_digit && !has_digit) {
        if (reason) snprintf(reason, reason_len, "Missing digit");
        return false;
    }
    if (g_policy.require_special && !has_special) {
        if (reason) snprintf(reason, reason_len, "Missing special character");
        return false;
    }
    if (g_policy.level >= PASSWORD_POLICY_HIGH && is_weak_common(password)) {
        if (reason) snprintf(reason, reason_len, "Common weak password");
        return false;
    }
    return true;
}

/* ================================================================
 * L5: Password Strength Scoring (Shannon Entropy Heuristic)
 *
 * Estimates entropy based on observed character classes and length.
 * Score = min(100, log2(possible_chars) * length)
 * This is a heuristic for user feedback, not a cryptographic measure.
 * ================================================================ */
uint8_t auth_password_strength_score(const char *password) {
    if (!password) return 0;
    size_t len = strlen(password); if (len == 0) return 0;
    int classes = 0; bool has_upper = false, has_lower = false, has_digit = false, has_special = false;
    int consecutive_same = 1, max_consecutive = 1;
    for (size_t i = 0; i < len; i++) {
        char c = password[i];
        if (isupper((unsigned char)c)) has_upper = true;
        else if (islower((unsigned char)c)) has_lower = true;
        else if (isdigit((unsigned char)c)) has_digit = true;
        else has_special = true;
        if (i > 0 && password[i] == password[i-1]) consecutive_same++;
        else { if (consecutive_same > max_consecutive) max_consecutive = consecutive_same; consecutive_same = 1; }
    }
    if (consecutive_same > max_consecutive) max_consecutive = consecutive_same;
    int alphabet_size = 0;
    if (has_lower) alphabet_size += 26;
    if (has_upper) alphabet_size += 26;
    if (has_digit) alphabet_size += 10;
    if (has_special) alphabet_size += 32;
    if (alphabet_size < 1) alphabet_size = 1;
    double entropy = log2((double)alphabet_size) * (double)len;
    if (max_consecutive > 2) entropy *= 0.8;
    if (has_upper && has_lower && has_digit && has_special) entropy *= 1.2;
    int score = (int)(entropy * 1.5);
    if (score < 0) score = 0; if (score > 100) score = 100;
    return (uint8_t)score;
}

/* ---- Simple SHA-1 for TOTP (RFC 6238) ---- */
/* This is a minimal but functional SHA-1 implementation for TOTP.
   In production, use OpenSSL libcrypto. */

typedef struct {
    uint32_t state[5];
    uint64_t count;
    uint8_t  buffer[64];
} sha1_ctx;

static uint32_t sha1_rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = sha1_rotl32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        uint32_t temp = sha1_rotl32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = sha1_rotl32(b, 30); b = a; a = temp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

static void sha1_init(sha1_ctx *ctx) {
    ctx->state[0] = 0x67452301; ctx->state[1] = 0xEFCDAB89;
    ctx->state[2] = 0x98BADCFE; ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xC3D2E1F0; ctx->count = 0;
}

static void sha1_update(sha1_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->buffer[ctx->count % 64] = data[i];
        ctx->count++;
        if ((ctx->count % 64) == 0) sha1_transform(ctx->state, ctx->buffer);
    }
}

static void sha1_final(sha1_ctx *ctx, uint8_t digest[20]) {
    uint64_t bits = ctx->count * 8;
    uint8_t pad = 0x80;
    sha1_update(ctx, &pad, 1);
    while ((ctx->count % 64) != 56) { uint8_t z = 0; sha1_update(ctx, &z, 1); }
    uint8_t len_buf[8];
    for (int i = 7; i >= 0; i--) { len_buf[i] = (uint8_t)(bits & 0xFF); bits >>= 8; }
    sha1_update(ctx, len_buf, 8);
    for (int i = 0; i < 5; i++) {
        digest[i*4]   = (uint8_t)((ctx->state[i] >> 24) & 0xFF);
        digest[i*4+1] = (uint8_t)((ctx->state[i] >> 16) & 0xFF);
        digest[i*4+2] = (uint8_t)((ctx->state[i] >>  8) & 0xFF);
        digest[i*4+3] = (uint8_t)(ctx->state[i] & 0xFF);
    }
}

/* ---- L5: HMAC-SHA1 (RFC 2104) ---- */
static void hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t digest[20]) {
    uint8_t key_pad[64]; memset(key_pad, 0, 64);
    size_t klen = (key_len > 64) ? 20 : key_len;
    if (key_len > 64) { sha1_ctx c; sha1_init(&c); sha1_update(&c, key, key_len); sha1_final(&c, key_pad); }
    else { memcpy(key_pad, key, klen); }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = key_pad[i] ^ 0x36; opad[i] = key_pad[i] ^ 0x5C; }
    sha1_ctx inner; sha1_init(&inner); sha1_update(&inner, ipad, 64); sha1_update(&inner, data, data_len);
    uint8_t inner_hash[20]; sha1_final(&inner, inner_hash);
    sha1_ctx outer; sha1_init(&outer); sha1_update(&outer, opad, 64); sha1_update(&outer, inner_hash, 20);
    sha1_final(&outer, digest);
}

/* ---- L5: TOTP Algorithm (RFC 6238) ----
   TOTP(t) = HOTP(K, floor((unixtime - T0) / time_step))
   HOTP(K, C) = truncate(HMAC-SHA-1(K, C)) mod 10^digits
   RFC 4226 Sec 5.3 truncation: offset = last nibble, take 31 bits. */

static uint32_t compute_totp(const uint8_t secret[RBAC_TOKEN_LEN], uint64_t counter, uint8_t digits) {
    uint8_t counter_bytes[8];
    for (int i = 7; i >= 0; i--) { counter_bytes[i] = (uint8_t)(counter & 0xFF); counter >>= 8; }
    uint8_t hmac[20];
    hmac_sha1(secret, RBAC_TOKEN_LEN, counter_bytes, 8, hmac);
    uint8_t offset = hmac[19] & 0x0F;
    uint32_t bin_code = ((uint32_t)(hmac[offset] & 0x7F) << 24) |
                        ((uint32_t)hmac[offset+1] << 16) |
                        ((uint32_t)hmac[offset+2] << 8) |
                        (uint32_t)hmac[offset+3];
    uint32_t mod = 1;
    for (uint8_t i = 0; i < digits; i++) mod *= 10;
    return bin_code % mod;
}

/* ---- L2: Authentication Flow ---- */

auth_result_t auth_authenticate_password(const char *username, const char *password,
    uint8_t session_id_out[RBAC_SESSION_ID_LEN], auth_result_t *result_out) {
    if (!username || !password || !session_id_out) {
        if (result_out) *result_out = AUTH_ERR_INTERNAL; return AUTH_ERR_INTERNAL;
    }
    const rbac_user_t *user = rbac_user_get_by_name(username);
    if (!user) { if (result_out) *result_out = AUTH_ERR_INVALID_USER; return AUTH_ERR_INVALID_USER; }
    if (user->is_disabled) { if (result_out) *result_out = AUTH_ERR_USER_DISABLED; return AUTH_ERR_USER_DISABLED; }
    if (user->is_locked_out) {
        uint64_t now = (uint64_t)time(NULL);
        if (user->locked_until > now) {
            if (result_out) *result_out = AUTH_ERR_USER_LOCKED; return AUTH_ERR_USER_LOCKED;
        }
    }
    bool pw_ok = false;
    credmgr_verify_password(user->user_id, password, &pw_ok);
    if (!pw_ok) {
        rbac_user_record_failed_attempt(user->user_id);
        if (result_out) *result_out = AUTH_ERR_BAD_PASSWORD; return AUTH_ERR_BAD_PASSWORD;
    }
    rbac_user_reset_failed_attempts(user->user_id);
    uint32_t roles[1] = { user->primary_role };
    uint8_t role_count = (user->primary_role > 0) ? 1 : 0;
    auth_result_t ar = session_mgr_create(user->user_id, 0, 0, session_id_out);
    if (ar != AUTH_OK) { if (result_out) *result_out = ar; return ar; }
    rbac_session_t *s = session_mgr_get(session_id_out);
    if (s) {
        s->auth_factor_count = 1;
        s->auth_level_achieved = AUTH_LEVEL_SINGLE;
        s->active_role_count = role_count;
        for (uint8_t i = 0; i < role_count; i++) s->active_roles[i] = roles[i];
        s->state = SESSION_AUTHENTICATING;
    }
    if (user->mfa_enabled) {
        if (result_out) *result_out = AUTH_ERR_MFA_REQUIRED; return AUTH_ERR_MFA_REQUIRED;
    }
    if (s) s->state = SESSION_ACTIVE;
    if (result_out) *result_out = AUTH_OK; return AUTH_OK;
}

auth_result_t auth_complete_mfa_totp(const uint8_t session_id[RBAC_SESSION_ID_LEN], uint32_t totp_code) {
    if (!session_id) return AUTH_ERR_INTERNAL;
    rbac_session_t *s = session_mgr_get(session_id);
    if (!s || s->state != SESSION_AUTHENTICATING) return AUTH_ERR_INTERNAL;
    const rbac_user_t *user = rbac_user_get(s->user_id);
    if (!user || !user->mfa_enabled) return AUTH_ERR_INTERNAL;
    uint64_t time_counter = (uint64_t)time(NULL) / g_totp.time_step_sec;
    bool valid = false;
    for (int drift = -(int)g_totp.allowed_drift; drift <= (int)g_totp.allowed_drift; drift++) {
        uint64_t tc = time_counter + (int64_t)drift;
        uint32_t expected = compute_totp(user->mfa_secret, tc, g_totp.code_digits);
        if (expected == totp_code) { valid = true; break; }
    }
    if (!valid) return AUTH_ERR_MFA_FAILED;
    s->auth_factor_count = 2;
    s->auth_level_achieved = AUTH_LEVEL_TWO;
    s->state = SESSION_ACTIVE;
    return AUTH_OK;
}

auth_result_t auth_authenticate_full(const char *username, const char *password,
    uint32_t totp_code, uint8_t session_id_out[RBAC_SESSION_ID_LEN]) {
    auth_result_t step1_result;
    auth_result_t ar = auth_authenticate_password(username, password, session_id_out, &step1_result);
    if (ar == AUTH_ERR_MFA_REQUIRED) return auth_complete_mfa_totp(session_id_out, totp_code);
    return ar;
}

/* ---- Challenge-Response (IEC 62351-6) ---- */

int auth_generate_challenge(uint8_t *challenge_out, uint8_t len) {
    if (!challenge_out || len > 64) return -1;
    static uint64_t seed = 0;
    seed = (uint64_t)time(NULL) ^ ((uint64_t)(uintptr_t)challenge_out << 13);
    for (uint8_t i = 0; i < len; i++) {
        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
        challenge_out[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
    }
    return 0;
}

auth_result_t auth_verify_challenge_response(const char *username,
    const uint8_t *challenge, uint8_t challenge_len,
    const uint8_t *response, uint8_t response_len, bool *result) {
    if (!username || !challenge || !response || !result) return AUTH_ERR_INTERNAL;
    *result = false;
    const rbac_user_t *user = rbac_user_get_by_name(username);
    if (!user) return AUTH_ERR_INVALID_USER;
    uint8_t expected[32];
    hmac_sha1(user->mfa_secret, RBAC_TOKEN_LEN, challenge, challenge_len, expected);
    uint8_t cmp_len = (response_len < 20) ? response_len : 20;
    *result = (memcmp(response, expected, cmp_len) == 0);
    return AUTH_OK;
}

int auth_logout(const uint8_t session_id[RBAC_SESSION_ID_LEN]) {
    return rbac_session_terminate(session_id);
}

auth_result_t auth_change_password(const char *username, const char *old_password, const char *new_password) {
    if (!username || !old_password || !new_password) return AUTH_ERR_INTERNAL;
    const rbac_user_t *user = rbac_user_get_by_name(username);
    if (!user) return AUTH_ERR_INVALID_USER;
    bool pw_ok = false;
    credmgr_verify_password(user->user_id, old_password, &pw_ok);
    if (!pw_ok) return AUTH_ERR_BAD_PASSWORD;
    bool in_history = false;
    credmgr_is_password_in_history(user->user_id, new_password, &in_history);
    if (in_history) return AUTH_ERR_BAD_PASSWORD;
    char reason[128];
    if (!auth_password_validate_policy(new_password, reason, sizeof(reason))) return AUTH_ERR_INSUFFICIENT;
    credmgr_set_password(user->user_id, new_password);
    return AUTH_OK;
}

auth_result_t auth_admin_reset_password(const uint8_t admin_session[RBAC_SESSION_ID_LEN],
    uint32_t target_user_id, const char *temp_password) {
    if (!admin_session || !temp_password) return AUTH_ERR_INTERNAL;
    bool authorized = false;
    auth_result_t ar = rbac_authorize_action(admin_session, PERM_USER_ADMIN, 0, &authorized);
    if (ar != AUTH_OK || !authorized) return AUTH_ERR_PERM_DENIED;
    credmgr_set_password(target_user_id, temp_password);
    return AUTH_OK;
}
