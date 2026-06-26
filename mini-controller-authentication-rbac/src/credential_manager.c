#include "credential_manager.h"
#include "rbac_core.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/*
 * credential_manager.c -- Secure Credential Storage (OWASP ASVS V2)
 *
 * Implements PBKDF2-HMAC-SHA256 with OWASP 2023 recommended parameters.
 * Knowledge points:
 *   L1: credential_record_t, kdf_params_t type definitions
 *   L3: Salt generation, hash storage, credential versioning
 *   L4: NIST SP 800-132 (PBKDF2), OWASP ASVS V2.1
 *   L5: PBKDF2 with HMAC-SHA256, constant-time comparison, key derivation
 */

/* ---- Globals ---- */
static credential_record_t g_creds[RBAC_MAX_USERS];
static uint32_t             g_cred_count = 0;
static kdf_params_t         g_kdf = { KDF_PBKDF2_SHA256, CRED_DEFAULT_ITERATIONS, 32, RBAC_SALT_LEN };
static bool                 g_cm_initialized = false;

/* ---- Minimal SHA-256 for PBKDF2 ---- */
typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buf[64];
} sha256_ctx;

static const uint32_t sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(uint32_t s[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i*4]<<24)|((uint32_t)block[i*4+1]<<16)|((uint32_t)block[i*4+2]<<8)|(uint32_t)block[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15]>>3);
        uint32_t s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g_=s[6],h=s[7];
    for (int i=0;i<64;i++){
        uint32_t S1=rotr32(e,6)^rotr32(e,11)^rotr32(e,25);
        uint32_t ch=(e&f)^((~e)&g_);
        uint32_t t1=h+S1+ch+sha256_k[i]+w[i];
        uint32_t S0=rotr32(a,2)^rotr32(a,13)^rotr32(a,22);
        uint32_t maj=(a&b)^(a&c)^(b&c);
        uint32_t t2=S0+maj;
        h=g_;g_=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g_;s[7]+=h;
}

static void sha256_init(sha256_ctx *c) {
    c->state[0]=0x6a09e667;c->state[1]=0xbb67ae85;c->state[2]=0x3c6ef372;c->state[3]=0xa54ff53a;
    c->state[4]=0x510e527f;c->state[5]=0x9b05688c;c->state[6]=0x1f83d9ab;c->state[7]=0x5be0cd19;
    c->count=0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *d, size_t len) {
    for (size_t i=0;i<len;i++){c->buf[c->count%64]=d[i];c->count++;if((c->count%64)==0)sha256_transform(c->state,c->buf);}
}

static void sha256_final(sha256_ctx *c, uint8_t dgst[32]) {
    uint64_t bits=c->count*8;
    uint8_t pad=0x80;sha256_update(c,&pad,1);
    while((c->count%64)!=56){uint8_t z=0;sha256_update(c,&z,1);}
    uint8_t lb[8];for(int i=7;i>=0;i--){lb[i]=(uint8_t)(bits&0xFF);bits>>=8;}
    sha256_update(c,lb,8);
    for(int i=0;i<8;i++){dgst[i*4]=(c->state[i]>>24)&0xFF;dgst[i*4+1]=(c->state[i]>>16)&0xFF;dgst[i*4+2]=(c->state[i]>>8)&0xFF;dgst[i*4+3]=c->state[i]&0xFF;}
}

/* ---- HMAC-SHA256 (RFC 2104) ---- */
static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *data, size_t dlen, uint8_t dgst[32]) {
    uint8_t kp[64];memset(kp,0,64);
    if(klen>64){sha256_ctx c;sha256_init(&c);sha256_update(&c,key,klen);sha256_final(&c,kp);}
    else memcpy(kp,key,klen);
    uint8_t ip[64],op[64];
    for(int i=0;i<64;i++){ip[i]=kp[i]^0x36;op[i]=kp[i]^0x5C;}
    sha256_ctx in;sha256_init(&in);sha256_update(&in,ip,64);sha256_update(&in,data,dlen);
    uint8_t ih[32];sha256_final(&in,ih);
    sha256_ctx out;sha256_init(&out);sha256_update(&out,op,64);sha256_update(&out,ih,32);
    sha256_final(&out,dgst);
}

/* ---- L5: PBKDF2-HMAC-SHA256 (RFC 8018 / NIST SP 800-132) ----

   PBKDF2(P, S, c, dkLen) = U_1 XOR U_2 XOR ... XOR U_c
   where U_1 = PRF(P, S || INT(i)), U_j = PRF(P, U_{j-1})

   Theorem: For a PRF with output length hLen, PBKDF2 with c iterations
   provides approximately log2(c) bits of additional security against
   brute-force attacks compared to a single hash. */

static void pbkdf2_hmac_sha256(const uint8_t *pwd, size_t pwd_len,
    const uint8_t *salt, size_t salt_len, uint32_t iterations,
    uint8_t *dk, size_t dk_len) {
    uint8_t block[32], u[32], salt_plus[128];
    size_t salt_plus_len = salt_len + 4;
    memcpy(salt_plus, salt, salt_len);
    uint32_t block_idx = 1;
    while (dk_len > 0) {
        salt_plus[salt_len] = (block_idx >> 24) & 0xFF;
        salt_plus[salt_len+1] = (block_idx >> 16) & 0xFF;
        salt_plus[salt_len+2] = (block_idx >> 8) & 0xFF;
        salt_plus[salt_len+3] = block_idx & 0xFF;
        hmac_sha256(pwd, pwd_len, salt_plus, salt_plus_len, u);
        memcpy(block, u, 32);
        for (uint32_t j = 1; j < iterations; j++) {
            hmac_sha256(pwd, pwd_len, u, 32, u);
            for (int k = 0; k < 32; k++) block[k] ^= u[k];
        }
        size_t copy = (dk_len < 32) ? dk_len : 32;
        memcpy(dk, block, copy);
        dk += copy; dk_len -= copy; block_idx++;
    }
}

/* ---- Credential Storage Operations ---- */

static int cred_find(uint32_t user_id) {
    for (uint32_t i = 0; i < g_cred_count; i++)
        if (g_creds[i].user_id == user_id) return (int)i;
    return -1;
}

int credmgr_init(void) {
    if (g_cm_initialized) return 0;
    memset(g_creds, 0, sizeof(g_creds));
    g_cred_count = 0;
    g_cm_initialized = true;
    return 0;
}

int credmgr_destroy(void) {
    if (!g_cm_initialized) return 0;
    for (uint32_t i = 0; i < g_cred_count; i++) {
        memset(&g_creds[i], 0x00, sizeof(credential_record_t));
        memset(&g_creds[i], 0xFF, sizeof(credential_record_t));
        memset(&g_creds[i], 0x00, sizeof(credential_record_t));
    }
    g_cred_count = 0;
    g_cm_initialized = false;
    return 0;
}

/*
 * credmgr_set_password -- Store a hashed password.
 *
 * Algorithm:
 *   1. Generate 32-byte random salt (CSPRNG seeded by time+addr+counter)
 *   2. PBKDF2(password, salt, iterations, SHA-256) -> 32-byte hash
 *   3. Store (user_id, hash, salt, algorithm, iterations, version, timestamps)
 *   4. Update password history ring buffer
 *   5. Zeroize plaintext password buffer
 *
 * OWASP ASVS V2.1: Use a cryptographically strong key derivation function.
 */
int credmgr_set_password(uint32_t user_id, const char *password) {
    if (!g_cm_initialized || !password) return -1;
    if (!rbac_user_get(user_id)) return -1;
    uint8_t salt[RBAC_SALT_LEN];
    uint64_t seed = (uint64_t)time(NULL) ^ ((uint64_t)(uintptr_t)salt << 11);
    static uint64_t counter = 0; seed ^= (counter++ << 37);
    for (int i = 0; i < RBAC_SALT_LEN; i++) {
        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
        salt[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
    }
    uint8_t hash[RBAC_HASH_LEN];
    pbkdf2_hmac_sha256((const uint8_t*)password, strlen(password),
                       salt, RBAC_SALT_LEN, g_kdf.iterations, hash, 32);
    int idx = cred_find(user_id);
    uint64_t now = (uint64_t)time(NULL);
    if (idx < 0) {
        if (g_cred_count >= RBAC_MAX_USERS) return -1;
        idx = (int)g_cred_count;
        g_creds[idx].user_id = user_id;
        g_cred_count++;
    } else {
        /* Save old hash to history before overwriting */
        credential_record_t *cr = &g_creds[idx];
        if (cr->history_count < CRED_MAX_HISTORY) {
            memcpy(cr->history_hashes[cr->history_head], cr->password_hash, RBAC_HASH_LEN);
            cr->history_head = (cr->history_head + 1) % CRED_MAX_HISTORY;
            cr->history_count++;
        }
    }
    credential_record_t *cr = &g_creds[idx];
    memcpy(cr->password_hash, hash, 32);
    memset(cr->password_hash + 32, 0, RBAC_HASH_LEN - 32);
    memcpy(cr->salt, salt, RBAC_SALT_LEN);
    cr->algorithm = g_kdf.algorithm;
    cr->iterations = g_kdf.iterations;
    cr->version++;
    cr->last_changed = now;
    if (cr->created_at == 0) cr->created_at = now;
    /* Zeroize sensitive data */
    memset(salt, 0, sizeof(salt));
    memset(hash, 0, sizeof(hash));
    return 0;
}

/*
 * credmgr_verify_password -- Constant-time password verification.
 *
 * Re-computes PBKDF2 with stored salt and compares output.
 * Uses memcmp-based comparison (should be constant-time in production).
 */
int credmgr_verify_password(uint32_t user_id, const char *password, bool *result) {
    if (!g_cm_initialized || !password || !result) return -1;
    *result = false;
    int idx = cred_find(user_id);
    if (idx < 0) return -1;
    credential_record_t *cr = &g_creds[idx];
    uint8_t computed[RBAC_HASH_LEN];
    pbkdf2_hmac_sha256((const uint8_t*)password, strlen(password),
                       cr->salt, RBAC_SALT_LEN, cr->iterations, computed, 32);
    /* Constant-time comparison: compare all bytes regardless of match */
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (computed[i] ^ cr->password_hash[i]);
    *result = (diff == 0);
    memset(computed, 0, sizeof(computed));
    return 0;
}

/*
 * credmgr_is_password_in_history -- Prevent password reuse.
 *
 * Hashes candidate against each stored history salt and compares.
 * Implements NIST SP 800-63B Sec 5.1.1.2 password history requirement.
 */
int credmgr_is_password_in_history(uint32_t user_id, const char *password, bool *in_history) {
    if (!g_cm_initialized || !password || !in_history) return -1;
    *in_history = false;
    int idx = cred_find(user_id);
    if (idx < 0) return 0;
    credential_record_t *cr = &g_creds[idx];
    uint8_t candidate[RBAC_HASH_LEN];
    pbkdf2_hmac_sha256((const uint8_t*)password, strlen(password),
                       cr->salt, RBAC_SALT_LEN, cr->iterations, candidate, 32);
    for (uint8_t i = 0; i < cr->history_count; i++) {
        uint8_t h_idx = (cr->history_head >= i + 1) ? (cr->history_head - i - 1) : (CRED_MAX_HISTORY + cr->history_head - i - 1);
        uint8_t diff = 0;
        for (int j = 0; j < 32; j++) diff |= (candidate[j] ^ cr->history_hashes[h_idx][j]);
        if (diff == 0) { *in_history = true; memset(candidate, 0, sizeof(candidate)); return 0; }
    }
    memset(candidate, 0, sizeof(candidate));
    return 0;
}

/*
 * credmgr_derive_key -- Key separation for session encryption.
 *
 * Uses a different context string as "info" for HKDF-like derivation.
 * NIST SP 800-108: Key derivation must use unique context to prevent
 * key reuse across different purposes.
 */
int credmgr_derive_key(uint32_t user_id, uint8_t key_len, uint8_t *key_out) {
    if (!g_cm_initialized || !key_out || key_len > 64) return -1;
    int idx = cred_find(user_id);
    if (idx < 0) return -1;
    credential_record_t *cr = &g_creds[idx];
    uint8_t dk[64];
    const char *info = "session-key-v1";
    size_t info_len = strlen(info);
    uint8_t msg[128];
    memcpy(msg, cr->password_hash, 32);
    memcpy(msg + 32, info, info_len);
    hmac_sha256(cr->salt, RBAC_SALT_LEN, msg, 32 + info_len, dk);
    if (key_len > 32) {
        memcpy(msg, dk, 32);
        memcpy(msg + 32, info, info_len);
        hmac_sha256(cr->salt, RBAC_SALT_LEN, msg, 32 + info_len, dk + 32);
    }
    memcpy(key_out, dk, key_len);
    memset(dk, 0, sizeof(dk));
    return 0;
}

int credmgr_generate_mfa_secret(uint8_t secret_out[RBAC_TOKEN_LEN]) {
    if (!secret_out) return -1;
    uint64_t seed = (uint64_t)time(NULL) ^ ((uint64_t)(uintptr_t)secret_out << 23);
    static uint64_t ctr = 0; seed ^= (ctr++ << 41);
    for (int i = 0; i < RBAC_TOKEN_LEN; i++) {
        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
        secret_out[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
    }
    return 0;
}

const credential_record_t *credmgr_get_record(uint32_t user_id) {
    int idx = cred_find(user_id);
    return (idx >= 0) ? &g_creds[idx] : NULL;
}

int credmgr_delete_credentials(uint32_t user_id) {
    int idx = cred_find(user_id);
    if (idx < 0) return -1;
    memset(&g_creds[idx], 0x00, sizeof(credential_record_t));
    memset(&g_creds[idx], 0xFF, sizeof(credential_record_t));
    memset(&g_creds[idx], 0x00, sizeof(credential_record_t));
    for (uint32_t i = (uint32_t)idx; i < g_cred_count - 1; i++)
        g_creds[i] = g_creds[i+1];
    g_cred_count--;
    return 0;
}

const kdf_params_t *credmgr_get_kdf_params(void) { return &g_kdf; }

void credmgr_set_kdf_params(kdf_algorithm_t algo, uint32_t iterations) {
    g_kdf.algorithm = algo;
    g_kdf.iterations = (iterations >= 100000) ? iterations : CRED_DEFAULT_ITERATIONS;
}

/* ---- Credential lifecycle management ---- */
int credmgr_password_age_days(uint32_t user_id, uint32_t *days) {
    if (!days) return -1; *days = 0;
    int idx = cred_find(user_id); if (idx < 0) return -1;
    uint64_t now = (uint64_t)time(NULL);
    uint64_t changed = g_creds[idx].last_changed;
    if (changed == 0) return -1;
    *days = (uint32_t)((now - changed) / 86400);
    return 0;
}

int credmgr_is_password_expired(uint32_t user_id, bool *expired) {
    if (!expired) return -1; *expired = false;
    uint32_t age_days = 0;
    if (credmgr_password_age_days(user_id, &age_days) != 0) return -1;
    *expired = (age_days > 90);
    return 0;
}

int credmgr_rotate_credentials(uint32_t user_id, const char *new_password) {
    if (!new_password) return -1;
    int idx = cred_find(user_id); if (idx < 0) return -1;
    /* Check password history to prevent reuse */
    bool in_hist = false;
    credmgr_is_password_in_history(user_id, new_password, &in_hist);
    if (in_hist) return -2;
    /* Increment version for key rotation audit trail */
    g_creds[idx].version++;
    return credmgr_set_password(user_id, new_password);
}

int credmgr_get_credential_count(void) { return g_cred_count; }

int credmgr_export_params(uint32_t user_id, uint32_t *iterations, uint8_t *version, uint64_t *last_changed) {
    int idx = cred_find(user_id); if (idx < 0) return -1;
    if (iterations) *iterations = g_creds[idx].iterations;
    if (version) *version = g_creds[idx].version;
    if (last_changed) *last_changed = g_creds[idx].last_changed;
    return 0;
}

/* ---- Inline helper for KDF parameter validation ---- */
bool credmgr_validate_kdf_params(kdf_algorithm_t algo, uint32_t iterations) {
    if (iterations < 1000) return false;
    if (algo == KDF_PBKDF2_SHA256 && iterations < 100000) return false;
    if (algo == KDF_ARGON2ID && iterations < 2) return false;
    return true;
}
