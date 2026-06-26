#ifndef CREDENTIAL_MANAGER_H
#define CREDENTIAL_MANAGER_H
#include "rbac_core.h"
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { KDF_PBKDF2_SHA256 = 0, KDF_ARGON2ID = 1, KDF_BCRYPT = 2 } kdf_algorithm_t;

typedef struct {
    uint32_t        user_id;
    uint8_t         password_hash[RBAC_HASH_LEN];
    uint8_t         salt[RBAC_SALT_LEN];
    kdf_algorithm_t algorithm;
    uint32_t        iterations;
    uint8_t         version;
    uint64_t        created_at;
    uint64_t        last_changed;
    uint8_t         history_hashes[8][RBAC_HASH_LEN];
    uint8_t         history_count;
    uint8_t         history_head;
} credential_record_t;

typedef struct {
    kdf_algorithm_t algorithm;
    uint32_t        iterations;
    uint8_t         hash_output_len;
    uint8_t         salt_len;
} kdf_params_t;

#define CRED_MAX_HISTORY        8
#define CRED_DEFAULT_ITERATIONS 310000

int credmgr_init(void);
int credmgr_destroy(void);
int credmgr_set_password(uint32_t user_id, const char *password);
int credmgr_verify_password(uint32_t user_id, const char *password, bool *result);
int credmgr_is_password_in_history(uint32_t user_id, const char *password, bool *in_history);
int credmgr_derive_key(uint32_t user_id, uint8_t key_len, uint8_t *key_out);
int credmgr_generate_mfa_secret(uint8_t secret_out[RBAC_TOKEN_LEN]);
const credential_record_t *credmgr_get_record(uint32_t user_id);
int credmgr_delete_credentials(uint32_t user_id);
const kdf_params_t *credmgr_get_kdf_params(void);
void credmgr_set_kdf_params(kdf_algorithm_t algo, uint32_t iterations);

#ifdef __cplusplus
}
#endif
#endif
