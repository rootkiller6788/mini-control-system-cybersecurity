#ifndef AUTH_ENGINE_H
#define AUTH_ENGINE_H
#include "rbac_core.h"
#include <stdbool.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef enum { PASSWORD_POLICY_BASIC=0, PASSWORD_POLICY_STANDARD=1, PASSWORD_POLICY_STRONG=2, PASSWORD_POLICY_HIGH=3 } password_policy_t;
typedef struct { password_policy_t level; uint8_t min_length; bool require_uppercase; bool require_lowercase; bool require_digit; bool require_special; uint16_t max_age_days; uint8_t history_count; uint8_t max_failed_attempts; } password_policy_config_t;
typedef struct { uint8_t time_step_sec; uint8_t code_digits; uint8_t allowed_drift; bool use_sha256; } totp_config_t;
int auth_engine_init(void);
void auth_engine_set_password_policy(const password_policy_config_t *policy);
const password_policy_config_t *auth_engine_get_password_policy(void);
void auth_engine_set_totp_config(const totp_config_t *cfg);
bool auth_password_validate_policy(const char *password, char *reason, size_t reason_len);
uint8_t auth_password_strength_score(const char *password);
auth_result_t auth_authenticate_password(const char *username, const char *password, uint8_t session_id_out[RBAC_SESSION_ID_LEN], auth_result_t *result_out);
auth_result_t auth_complete_mfa_totp(const uint8_t session_id[RBAC_SESSION_ID_LEN], uint32_t totp_code);
auth_result_t auth_authenticate_full(const char *username, const char *password, uint32_t totp_code, uint8_t session_id_out[RBAC_SESSION_ID_LEN]);
int auth_generate_challenge(uint8_t *challenge_out, uint8_t len);
auth_result_t auth_verify_challenge_response(const char *username, const uint8_t *challenge, uint8_t challenge_len, const uint8_t *response, uint8_t response_len, bool *result);
int auth_logout(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
auth_result_t auth_change_password(const char *username, const char *old_password, const char *new_password);
auth_result_t auth_admin_reset_password(const uint8_t admin_session[RBAC_SESSION_ID_LEN], uint32_t target_user_id, const char *temp_password);
#ifdef __cplusplus
}
#endif
#endif
