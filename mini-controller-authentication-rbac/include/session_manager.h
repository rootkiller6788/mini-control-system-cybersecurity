#ifndef SESSION_MANAGER_H
#define SESSION_MANAGER_H
#include "rbac_core.h"
#include <stdbool.h>
#include <time.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    uint32_t absolute_timeout_sec;
    uint32_t idle_timeout_sec;
    uint8_t  max_concurrent_per_user;
    uint8_t  max_failed_actions;
    bool     enforce_single_session;
    uint32_t reaper_interval_sec;
} session_config_t;
int session_mgr_init(void);
void session_mgr_set_config(const session_config_t *config);
const session_config_t *session_mgr_get_config(void);
auth_result_t session_mgr_create(uint32_t user_id, uint32_t source_ip, uint16_t source_port, uint8_t session_id_out[RBAC_SESSION_ID_LEN]);
auth_result_t session_mgr_activate(const uint8_t session_id[RBAC_SESSION_ID_LEN], const uint32_t *roles, uint8_t role_count, auth_level_t auth_level, uint8_t factor_count);
auth_result_t session_mgr_activate_full(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int session_mgr_touch(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
auth_result_t session_mgr_validate(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int session_mgr_reap(uint32_t *count);
int session_mgr_terminate(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int session_mgr_terminate_all_for_user(uint32_t user_id, uint32_t *count);
int session_mgr_lock(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int session_mgr_get_all_active(uint8_t ids[][RBAC_SESSION_ID_LEN], uint32_t max, uint32_t *count);
rbac_session_t *session_mgr_get(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int session_mgr_destroy(void);
#ifdef __cplusplus
}
#endif
#endif

/* ---- Extended session operations ---- */
int session_mgr_get_count_for_user(uint32_t user_id, uint32_t *count);
int session_mgr_get_idle_seconds(const uint8_t session_id[RBAC_SESSION_ID_LEN], uint64_t *idle_sec);
int session_mgr_set_privileged(const uint8_t session_id[RBAC_SESSION_ID_LEN], bool is_priv);
bool session_mgr_is_privileged(const uint8_t session_id[RBAC_SESSION_ID_LEN]);
int session_mgr_get_stats(uint32_t *total_sessions, uint32_t *active_sessions, uint32_t *expired_sessions);
