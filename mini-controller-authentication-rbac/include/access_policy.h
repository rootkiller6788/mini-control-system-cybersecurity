#ifndef ACCESS_POLICY_H
#define ACCESS_POLICY_H
#include "rbac_core.h"
#include <stdbool.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef enum { POLICY_ACTION_ALLOW=0, POLICY_ACTION_DENY=1, POLICY_ACTION_REQUIRE_APPROVAL=2 } policy_action_t;
typedef struct {
    uint32_t zone_id; uint8_t current_hour; uint8_t current_minute;
    uint8_t day_of_week; uint32_t device_trust_score; bool is_remote_access;
    bool is_maintenance_window; bool is_emergency_mode; uint32_t threat_level;
    char location_code[8]; uint32_t network_segment_id; bool is_air_gapped;
    uint8_t consecutive_failures;
} policy_context_t;
typedef struct {
    uint32_t rule_id; uint8_t priority; char name[64]; policy_action_t action;
    uint32_t subject_role_id; rbac_permission_mask_t target_permission;
    uint32_t zone_filter; uint8_t hour_start; uint8_t hour_end;
    uint8_t day_of_week_mask; bool require_remote; bool require_local;
    uint32_t min_device_trust; bool require_emergency_mode; bool enabled;
    uint32_t approver_role_id; uint32_t approval_timeout_sec;
} access_policy_rule_t;
typedef struct {
    uint32_t request_id; uint64_t created_at; uint64_t expires_at;
    uint32_t requester_user_id; uint8_t requester_session_id[RBAC_SESSION_ID_LEN];
    uint32_t approver_role_id; uint32_t approver_user_id;
    rbac_permission_mask_t requested_permission; uint32_t target_zone_id;
    char justification[256]; bool approved; bool denied; bool expired;
} approval_request_t;
#define MAX_POLICY_RULES 128
#define MAX_APPROVAL_REQUESTS 64
#define APPROVAL_DEFAULT_TIMEOUT 300
int access_policy_init(void);
int access_policy_add_rule(const access_policy_rule_t *rule, uint32_t *assigned_id);
int access_policy_remove_rule(uint32_t rule_id);
const access_policy_rule_t *access_policy_get_rule(uint32_t rule_id);
uint32_t access_policy_get_rule_count(void);
auth_result_t access_policy_evaluate(const uint8_t session_id[RBAC_SESSION_ID_LEN], rbac_permission_mask_t perm, const policy_context_t *ctx, policy_action_t *action_out, uint32_t *rule_id_out);
auth_result_t access_policy_request_approval(const uint8_t requester_session[RBAC_SESSION_ID_LEN], rbac_permission_mask_t permission, const char *justification, uint32_t zone_id, uint32_t *request_id_out);
auth_result_t access_policy_approve(const uint8_t approver_session[RBAC_SESSION_ID_LEN], uint32_t request_id, bool approve, const char *comment);
int access_policy_get_pending_approvals(const uint8_t session_id[RBAC_SESSION_ID_LEN], approval_request_t *requests, uint32_t max_requests, uint32_t *count);
int access_policy_reap_approvals(uint32_t *expired_count);
int access_policy_destroy(void);
#ifdef __cplusplus
}
#endif
#endif

/* ---- Extended policy operations ---- */
int access_policy_get_rules_for_role(uint32_t role_id, access_policy_rule_t *rules, uint32_t max, uint32_t *count);
int access_policy_enable_rule(uint32_t rule_id, bool enable);
int access_policy_set_priority(uint32_t rule_id, uint8_t priority);
int access_policy_get_pending_count(uint32_t *count);
int access_policy_cancel_request(uint32_t request_id);
