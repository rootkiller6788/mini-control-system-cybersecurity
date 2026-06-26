#include "auth_engine.h"
#include "rbac_core.h"
#include "credential_manager.h"
#include "session_manager.h"
#include "audit_logger.h"
#include <stdio.h>
#include <string.h>

/*
 * example_emergency_override.c -- Emergency access control scenario.
 *
 * Demonstrates: emergency role with bypass permissions, audit logging
 * of safety-critical operations, elevated authentication requirements.
 *
 * Maps to IEC 62443-3-3 CR 2.3 (Use Control) and IEC 61511 functional
 * safety override procedures for industrial control systems.
 */

int main(void) {
    printf("=== Emergency Override Example ===\n\n");

    rbac_init();
    credmgr_init();
    session_mgr_init();
    auth_engine_init();
    audit_logger_init();

    /* Define roles */
    uint32_t oper = rbac_role_create("Operator", "Standard operations");
    uint32_t supv = rbac_role_create("Supervisor", "Shift supervisor");
    uint32_t emerg = rbac_role_create("Emergency", "Emergency response");

    /* Operator permissions */
    rbac_permission_t p;
    memset(&p, 0, sizeof(p));
    p.mask = PERM_READ_STATUS; rbac_role_grant_permission(oper, p);
    p.mask = PERM_WRITE_SETPOINT; rbac_role_grant_permission(oper, p);

    /* Supervisor inherits Operator + more */
    rbac_role_set_parent(supv, oper);
    p.mask = PERM_FORCE_IO; rbac_role_grant_permission(supv, p);
    p.mask = PERM_ACK_ALARM; rbac_role_grant_permission(supv, p);

    /* Emergency role - bypass safety, emergency stop, high auth level */
    p.mask = PERM_EMERGENCY_STOP; rbac_role_grant_permission(emerg, p);
    p.mask = PERM_BYPASS_SAFETY; rbac_role_grant_permission(emerg, p);
    rbac_role_set_min_auth_level(emerg, AUTH_LEVEL_TWO);

    /* Create users */
    uint32_t op_user = rbac_user_create("operator1", "Operator One");
    rbac_user_assign_role(op_user, oper);

    uint32_t sp_user = rbac_user_create("supervisor1", "Supervisor One");
    rbac_user_assign_role(sp_user, supv);

    /* Test: operator cannot bypass safety */
    bool op_can_bypass;
    uint8_t op_sid[RBAC_SESSION_ID_LEN];
    /* Create operator session directly */
    uint32_t op_roles[] = { oper };
    rbac_session_create(op_user, op_roles, 1, op_sid);
    rbac_session_t *s = rbac_session_get(op_sid);
    s->state = SESSION_ACTIVE;
    s->auth_level_achieved = AUTH_LEVEL_SINGLE;
    
    rbac_authorize_action(op_sid, PERM_BYPASS_SAFETY, 0, &op_can_bypass);
    printf("Operator bypass safety: %s\n", op_can_bypass ? "GRANTED" : "DENIED");

    /* Audit the denial */
    audit_log_access(op_user, op_sid, PERM_BYPASS_SAFETY, false, "Safety bypass requires emergency role", 0x0A000001);

    /* Test: supervisor can force IO (inherited from operators + own) */
    uint32_t sp_roles[] = { supv };
    uint8_t sp_sid[RBAC_SESSION_ID_LEN];
    rbac_session_create(sp_user, sp_roles, 1, sp_sid);
    s = rbac_session_get(sp_sid);
    s->state = SESSION_ACTIVE;
    s->auth_level_achieved = AUTH_LEVEL_SINGLE;

    bool sp_can_force;
    rbac_authorize_action(sp_sid, PERM_FORCE_IO, 0, &sp_can_force);
    printf("Supervisor force IO:  %s\n", sp_can_force ? "GRANTED" : "DENIED");

    /* Check audit log */
    uint32_t buf_count = audit_log_get_buffer_count();
    uint64_t total = audit_log_get_total_count();
    printf("\nAudit log: %u entries in buffer, %llu total\n",
           (unsigned)buf_count, (unsigned long long)total);

    /* Verify audit integrity */
    uint32_t corrupt;
    audit_log_verify_integrity(&corrupt);
    printf("Audit integrity: %s\n", corrupt == 0 ? "INTACT" : "CORRUPTED");

    audit_logger_destroy();
    credmgr_destroy();
    rbac_destroy();

    printf("\n=== Example Complete ===\n");
    return 0;
}
