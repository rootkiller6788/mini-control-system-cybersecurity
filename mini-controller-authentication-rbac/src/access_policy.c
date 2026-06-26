#include "access_policy.h"
#include "rbac_core.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

static access_policy_rule_t g_ar[MAX_POLICY_RULES];
static uint32_t g_rc=0,g_nri=1;
static approval_request_t g_apr[MAX_APPROVAL_REQUESTS];
static uint32_t g_ac=0,g_nai=1;
static bool g_ai=false;

int access_policy_init(void){if(g_ai)return 0;memset(g_ar,0,sizeof(g_ar));memset(g_apr,0,sizeof(g_apr));g_rc=0;g_ac=0;g_nri=1;g_nai=1;g_ai=true;return 0;}
int access_policy_destroy(void){g_ai=false;return 0;}
int access_policy_add_rule(const access_policy_rule_t*r,uint32_t*id){
    if(!g_ai||!r||g_rc>=MAX_POLICY_RULES)return-1;
    g_ar[g_rc]=*r;g_ar[g_rc].rule_id=g_nri++;
    if(id)*id=g_ar[g_rc].rule_id;g_rc++;return 0;}
int access_policy_remove_rule(uint32_t rid){
    for(uint32_t i=0;i<g_rc;i++)if(g_ar[i].rule_id==rid){
        memmove(&g_ar[i],&g_ar[i+1],(g_rc-i-1)*sizeof(access_policy_rule_t));
        g_rc--;return 0;}return-1;}
const access_policy_rule_t*access_policy_get_rule(uint32_t rid){
    for(uint32_t i=0;i<g_rc;i++)if(g_ar[i].rule_id==rid)return&g_ar[i];return NULL;}
uint32_t access_policy_get_rule_count(void){return g_rc;}
static bool tm(uint8_t hs,uint8_t he,uint8_t ch){if(hs==255)return 1;if(hs<=he)return(ch>=hs&&ch<=he);return(ch>=hs||ch<=he);}
static bool dm(uint8_t m,uint8_t d){if(m==0)return 1;return(m&(1<<d))!=0;}
auth_result_t access_policy_evaluate(const uint8_t sid[RBAC_SESSION_ID_LEN],rbac_permission_mask_t p,const policy_context_t*ctx,policy_action_t*ao,uint32_t*ro){
    if(!sid||!ctx||!ao)return AUTH_ERR_INTERNAL;*ao=POLICY_ACTION_ALLOW;if(ro)*ro=0;
    rbac_session_t*s=rbac_session_get(sid);if(!s)return AUTH_ERR_INVALID_USER;
    for(uint32_t i=0;i<g_rc;i++){
        access_policy_rule_t*r=&g_ar[i];if(!r->enabled)continue;
        if(r->target_permission!=PERM_ALL&&(r->target_permission&p)==0)continue;
        if(r->subject_role_id!=0){bool hr=0;for(uint8_t j=0;j<s->active_role_count;j++)if(s->active_roles[j]==r->subject_role_id){hr=1;break;}if(!hr)continue;}
        if(r->zone_filter!=0&&ctx->zone_id!=0&&ctx->zone_id!=r->zone_filter)continue;
        if(!tm(r->hour_start,r->hour_end,ctx->current_hour))continue;
        if(!dm(r->day_of_week_mask,ctx->day_of_week))continue;
        if(r->require_remote&&!ctx->is_remote_access)continue;
        if(r->require_local&&ctx->is_remote_access)continue;
        if(r->min_device_trust>0&&ctx->device_trust_score<r->min_device_trust)continue;
        if(r->require_emergency_mode&&!ctx->is_emergency_mode)continue;
        *ao=r->action;if(ro)*ro=r->rule_id;return AUTH_OK;}return AUTH_OK;}

auth_result_t access_policy_request_approval(const uint8_t rs[RBAC_SESSION_ID_LEN],rbac_permission_mask_t p,const char*j,uint32_t z,uint32_t*ro){
    if(!rs||!ro||g_ac>=MAX_APPROVAL_REQUESTS)return AUTH_ERR_INTERNAL;
    rbac_session_t*s=rbac_session_get(rs);if(!s)return AUTH_ERR_INVALID_USER;
    approval_request_t*r=&g_apr[g_ac];memset(r,0,sizeof(*r));
    r->request_id=g_nai++;r->created_at=(uint64_t)time(NULL);r->expires_at=r->created_at+APPROVAL_DEFAULT_TIMEOUT;
    r->requester_user_id=s->user_id;memcpy(r->requester_session_id,rs,RBAC_SESSION_ID_LEN);
    r->requested_permission=p;r->target_zone_id=z;
    if(j)strncpy(r->justification,j,255);g_ac++;*ro=r->request_id;return AUTH_OK;}

auth_result_t access_policy_approve(const uint8_t as[RBAC_SESSION_ID_LEN],uint32_t rid,bool app,const char*cmt){
    if(!as)return AUTH_ERR_INTERNAL;
    for(uint32_t i=0;i<g_ac;i++){if(g_apr[i].request_id==rid){
        if(g_apr[i].approved||g_apr[i].denied||g_apr[i].expired)return AUTH_ERR_INTERNAL;
        rbac_session_t*s=rbac_session_get(as);if(!s)return AUTH_ERR_INVALID_USER;
        g_apr[i].approver_user_id=s->user_id;
        if(app)g_apr[i].approved=1;else g_apr[i].denied=1;return AUTH_OK;}}return AUTH_ERR_INTERNAL;}

int access_policy_get_pending_approvals(const uint8_t sid[RBAC_SESSION_ID_LEN],approval_request_t*r,uint32_t m,uint32_t*ct){
    if(!r||!ct)return-1;*ct=0;
    for(uint32_t i=0;i<g_ac&&*ct<m;i++)if(!g_apr[i].approved&&!g_apr[i].denied&&!g_apr[i].expired)r[(*ct)++]=g_apr[i];return 0;}

int access_policy_reap_approvals(uint32_t*ec){
    uint32_t cnt=0;uint64_t n=(uint64_t)time(NULL);
    for(uint32_t i=0;i<g_ac;i++)if(!g_apr[i].approved&&!g_apr[i].denied&&!g_apr[i].expired&&n>g_apr[i].expires_at){g_apr[i].expired=1;cnt++;}
    if(ec)*ec=cnt;return 0;}

/* ---- Policy diagnostic functions ---- */
int access_policy_get_rules_for_role(uint32_t role_id, access_policy_rule_t *rules, uint32_t max, uint32_t *count) {
    if (!rules || !count) { return -1; } *count = 0;
    for (uint32_t i = 0; i < g_rc && *count < max; i++) {
        if (g_ar[i].subject_role_id == role_id || g_ar[i].subject_role_id == 0)
            rules[(*count)++] = g_ar[i];
    }
    return 0;
}

int access_policy_enable_rule(uint32_t rule_id, bool enable) {
    for (uint32_t i = 0; i < g_rc; i++) {
        if (g_ar[i].rule_id == rule_id) { g_ar[i].enabled = enable; return 0; }
    }
    return -1;
}

int access_policy_set_priority(uint32_t rule_id, uint8_t priority) {
    for (uint32_t i = 0; i < g_rc; i++) {
        if (g_ar[i].rule_id == rule_id) { g_ar[i].priority = priority; return 0; }
    }
    return -1;
}

int access_policy_get_pending_count(uint32_t *count) {
    if (!count) { return -1; } *count = 0;
    for (uint32_t i = 0; i < g_ac; i++) {
        if (!g_apr[i].approved && !g_apr[i].denied && !g_apr[i].expired) (*count)++;
    }
    return 0;
}

int access_policy_cancel_request(uint32_t request_id) {
    for (uint32_t i = 0; i < g_ac; i++) {
        if (g_apr[i].request_id == request_id) {
            if (g_apr[i].approved || g_apr[i].denied) return -1;
            g_apr[i].expired = true; return 0;
        }
    }
    return -1;
}
