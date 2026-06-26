#include "audit_logger.h"
#include "rbac_core.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* audit_logger.c -- WORM Audit Logger, IEC 62443-3-3 CR 2.8/2.9 */

static audit_entry_t g_buf[AUDIT_MAX_ENTRIES];
static uint32_t g_head=0,g_count=0;
static uint64_t g_seq=0,g_total=0;
static bool g_al_init=false;

int audit_logger_init(void){if(g_al_init)return 0;memset(g_buf,0,sizeof(g_buf));g_head=g_count=0;g_seq=g_total=0;g_al_init=true;return 0;}
int audit_logger_destroy(void){g_al_init=false;return 0;}

uint64_t audit_log_event(uint32_t user_id,const uint8_t*session_id,audit_event_type_t event_type,const char*message,uint32_t source_ip){
    if(!g_al_init)return 0;g_seq++;g_total++;
    audit_entry_t*e=&g_buf[g_head];memset(e,0,sizeof(*e));
    e->sequence_id=g_seq;e->timestamp=(uint64_t)time(NULL);
    e->user_id=user_id;
    if(session_id){uint32_t h=0;for(int i=0;i<RBAC_SESSION_ID_LEN;i++)h=h*31+session_id[i];e->session_id_hash=h;}
    e->event_type=(uint8_t)event_type;
    e->severity=((event_type==AUDIT_EVT_ACCESS_DENIED||event_type==AUDIT_EVT_LOGIN_FAILURE||event_type==AUDIT_EVT_SAFETY_BYPASS||event_type==AUDIT_EVT_EMERGENCY_OVERRIDE)?AUDIT_WARNING:AUDIT_INFO);
    if(event_type==AUDIT_EVT_EMERGENCY_OVERRIDE||event_type==AUDIT_EVT_SAFETY_BYPASS)e->severity=AUDIT_CRITICAL;
    if(message){strncpy(e->message,message,RBAC_AUDIT_ENTRY_MAX_LEN-1);}
    e->source_ip=source_ip;e->fr_category=audit_event_fr_category(event_type);
    g_head=(g_head+1)%AUDIT_MAX_ENTRIES;if(g_count<AUDIT_MAX_ENTRIES)g_count++;
    return g_seq;
}

uint64_t audit_log_access(uint32_t user_id,const uint8_t*session_id,rbac_permission_mask_t perm,bool granted,const char*reason,uint32_t source_ip){
    char msg[RBAC_AUDIT_ENTRY_MAX_LEN];
    if(reason)snprintf(msg,sizeof(msg),"perm=0x%%08X %%s: %%s",perm,granted?"granted":"denied",reason);
    else snprintf(msg,sizeof(msg),"perm=0x%%08X %%s",perm,granted?"granted":"denied");
    return audit_log_event(user_id,session_id,granted?AUDIT_EVT_ACCESS_GRANTED:AUDIT_EVT_ACCESS_DENIED,msg,source_ip);
}

uint64_t audit_log_get_total_count(void){return g_total;}
uint32_t audit_log_get_buffer_count(void){return g_count;}

int audit_log_get_recent(audit_entry_t*e,uint32_t max,uint32_t*c){
    if(!e||!c)return-1;*c=(g_count<max)?g_count:max;
    uint32_t s=(g_head>=*c)?(g_head-*c):(AUDIT_MAX_ENTRIES+g_head-*c);
    for(uint32_t i=0;i<*c;i++)e[i]=g_buf[(s+i)%AUDIT_MAX_ENTRIES];return 0;}

int audit_log_find_by_user(uint32_t uid,audit_entry_t*e,uint32_t max,uint32_t*c){
    if(!e||!c)return-1;*c=0;
    for(uint32_t i=0;i<g_count&&*c<max;i++){
        uint32_t idx=(g_head>=i+1)?(g_head-i-1):(AUDIT_MAX_ENTRIES+g_head-i-1);
        if(g_buf[idx].user_id==uid)e[(*c)++]=g_buf[idx];}return 0;}

int audit_log_find_by_event(audit_event_type_t evt,audit_entry_t*e,uint32_t max,uint32_t*c){
    if(!e||!c)return-1;*c=0;
    for(uint32_t i=0;i<g_count&&*c<max;i++){
        uint32_t idx=(g_head>=i+1)?(g_head-i-1):(AUDIT_MAX_ENTRIES+g_head-i-1);
        if(g_buf[idx].event_type==(uint8_t)evt)e[(*c)++]=g_buf[idx];}return 0;}

int audit_log_find_by_time(uint64_t ts,uint64_t te,audit_entry_t*e,uint32_t max,uint32_t*c){
    if(!e||!c)return-1;*c=0;
    for(uint32_t i=0;i<g_count&&*c<max;i++){
        uint32_t idx=(g_head>=i+1)?(g_head-i-1):(AUDIT_MAX_ENTRIES+g_head-i-1);
        uint64_t t=g_buf[idx].timestamp;
        if(t>=ts&&t<=te)e[(*c)++]=g_buf[idx];}return 0;}

int audit_log_verify_integrity(uint32_t*corr){
    if(!corr)return-1;*corr=0;
    for(uint32_t i=1;i<g_count;i++){
        uint32_t pi=(g_head>=i)?(g_head-i):(AUDIT_MAX_ENTRIES+g_head-i);
        uint32_t ci=(g_head>=i+1)?(g_head-i-1):(AUDIT_MAX_ENTRIES+g_head-i-1);
        if(g_buf[ci].sequence_id!=g_buf[pi].sequence_id+1)(*corr)++;}
    return(*corr>0)?1:0;}

int audit_log_clear(const uint8_t sid[RBAC_SESSION_ID_LEN]){
    if(!sid)return-1;bool auth=false;
    if(rbac_authorize_action(sid,PERM_AUDIT_CLEAR,0,&auth)!=AUTH_OK||!auth)return-1;
    memset(g_buf,0,sizeof(g_buf));g_head=g_count=0;return 0;}

const char*audit_event_type_name(audit_event_type_t t){
    switch(t){
        case AUDIT_EVT_LOGIN_SUCCESS:return"LOGIN_SUCCESS";
        case AUDIT_EVT_LOGIN_FAILURE:return"LOGIN_FAILURE";
        case AUDIT_EVT_LOGOUT:return"LOGOUT";
        case AUDIT_EVT_MFA_SUCCESS:return"MFA_SUCCESS";
        case AUDIT_EVT_MFA_FAILURE:return"MFA_FAILURE";
        case AUDIT_EVT_PASSWORD_CHANGE:return"PASSWORD_CHANGE";
        case AUDIT_EVT_PASSWORD_RESET:return"PASSWORD_RESET";
        case AUDIT_EVT_USER_CREATED:return"USER_CREATED";
        case AUDIT_EVT_USER_DELETED:return"USER_DELETED";
        case AUDIT_EVT_USER_LOCKED:return"USER_LOCKED";
        case AUDIT_EVT_USER_UNLOCKED:return"USER_UNLOCKED";
        case AUDIT_EVT_ROLE_CREATED:return"ROLE_CREATED";
        case AUDIT_EVT_PERM_GRANTED:return"PERM_GRANTED";
        case AUDIT_EVT_PERM_REVOKED:return"PERM_REVOKED";
        case AUDIT_EVT_ACCESS_DENIED:return"ACCESS_DENIED";
        case AUDIT_EVT_ACCESS_GRANTED:return"ACCESS_GRANTED";
        case AUDIT_EVT_SESSION_CREATED:return"SESSION_CREATED";
        case AUDIT_EVT_SESSION_EXPIRED:return"SESSION_EXPIRED";
        case AUDIT_EVT_SESSION_LOCKED:return"SESSION_LOCKED";
        case AUDIT_EVT_CONFIG_CHANGE:return"CONFIG_CHANGE";
        case AUDIT_EVT_FIRMWARE_UPDATE:return"FIRMWARE_UPDATE";
        case AUDIT_EVT_EMERGENCY_OVERRIDE:return"EMERGENCY_OVERRIDE";
        case AUDIT_EVT_SAFETY_BYPASS:return"SAFETY_BYPASS";
        case AUDIT_EVT_SOD_VIOLATION:return"SOD_VIOLATION";
        default:return"UNKNOWN";}}

iec62443_fr_t audit_event_fr_category(audit_event_type_t t){
    switch(t){
        case AUDIT_EVT_LOGIN_SUCCESS:case AUDIT_EVT_LOGIN_FAILURE:
        case AUDIT_EVT_MFA_SUCCESS:case AUDIT_EVT_MFA_FAILURE:return IAC_FR1;
        case AUDIT_EVT_ACCESS_DENIED:case AUDIT_EVT_ACCESS_GRANTED:
        case AUDIT_EVT_SOD_VIOLATION:return IAC_FR2;
        case AUDIT_EVT_CONFIG_CHANGE:case AUDIT_EVT_FIRMWARE_UPDATE:return IAC_FR3;
        case AUDIT_EVT_PASSWORD_CHANGE:case AUDIT_EVT_PASSWORD_RESET:return IAC_FR4;
        case AUDIT_EVT_NETWORK_ANOMALY:return IAC_FR5;
        default:return IAC_FR6;}}
