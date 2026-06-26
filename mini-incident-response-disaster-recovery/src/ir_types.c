/**
 * @file ir_types.c
 * @brief Implementation of IR/DR type utility functions.
 *
 * Provides enum-to-string conversions, validation functions,
 * and type-level utilities that are used across all IR/DR modules.
 *
 * @knowledge L1-L4: Type system, validation logic, standards mapping
 */

#include "ir_types.h"
#include <string.h>
#include <math.h>

/* ---------- L1: Enum to string conversions ---------- */

const char *ir_severity_name(IrSeverity s) {
    static const char *names[] = {
        "None",
        "Low",
        "Medium",
        "High",
        "Critical",
        "Catastrophic"
    };
    if (s >= 0 && s <= 5) return names[(int)s];
    return "Unknown";
}

const char *ir_category_name(IrCategory c) {
    static const char *names[] = {
        "Malware/Ransomware",
        "Unauthorized Access",
        "Insider Threat",
        "Denial of Service",
        "Data Breach",
        "Equipment Failure",
        "Supply Chain",
        "Physical Attack",
        "Policy Violation",
        "Unknown"
    };
    if (c >= 0 && c <= 9) return names[(int)c];
    return "Unknown";
}

const char *ir_phase_name(IrPhase p) {
    static const char *names[] = {
        "Preparation",
        "Detection & Analysis",
        "Containment",
        "Eradication",
        "Recovery",
        "Lessons Learned"
    };
    if (p >= 0 && p <= 5) return names[(int)p];
    return "Unknown";
}

const char *dr_tier_name(DrTier t) {
    static const char *names[] = {
        "Tier 0 - Cold / No Data Backup",
        "Tier 1 - Warm Backup / Manual Restore",
        "Tier 2 - Hot Replication",
        "Tier 3 - Active/Active Automated Failover",
        "Tier 4 - Zero Data Loss Synchronous"
    };
    if (t >= 0 && t <= 4) return names[(int)t];
    return "Unknown Tier";
}

const char *backup_type_name(BackupType b) {
    static const char *names[] = {
        "Full",
        "Incremental",
        "Differential",
        "Delta",
        "Snapshot"
    };
    if (b >= 0 && b <= 4) return names[(int)b];
    return "Unknown";
}

const char *escalation_level_name(EscalationLevel e) {
    static const char *names[] = {
        "None",
        "Team Lead",
        "Management",
        "Executive",
        "Regulatory",
        "Law Enforcement"
    };
    if (e >= 0 && e <= 5) return names[(int)e];
    return "Unknown";
}

/* ---------- L2: Notification deadlines per severity ---------- */

double ir_severity_notification_deadline(IrSeverity s) {
    switch (s) {
        case IR_SEVERITY_NONE:         return 168.0; /* 7 days, no urgency */
        case IR_SEVERITY_LOW:          return 24.0;  /* Within 24 hours */
        case IR_SEVERITY_MEDIUM:       return 8.0;   /* Within 8 hours */
        case IR_SEVERITY_HIGH:         return 4.0;   /* Within 4 hours */
        case IR_SEVERITY_CRITICAL:     return 1.0;   /* Within 1 hour (CISA rule) */
        case IR_SEVERITY_CATASTROPHIC: return 0.25;  /* Within 15 minutes */
        default:                       return 24.0;
    }
}

/* ---------- L2: Playbook mapping ---------- */

int ir_category_recommended_playbook(IrCategory c, char *playbook_id, size_t max_len) {
    if (!playbook_id || max_len == 0) return -1;
    const char *playbook;
    switch (c) {
        case IR_CAT_MALWARE_RANSOMWARE:  playbook = "PB-MAL-001"; break;
        case IR_CAT_UNAUTHORIZED_ACCESS: playbook = "PB-UNA-001"; break;
        case IR_CAT_INSIDER_THREAT:      playbook = "PB-INS-001"; break;
        case IR_CAT_DOS_ATTACK:          playbook = "PB-DOS-001"; break;
        case IR_CAT_DATA_BREACH:         playbook = "PB-DAT-001"; break;
        case IR_CAT_EQUIPMENT_FAILURE:   playbook = "PB-EQU-001"; break;
        case IR_CAT_SUPPLY_CHAIN:        playbook = "PB-SUP-001"; break;
        case IR_CAT_PHYSICAL_ATTACK:     playbook = "PB-PHY-001"; break;
        case IR_CAT_POLICY_VIOLATION:    playbook = "PB-POL-001"; break;
        case IR_CAT_UNKNOWN:             playbook = "PB-UNK-001"; break;
        default:                         return -1;
    }
    size_t len = strlen(playbook);
    if (len >= max_len) return -1;
    memcpy(playbook_id, playbook, len + 1);
    return 0;
}

/* ---------- L2: Incident record validation ---------- */

static int is_valid_severity(IrSeverity s) {
    return s >= IR_SEVERITY_NONE && s <= IR_SEVERITY_CATASTROPHIC;
}

static int is_valid_category(IrCategory c) {
    return c >= IR_CAT_MALWARE_RANSOMWARE && c <= IR_CAT_UNKNOWN;
}

static int is_valid_phase(IrPhase p) {
    return p >= IR_PHASE_PREPARATION && p <= IR_PHASE_LESSONS_LEARNED;
}

int ir_validate_incident_record(const IncidentRecord *r) {
    if (!r) return -1;
    if (r->incident_id[0] == '\0') return -2;  /* Missing incident ID */
    if (!is_valid_category(r->category)) return -3;
    if (!is_valid_severity(r->initial_severity)) return -4;
    if (!is_valid_severity(r->current_severity)) return -5;
    if (!is_valid_phase(r->phase)) return -6;
    if (r->detection_time <= 0) return -7;       /* Missing detection time */
    if (r->affected_system[0] == '\0') return -8; /* Missing affected system */
    /* Phase completion consistency checks */
    if (r->phase >= IR_PHASE_CONTAINMENT && r->containment_time <= 0) return -9;
    if (r->phase >= IR_PHASE_ERADICATION && r->eradication_time <= 0) return -10;
    if (r->phase >= IR_PHASE_RECOVERY && r->recovery_time <= 0) return -11;
    /* Severity escalation can only go up */
    if (r->current_severity < r->initial_severity) return -12;
    return 0;
}

/* ---------- L2: Chain of custody validation ---------- */

int ir_validate_chain_of_custody(const EvidenceItem *e) {
    if (!e) return -1;
    if (e->evidence_id[0] == '\0') return -2;  /* Missing evidence ID */
    if (e->collector_name[0] == '\0') return -3; /* Missing collector */
    if (e->collection_time <= 0) return -4;     /* Missing collection time */
    /* Validate custody transfer chain:
     * Each transfer must be after the previous one and after collection time.
     */
    for (int i = 0; i < e->chain_of_custody_count; i++) {
        int64_t prev_time = (i == 0) ? e->collection_time
                                     : e->custody_transfer_times[i - 1];
        if (e->custody_transfer_times[i] <= prev_time) return -5;
        if (e->custody_transfer_to[i][0] == '\0') return -6;
    }
    /* If sealed, no unaccounted gaps should exist */
    if (e->is_sealed && e->chain_of_custody_count == 0) return -7;
    return 0;
}

/* ---------- L2: BIA composite risk score ---------- */

double bia_composite_risk_score(const BiaAsset *asset) {
    if (!asset) return 0.0;
    /* Weighted risk score with higher weight on safety for ICS.
     * Weights calibrated per NIST SP 800-34 and ICS industry practice:
     *   Safety: 0.40  (highest priority in ICS)
     *   Environmental: 0.20
     *   Financial: 0.15
     *   Regulatory: 0.15
     *   Reputational: 0.10
     */
    const double w_safety = 0.40;
    const double w_env    = 0.20;
    const double w_fin    = 0.15;
    const double w_reg    = 0.15;
    const double w_rep    = 0.10;

    double score = w_safety * asset->safety_impact
                 + w_env    * asset->environmental_impact
                 + w_fin    * fmin(asset->financial_impact / 1000000.0, 1.0)
                 + w_reg    * asset->regulatory_impact
                 + w_rep    * asset->reputational_impact;

    if (score < 0.0) score = 0.0;
    if (score > 1.0) score = 1.0;
    return score;
}

/* ---------- L2: DR tier determination ---------- */

DrTier dr_tier_for_targets(double rto_hours, double rpo_hours) {
    /* Tier selection based on achievable RTO/RPO per tier.
     * Conservative estimates ? real capability depends on implementation.
     *
     * Tier 4 (zero data loss):  RTO < 0.02h (1 min),  RPO = 0
     * Tier 3 (active/active):   RTO < 0.25h (15 min), RPO < 0.02h
     * Tier 2 (hot replication): RTO < 4h,             RPO < 4h
     * Tier 1 (warm backup):     RTO < 48h,            RPO < 24h
     * Tier 0 (cold):            RTO > 48h,            RPO > 24h
     */
    if (rto_hours <= 0.02 && rpo_hours <= 0.0)
        return DR_TIER_4_ZERO_DATA_LOSS;
    if (rto_hours <= 0.25 && rpo_hours <= 0.02)
        return DR_TIER_3_ACTIVE_ACTIVE;
    if (rto_hours <= 4.0 && rpo_hours <= 4.0)
        return DR_TIER_2_HOT_REPLICATION;
    if (rto_hours <= 48.0 && rpo_hours <= 24.0)
        return DR_TIER_1_WARM_BACKUP;
    return DR_TIER_0_COLD_NO_DATA;
}
