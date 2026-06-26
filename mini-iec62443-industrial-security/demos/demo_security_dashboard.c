/**
 * @file demo_security_dashboard.c
 * @brief Demo: IACS Security Dashboard -- Operational View
 *
 * Simulates a real-time security status dashboard for an industrial
 * control system. Displays zone SL compliance, active threats,
 * audit log summary, and zero-trust device trust scores.
 */

#include <stdio.h>
#include <string.h>
#include "../include/iec62443_defs.h"
#include "../include/iec62443_risk.h"
#include "../include/iec62443_zone_conduit.h"
#include "../include/iec62443_crypto.h"
#include "../include/iec62443_access.h"
#include "../include/iec62443_audit.h"
#include "../include/iec62443_defense.h"

static void print_bar(const char* label, double pct)
{
    int bar_len = (int)(pct * 30.0);
    printf("  %-25s [", label);
    for (int i = 0; i < 30; i++) {
        printf("%c", (i < bar_len) ? '#' : ' ');
    }
    printf("] %5.1f%%\n", pct * 100.0);
}

int main(void)
{
    printf("+==============================================================+\n");
    printf("|  IACS SECURITY DASHBOARD -- Gas Processing Plant             |\n");
    printf("|  Standard: IEC 62443-3-3 SL-2 Target                        |\n");
    printf("+==============================================================+\n\n");

    /* Zone SL Compliance */
    printf("--- ZONE SECURITY LEVEL COMPLIANCE ---\n\n");

    iec62443_zone_t zones[5];
    iec62443_zone_init(&zones[0], 1, "Enterprise (L4-L5)", IEC62443_ZONE_ENTERPRISE, IEC62443_ZONE_LOW);
    zones[0].sl_target = IEC62443_SL1; zones[0].sl_achieved = IEC62443_SL1;

    iec62443_zone_init(&zones[1], 2, "Industrial DMZ (L3.5)", IEC62443_ZONE_DMZ, IEC62443_ZONE_MEDIUM);
    zones[1].sl_target = IEC62443_SL2; zones[1].sl_achieved = IEC62443_SL2;

    iec62443_zone_init(&zones[2], 3, "SCADA/HMI (L2)", IEC62443_ZONE_SUPERVISORY, IEC62443_ZONE_HIGH);
    zones[2].sl_target = IEC62443_SL2; zones[2].sl_achieved = IEC62443_SL2;

    iec62443_zone_init(&zones[3], 4, "DCS/PLC (L1)", IEC62443_ZONE_BASIC_CTRL, IEC62443_ZONE_HIGH);
    zones[3].sl_target = IEC62443_SL2; zones[3].sl_achieved = IEC62443_SL3;

    iec62443_zone_init(&zones[4], 5, "SIS Safety (L1-SIS)", IEC62443_ZONE_SAFETY, IEC62443_ZONE_CRITICAL);
    zones[4].sl_target = IEC62443_SL3; zones[4].sl_achieved = IEC62443_SL3;

    int zones_ok = 0;
    for (int i = 0; i < 5; i++) {
        if (iec62443_zone_is_compliant(&zones[i])) zones_ok++;
        printf("Zone %u: %s -- SL-T=SL-%d SL-A=SL-%d [%s]\n",
               zones[i].zone_id, zones[i].name,
               (int)zones[i].sl_target, (int)zones[i].sl_achieved,
               iec62443_zone_is_compliant(&zones[i]) ? "OK" : "GAP");
    }
    print_bar("Zone Compliance", (double)zones_ok / 5.0);

    /* Risk Summary */
    printf("\n--- RISK ASSESSMENT SUMMARY ---\n\n");

    iec62443_risk_register_t rr;
    iec62443_risk_register_init(&rr, 10);

    iec62443_likelihood_t likes[] = { IEC62443_LIKELIHOOD_POSSIBLE, IEC62443_LIKELIHOOD_UNLIKELY,
        IEC62443_LIKELIHOOD_LIKELY, IEC62443_LIKELIHOOD_POSSIBLE, IEC62443_LIKELIHOOD_UNLIKELY };
    iec62443_impact_t imps[] = { IEC62443_IMPACT_MAJOR, IEC62443_IMPACT_CATASTROPHIC,
        IEC62443_IMPACT_MODERATE, IEC62443_IMPACT_MAJOR, IEC62443_IMPACT_MODERATE };

    int high_risks = 0;
    for (int i = 0; i < 5; i++) {
        iec62443_risk_event_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.event_id = (uint32_t)(i + 1);
        evt.unmitigated_likelihood = likes[i];
        evt.unmitigated_impact = imps[i];
        iec62443_risk_register_add(&rr, &evt);

        iec62443_risk_level_t rl = iec62443_risk_matrix_lookup(likes[i], imps[i]);
        if (rl >= IEC62443_RISK_UNDESIRABLE) high_risks++;

        printf("Risk %u: %s (%s) -- SL-%d\n", evt.event_id,
               iec62443_risk_level_to_string(rl),
               iec62443_impact_to_string(imps[i]),
               (int)iec62443_risk_to_sl(rl));
    }

    printf("\n  High-risk events: %d of 5\n", high_risks);
    printf("  Aggregated risk (RMS): %.2f / 25\n", iec62443_risk_register_aggregate(&rr));
    iec62443_risk_register_free(&rr);

    /* Defense-in-Depth */
    printf("\n--- DEFENSE-IN-DEPTH POSTURE ---\n\n");
    const iec62443_defense_layer_desc_t* layers[7];
    for (int i = 0; i < 7; i++) layers[i] = iec62443_defense_layer_get((iec62443_defense_layer_t)i);
    uint32_t eff_l2 = iec62443_defense_assess(layers, 7, IEC62443_SL2);
    printf("  SL-2 layers: %u / 7\n", eff_l2);
    printf("  Posture: %s\n", eff_l2 >= 4 ? "ADEQUATE" : "NEEDS IMPROVEMENT");

    /* Zero-Trust Status */
    printf("\n--- ZERO-TRUST DEVICE STATUS ---\n\n");
    iec62443_zt_device_t hmi, plc, sis;
    memset(&hmi, 0, sizeof(hmi)); hmi.device_id = 1; hmi.trust_score = 85;
    memset(&plc, 0, sizeof(plc)); plc.device_id = 2; plc.trust_score = 72;
    memset(&sis, 0, sizeof(sis)); sis.device_id = 3; sis.trust_score = 95;
    printf("  HMI-01 (ID=%u): Trust %u%% [%s]\n", hmi.device_id, hmi.trust_score,
           hmi.trust_score >= 50 ? "OK" : "LOW");
    printf("  PLC-02 (ID=%u): Trust %u%% [%s]\n", plc.device_id, plc.trust_score,
           plc.trust_score >= 50 ? "OK" : "LOW");
    printf("  SIS-03 (ID=%u): Trust %u%% [%s]\n", sis.device_id, sis.trust_score,
           sis.trust_score >= 50 ? "OK" : "LOW");

    /* Audit Summary */
    printf("\n--- AUDIT LOG SUMMARY ---\n\n");
    iec62443_audit_log_t alog;
    iec62443_audit_log_init(&alog);
    iec62443_audit_log_append(&alog, IEC62443_AUDIT_INFO, IEC62443_AUDIT_LOGIN, 101, 1, 0, "Operator login");
    iec62443_audit_log_append(&alog, IEC62443_AUDIT_WARNING, IEC62443_AUDIT_ACCESS_DENIED, 102, 4, 0, "Unauthorized PLC download");
    iec62443_audit_log_append(&alog, IEC62443_AUDIT_CRITICAL, IEC62443_AUDIT_SIS_BYPASS, 104, 5, 0, "SIS bypassed");

    uint32_t tampered = iec62443_audit_log_verify(&alog);
    printf("  Events: 3 | Integrity: %s\n", tampered == 0 ? "CLEAN" : "TAMPERED!");
    printf("  Alerts: 1 CRITICAL, 1 WARNING\n");

    /* Overall */
    printf("\n+==============================================================+\n");
    printf("|  OVERALL STATUS: COMPLIANT (meets SL-2 target)              |\n");
    printf("+==============================================================+\n");

    return 0;
}
