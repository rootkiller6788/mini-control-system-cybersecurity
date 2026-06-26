/**
 * @file example_risk_assessment.c
 * @brief L6 Example: Complete IACS Risk Assessment per IEC 62443-3-2
 *
 * Demonstrates a realistic risk assessment workflow for a chemical
 * reactor control system:
 *   1. Identify threat sources for the IACS
 *   2. Perform qualitative risk matrix lookup
 *   3. Compute semi-quantitative risk scores
 *   4. Map risks to security levels
 *   5. Prioritize risks for mitigation
 *
 * This example models a scenario inspired by real-world ICS
 * security incidents (e.g., TRITON/TRISIS attack on SIS, 2017).
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../include/iec62443_defs.h"
#include "../include/iec62443_risk.h"

int main(void)
{
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  IEC 62443-3-2: Chemical Reactor IACS Risk Assessment        ║\n");
    printf("║  Inspired by: TRITON/TRISIS attack on Safety PLC (2017)      ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n\n");

    /* ── Step 1: Identify Threat Sources ── */
    printf("── Step 1: Threat Source Identification ──\n");
    printf("%-35s %8s %8s %8s\n", "Threat Source", "Motiv.", "Resrc.", "SL-T");

    iec62443_threat_source_t threats[] = {
        IEC62443_THREAT_INSIDER_DISGRUNTLED,
        IEC62443_THREAT_CRIMINAL,
        IEC62443_THREAT_NATION_STATE
    };

    for (int i = 0; i < 3; i++) {
        const iec62443_threat_source_desc_t* ts = iec62443_threat_source_get(threats[i]);
        printf("%-35s %8.1f %8.1f %8s\n",
               ts->label, ts->motivation, ts->resources,
               iec62443_sl_to_string(ts->typical_sl_needed));
    }
    printf("\n");

    /* ── Step 2: Risk Event Register ── */
    printf("── Step 2: Risk Register Creation ──\n");

    iec62443_risk_event_t events[] = {
        { 1, "Unauthorized PLC reprogramming via engineering workstation",
          101, 0,
          IEC62443_LIKELIHOOD_POSSIBLE, IEC62443_IMPACT_CATASTROPHIC,
          IEC62443_LIKELIHOOD_UNLIKELY, IEC62443_IMPACT_MAJOR,
          IEC62443_SL3, 5000000.0 },
        { 2, "Safety PLC logic tampering (TRITON-style attack)",
          102, 0,
          IEC62443_LIKELIHOOD_UNLIKELY, IEC62443_IMPACT_CATASTROPHIC,
          IEC62443_LIKELIHOOD_RARE, IEC62443_IMPACT_CATASTROPHIC,
          IEC62443_SL4, 50000000.0 },
        { 3, "HMI credential brute-force from compromised IT network",
          101, 0,
          IEC62443_LIKELIHOOD_LIKELY, IEC62443_IMPACT_MAJOR,
          IEC62443_LIKELIHOOD_UNLIKELY, IEC62443_IMPACT_MODERATE,
          IEC62443_SL2, 2000000.0 },
        { 4, "Modbus TCP packet injection on fieldbus segment",
          103, 0,
          IEC62443_LIKELIHOOD_POSSIBLE, IEC62443_IMPACT_MAJOR,
          IEC62443_LIKELIHOOD_RARE, IEC62443_IMPACT_MINOR,
          IEC62443_SL2, 1000000.0 },
        { 5, "Insider disables audit logging to cover tracks",
          101, 0,
          IEC62443_LIKELIHOOD_UNLIKELY, IEC62443_IMPACT_MODERATE,
          IEC62443_LIKELIHOOD_RARE, IEC62443_IMPACT_NEGLIGIBLE,
          IEC62443_SL1, 500000.0 },
        { 6, "Ransomware propagates from enterprise to OT via unpatched IDMZ",
          100, 0,
          IEC62443_LIKELIHOOD_LIKELY, IEC62443_IMPACT_MAJOR,
          IEC62443_LIKELIHOOD_UNLIKELY, IEC62443_IMPACT_MODERATE,
          IEC62443_SL2, 10000000.0 },
    };
    int n_events = sizeof(events) / sizeof(events[0]);

    iec62443_risk_register_t rr;
    iec62443_risk_register_init(&rr, n_events + 4);
    for (int i = 0; i < n_events; i++) {
        iec62443_risk_register_add(&rr, &events[i]);
    }

    printf("Risk register contains %u events.\n\n", rr.num_events);

    /* ── Step 3: Qualitative Assessment ── */
    printf("── Step 3: Qualitative Risk Assessment ──\n");
    printf("%-45s %12s %12s %12s %6s\n",
           "Risk Event", "Likelihood", "Impact", "Risk Level", "SL-T");

    for (uint32_t i = 0; i < rr.num_events; i++) {
        iec62443_risk_level_t rl = iec62443_risk_matrix_lookup(
            rr.events[i].unmitigated_likelihood,
            rr.events[i].unmitigated_impact);
        iec62443_sl_t sl = iec62443_risk_to_sl(rl);

        char desc[46];
        strncpy(desc, rr.events[i].description, 44);
        desc[44] = '\0';

        printf("%-45s %12s %12s %12s   SL-%d\n",
               desc,
               iec62443_likelihood_to_string(rr.events[i].unmitigated_likelihood),
               iec62443_impact_to_string(rr.events[i].unmitigated_impact),
               iec62443_risk_level_to_string(rl),
               (int)sl);
    }
    printf("\n");

    /* ── Step 4: Semi-Quantitative Scores ── */
    printf("── Step 4: Semi-Quantitative Risk Scores ──\n");
    printf("%-45s %8s %6s\n", "Risk Event", "Score/25", "ALE ($)");

    for (uint32_t i = 0; i < rr.num_events; i++) {
        double score = iec62443_risk_score(
            rr.events[i].unmitigated_likelihood,
            rr.events[i].unmitigated_impact);

        char desc[46];
        strncpy(desc, rr.events[i].description, 44);
        desc[44] = '\0';

        printf("%-45s %8.1f $%'.0f\n", desc, score, rr.events[i].quantitative_ale);
    }
    printf("\n");

    /* ── Step 5: Aggregated Risk ── */
    double agg = iec62443_risk_register_aggregate(&rr);
    printf("── Step 5: Aggregated Risk Score (RMS) ──\n");
    printf("Aggregated zone risk: %.2f / 25\n\n", agg);

    uint32_t above_undesirable = iec62443_risk_register_count_above(
        &rr, IEC62443_RISK_UNDESIRABLE);
    printf("Events >= Undesirable: %u of %u\n\n", above_undesirable, rr.num_events);

    /* ── Step 6: Prioritization ── */
    printf("── Step 6: Risk Mitigation Prioritization ──\n");
    uint32_t n_priorities = 0;
    iec62443_risk_priority_t* priorities = iec62443_risk_prioritize(
        &rr, 0.6, 0.2, 0.2, &n_priorities);

    printf("%-45s %10s %12s\n", "Risk Event", "Priority", "Risk Level");
    printf("───────────────────────────────────────────────────────────────\n");
    for (uint32_t i = 0; i < n_priorities; i++) {
        const char* evt_desc = "";
        for (uint32_t j = 0; j < rr.num_events; j++) {
            if (rr.events[j].event_id == priorities[i].event_id) {
                evt_desc = rr.events[j].description;
                break;
            }
        }
        char desc[46];
        strncpy(desc, evt_desc, 44); desc[44] = '\0';
        printf("%-45s %10.3f %12s\n",
               desc,
               priorities[i].priority_score,
               iec62443_risk_level_to_string(priorities[i].risk_level));
    }
    printf("\n");

    /* ── Step 7: Control Cost-Benefit ── */
    printf("── Step 7: Control Cost-Benefit Analysis ──\n");
    printf("SIS Logic Tampering: ALE_before=$50M, ALE_after=$5M\n");
    printf("  Cost of Hardened SIS Gateway = $200,000\n");

    int justified = iec62443_control_cost_justified(50000000.0, 5000000.0,
                                                     200000.0, 5.0);
    printf("  Horizon: 5 years → %s\n\n",
           justified ? "JUSTIFIED (ROI positive)" : "NOT JUSTIFIED");

    /* ── Step 8: Zone Risk Summary ── */
    printf("── Step 8: Zone Risk Summary ──\n");
    iec62443_zone_t zones[3];
    iec62443_zone_init(&zones[0], 101, "Basic Control Zone (DCS)",
                       IEC62443_ZONE_BASIC_CTRL, IEC62443_ZONE_HIGH);
    iec62443_zone_init(&zones[1], 102, "Safety Zone (SIS)",
                       IEC62443_ZONE_SAFETY, IEC62443_ZONE_CRITICAL);
    iec62443_zone_init(&zones[2], 103, "Fieldbus Zone (Modbus)",
                       IEC62443_ZONE_FIELDBUS, IEC62443_ZONE_MEDIUM);

    printf("%-35s %6s %6s %6s %4s\n",
           "Zone", "SL-T", "SL-A", "SL-C", "Gap");
    for (int i = 0; i < 3; i++) {
        printf("%-35s   SL-%d   SL-%d   SL-%d   %+d\n",
               zones[i].name,
               (int)zones[i].sl_target,
               (int)zones[i].sl_achieved,
               (int)zones[i].sl_capability,
               iec62443_zone_sl_gap(&zones[i]));
    }

    /* Cleanup */
    free(priorities);
    iec62443_risk_register_free(&rr);

    printf("\n✓ Risk assessment complete. Target: SL-3 for SIS zone.\n");
    return 0;
}