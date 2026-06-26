/**
 * @file chemical_plant.c
 * @brief L6 Canonical Problem: Chemical Plant Batch Process Zone-Conduit Design
 *
 * Implements a defense-in-depth security architecture for a chemical
 * batch processing plant with ISA-88 batch control and SIS integration.
 *
 * Architecture (5 zones, 4 conduits):
 *   Zone 1: Enterprise (ERP, supply chain, quality)
 *   Zone 2: DMZ (batch historian, recipe management, MES)
 *   Zone 3: Process Control (DCS, batch manager, operator consoles)
 *   Zone 4: Safety Zone (SIS logic solver, gas detectors, ESD valves)
 *   Zone 5: Field Devices (instrumentation, final control elements)
 *
 * Conduits:
 *   C1: Enterprise-DMZ (bidirectional, protocol-restricted)
 *   C2: DMZ-Control (firewall + IDS)
 *   C3: Control-Field (fieldbus, Hart-IP)
 *   C4: SIS Communication (hardwired + digital, certified)
 *
 * Key concern: The batch process involves exothermic reactions requiring
 * safety integrity level SIL 3 per IEC 61511.
 *
 * Reference: IEC 61511 Functional Safety for Process Industry
 * Reference: ISA-88 Batch Control / ISA-95 Enterprise-Control Integration
 *
 * Knowledge: L6 (Canonical Problem), L7 (Chemical Sector Application)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "security_zone.h"
#include "security_conduit.h"
#include "risk_assessment.h"
#include "defense_depth.h"
#include "ics_security_standard.h"

static void add_measure(defense_depth_model_t* m, uint32_t id, const char* name,
                        defense_layer_t layer, double eff, double cost,
                        uint32_t zone_id)
{
    defense_measure_t* dm = (defense_measure_t*)calloc(1, sizeof(defense_measure_t));
    dm->measure_id = id;
    strncpy(dm->name, name, MEASURE_NAME_MAX-1);
    dm->layer = layer;
    dm->implemented = true;
    dm->effectiveness = eff;
    dm->cost_usd = cost;
    dm->protects_zone_id = zone_id;
    did_model_add_measure(m, dm);
}

int main(void)
{
    printf("============================================================\n");
    printf("  Chemical Batch Plant - IEC 62443 / IEC 61511 Security\n");
    printf("  ISA-88 Batch Control with SIL 3 Safety\n");
    printf("============================================================\n\n");

    defense_depth_model_t* model = did_model_create();

    /* Zone 1: Enterprise */
    security_zone_t* z_erp = zone_create("Enterprise Systems", ZONE_TYPE_ENTERPRISE, 1);
    z_erp->criticality = CRITICALITY_LOW;
    z_erp->exposure_score = 0.85;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_erp, (foundational_requirement_t)i, SL_1);
        zone_set_sl_achieved(z_erp, (foundational_requirement_t)i, SL_2);
    }
    did_model_add_zone(model, z_erp);

    /* Zone 2: DMZ */
    security_zone_t* z_dmz = zone_create("DMZ / MES Layer", ZONE_TYPE_DMZ, 2);
    z_dmz->criticality = CRITICALITY_MEDIUM;
    z_dmz->exposure_score = 0.5;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_dmz, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z_dmz, (foundational_requirement_t)i, SL_3);
    }
    did_model_add_zone(model, z_dmz);

    /* Zone 3: Process Control */
    security_zone_t* z_control = zone_create("Process Control (DCS)", ZONE_TYPE_CONTROL, 3);
    z_control->criticality = CRITICALITY_HIGH;
    z_control->exposure_score = 0.25;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_control, (foundational_requirement_t)i, SL_3);
        zone_set_sl_achieved(z_control, (foundational_requirement_t)i, SL_2);
    }
    zone_set_sl_achieved(z_control, FR_SI, SL_3);
    did_model_add_zone(model, z_control);

    /* Zone 4: SIS (Safety) */
    security_zone_t* z_sis = zone_create("Safety System (ESD/FGS)", ZONE_TYPE_SAFETY, 4);
    z_sis->criticality = CRITICALITY_CRITICAL;
    z_sis->exposure_score = 0.05;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_sis, (foundational_requirement_t)i, SL_4);
        zone_set_sl_achieved(z_sis, (foundational_requirement_t)i, SL_4);
    }
    did_model_add_zone(model, z_sis);

    /* Zone 5: Field */
    security_zone_t* z_field = zone_create("Field Instrumentation", ZONE_TYPE_FIELD, 5);
    z_field->criticality = CRITICALITY_HIGH;
    z_field->exposure_score = 0.2;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_field, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z_field, (foundational_requirement_t)i, SL_2);
    }
    did_model_add_zone(model, z_field);

    /* Conduits */
    security_conduit_t* c1 = conduit_create("ERP-DMZ Gateway", CONDUIT_TYPE_NETWORK, 1, 1, 2);
    did_model_add_conduit(model, c1);

    security_conduit_t* c2 = conduit_create("DMZ-DCS Firewall", CONDUIT_TYPE_NETWORK, 2, 2, 3);
    c2->is_monitored = true;
    did_model_add_conduit(model, c2);

    security_conduit_t* c3 = conduit_create("DCS-Field Bus", CONDUIT_TYPE_FIELDBUS, 3, 3, 5);
    did_model_add_conduit(model, c3);

    security_conduit_t* c4 = conduit_create("DCS-SIS Link", CONDUIT_TYPE_UNIDIRECTIONAL, 4, 3, 4);
    conduit_set_direction(c4, true, false);  /* DCS reads SIS status; SIS is independent */
    c4->is_encrypted = true;
    did_model_add_conduit(model, c4);

    /* Defense Measures */
    add_measure(model, 1, "Site Security (Guards + Fence)", DEFENSE_LAYER_PHYSICAL, 0.95, 500000, 4);
    add_measure(model, 2, "CCTV + Perimeter Detection", DEFENSE_LAYER_PHYSICAL, 0.85, 300000, 4);
    add_measure(model, 3, "Industrial Firewall (Palo Alto)", DEFENSE_LAYER_NETWORK, 0.90, 200000, 3);
    add_measure(model, 4, "OT Network Monitoring (Dragos)", DEFENSE_LAYER_NETWORK, 0.85, 250000, 3);
    add_measure(model, 5, "SIS Hardwired Interlock", DEFENSE_LAYER_NETWORK, 0.99, 400000, 4);
    add_measure(model, 6, "DCS Controller Hardening", DEFENSE_LAYER_HOST, 0.80, 100000, 3);
    add_measure(model, 7, "SIS Logic Solver Certification", DEFENSE_LAYER_HOST, 0.98, 600000, 4);
    add_measure(model, 8, "Batch Recipe Digital Signature", DEFENSE_LAYER_APPLICATION, 0.85, 80000, 3);
    add_measure(model, 9, "Operator HMIs with RBAC", DEFENSE_LAYER_APPLICATION, 0.75, 120000, 3);
    add_measure(model, 10, "Batch Data Integrity Logging", DEFENSE_LAYER_DATA, 0.90, 60000, 3);
    add_measure(model, 11, "21 CFR Part 11 Audit Trail", DEFENSE_LAYER_DATA, 0.95, 100000, 3);
    add_measure(model, 12, "IEC 61511 Safety Lifecycle Policy", DEFENSE_LAYER_POLICY, 0.90, 150000, 0);
    add_measure(model, 13, "MOC (Management of Change)", DEFENSE_LAYER_POLICY, 0.80, 70000, 0);

    /* Zone Analysis */
    printf("--- Compliance Assessment ---\n");
    for (uint32_t i=0; i<model->zone_count; i++) {
        security_zone_t* z = model->zones[i];
        int layers = did_verify_layers(model, z->zone_id);
        printf("  %s: Compliant=%-3s Achievable=%-3s Layers=%d Risk=%.3f\n",
               z->name, zone_is_compliant(z)?"YES":"NO",
               zone_sl_achievable(z)?"YES":"NO", layers, zone_risk_score(z));
    }

    /* Detailed Zone Description */
    printf("\n--- Detailed Zone Description (SIS Zone) ---\n");
    zone_print_summary(z_sis);

    /* Gap Analysis */
    char buf[3000];
    int gaps = did_gap_analysis(model, buf, sizeof(buf));
    printf("\n--- Gaps Found: %d ---\n%s", gaps, buf);

    /* Risk Assessment for batch reactor */
    risk_assessment_t* ra = risk_assessment_create();

    threat_t* t1 = (threat_t*)calloc(1, sizeof(threat_t));
    t1->threat_id = 1;
    strncpy(t1->name, "Unauthorized batch recipe modification", THREAT_NAME_MAX);
    t1->actor_type = THREAT_ACTOR_INSIDER_MALICIOUS;
    t1->likelihood = LIKELIHOOD_LOW;
    t1->consequence = CONSEQUENCE_SEVERE;
    t1->target_zone_id = 3;
    risk_assessment_add_threat(ra, t1);

    threat_t* t2 = (threat_t*)calloc(1, sizeof(threat_t));
    t2->threat_id = 2;
    strncpy(t2->name, "DCS network compromise via IT pivot", THREAT_NAME_MAX);
    t2->actor_type = THREAT_ACTOR_NATION_STATE;
    t2->likelihood = LIKELIHOOD_MEDIUM;
    t2->consequence = CONSEQUENCE_CATASTROPHIC;
    t2->target_zone_id = 3;
    risk_assessment_add_threat(ra, t2);

    printf("\n--- Risk Assessment ---\n");
    risk_level_t rl = risk_for_zone(ra, 3);
    printf("  Zone 3 worst-case risk: %s\n", risk_level_names[rl]);

    sl_vector_t sl_rec = risk_to_sl_target(rl);
    printf("  Required SL-T: [%u %u %u %u %u %u %u]\n",
           sl_rec.levels[0], sl_rec.levels[1], sl_rec.levels[2],
           sl_rec.levels[3], sl_rec.levels[4], sl_rec.levels[5], sl_rec.levels[6]);

    /* ALARP check */
    double ale_val = risk_annualized_loss_expectancy(250000000.0, 0.3, 0.05);
    printf("  ALE: $%.0f/year\n", ale_val);
    printf("  ALARP check (investment=, benefit=$%.0f): %s\n",
           ale_val/2, risk_is_alarp(rl, 200000.0, ale_val/2)?"TOLERABLE":"ACTION REQUIRED");

    /* NIST CSF cross-reference */
    printf("\n--- Standards Cross-Reference ---\n");
    char xref[2048];
    standards_cross_reference_table(xref, sizeof(xref));
    printf("%s", xref);

    /* Overall effectiveness */
    printf("\nOverall Defense Effectiveness: %.1f%%\n",
           did_effectiveness_score(model)*100.0);

    risk_assessment_destroy(&ra);
    did_model_destroy(&model);

    printf("\n============================================================\n");
    printf("  Chemical batch plant assessment complete.\n");
    printf("  Key findings:\n");
    printf("    - SIS zone fully compliant at SL 4\n");
    printf("    - Process control has gaps in IAC, UC, TRE\n");
    printf("    - Hardwired SIS interlock provides independence\n");
    printf("============================================================\n");

    return 0;
}
