/**
 * @file water_treatment_plant.c
 * @brief L6 Canonical Problem: Water Treatment Plant Zone-Conduit Design
 *
 * Implements a realistic defense-in-depth security architecture for a
 * municipal water treatment plant, following IEC 62443-3-2 guidelines.
 *
 * Architecture (6 zones, 5 conduits):
 *   Zone 1: Enterprise Network (Level 4/5) - Business systems, email, ERP
 *   Zone 2: DMZ (Level 3.5) - Historian, patch management, AV server
 *   Zone 3: SCADA Zone (Level 3) - Operator HMI, engineering workstations
 *   Zone 4: Process Control (Level 1/2) - PLCs, RTUs, local HMIs
 *   Zone 5: Safety Zone - Emergency shutdown, chlorine leak detection
 *   Zone 6: Field Devices (Level 0) - Sensors, actuators, analyzers
 *
 * Conduits:
 *   C1: Enterprise-DMZ (firewall, IDS, protocol whitelist)
 *   C2: DMZ-SCADA (firewall, unidirectional for historian data)
 *   C3: SCADA-Control (firewall, deep packet inspection)
 *   C4: Control-Field (fieldbus, limited to Modbus/HART)
 *   C5: Control-Safety (unidirectional data diode, hardwired interlock)
 *
 * Reference: AWWA G430-14 Security Practices for Water Utilities
 * Reference: NIST SP 800-82 Rev 2 Sections 6.2.10 (Water Sector)
 *
 * Knowledge: L6 (Canonical Problem), L7 (Water Sector Application)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "security_zone.h"
#include "security_conduit.h"
#include "risk_assessment.h"
#include "defense_depth.h"
#include "zone_conduit_model.h"
#include "ics_security_standard.h"

static void add_measure(defense_depth_model_t* m, uint32_t id, const char* name,
                        defense_layer_t layer, double eff, double cost,
                        uint32_t zone_id, const char* iso_ref)
{
    defense_measure_t* dm = (defense_measure_t*)calloc(1, sizeof(defense_measure_t));
    dm->measure_id = id;
    strncpy(dm->name, name, MEASURE_NAME_MAX-1);
    dm->layer = layer;
    dm->implemented = true;
    dm->effectiveness = eff;
    dm->cost_usd = cost;
    dm->protects_zone_id = zone_id;
    if (iso_ref) strncpy(dm->iso27001_ref, iso_ref, MEASURE_REF_MAX-1);
    did_model_add_measure(m, dm);
}

int main(void)
{
    printf("============================================================\n");
    printf("  Water Treatment Plant - IEC 62443 Zones & Conduits Model\n");
    printf("  Defense-in-Depth Security Architecture Assessment\n");
    printf("============================================================\n\n");

    /* ---- Create DiD Model ---- */
    defense_depth_model_t* model = did_model_create();

    /* ---- Zone 1: Enterprise Network ---- */
    security_zone_t* z_enterprise = zone_create("Enterprise Network", ZONE_TYPE_ENTERPRISE, 1);
    z_enterprise->criticality = CRITICALITY_LOW;
    z_enterprise->exposure_score = 0.9;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_enterprise, (foundational_requirement_t)i, SL_1);
        zone_set_sl_achieved(z_enterprise, (foundational_requirement_t)i, SL_2);
    }
    did_model_add_zone(model, z_enterprise);

    /* ---- Zone 2: DMZ ---- */
    security_zone_t* z_dmz = zone_create("DMZ", ZONE_TYPE_DMZ, 2);
    z_dmz->criticality = CRITICALITY_MEDIUM;
    z_dmz->exposure_score = 0.6;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_dmz, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z_dmz, (foundational_requirement_t)i, SL_3);
    }
    did_model_add_zone(model, z_dmz);

    /* ---- Zone 3: SCADA/Supervisory ---- */
    security_zone_t* z_scada = zone_create("SCADA Supervisory Zone", ZONE_TYPE_SUPERVISORY, 3);
    z_scada->criticality = CRITICALITY_HIGH;
    z_scada->exposure_score = 0.4;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_scada, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z_scada, (foundational_requirement_t)i, SL_2);
    }
    zone_set_sl_target(z_scada, FR_RDF, SL_3);
    zone_set_sl_achieved(z_scada, FR_RDF, SL_2);  /* GAP! */
    did_model_add_zone(model, z_scada);

    /* ---- Zone 4: Process Control ---- */
    security_zone_t* z_control = zone_create("Process Control Zone", ZONE_TYPE_CONTROL, 4);
    z_control->criticality = CRITICALITY_CRITICAL;
    z_control->exposure_score = 0.2;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_control, (foundational_requirement_t)i, SL_3);
        zone_set_sl_achieved(z_control, (foundational_requirement_t)i, SL_3);
    }
    zone_set_sl_achieved(z_control, FR_IAC, SL_2);  /* GAP! */
    did_model_add_zone(model, z_control);

    /* ---- Zone 5: Safety Instrumented System ---- */
    security_zone_t* z_safety = zone_create("Safety Zone (SIS)", ZONE_TYPE_SAFETY, 5);
    z_safety->criticality = CRITICALITY_CRITICAL;
    z_safety->exposure_score = 0.1;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_safety, (foundational_requirement_t)i, SL_4);
        zone_set_sl_achieved(z_safety, (foundational_requirement_t)i, SL_4);
    }
    did_model_add_zone(model, z_safety);

    /* ---- Zone 6: Field Devices ---- */
    security_zone_t* z_field = zone_create("Field Device Zone", ZONE_TYPE_FIELD, 6);
    z_field->criticality = CRITICALITY_HIGH;
    z_field->exposure_score = 0.3;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_field, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z_field, (foundational_requirement_t)i, SL_2);
    }
    did_model_add_zone(model, z_field);

    /* ---- Conduits ---- */
    security_conduit_t* c1 = conduit_create("Enterprise-DMZ Link", CONDUIT_TYPE_NETWORK, 1, 1, 2);
    security_conduit_t* c2 = conduit_create("DMZ-SCADA Link", CONDUIT_TYPE_NETWORK, 2, 2, 3);
    security_conduit_t* c3 = conduit_create("SCADA-Control Link", CONDUIT_TYPE_NETWORK, 3, 3, 4);
    security_conduit_t* c4 = conduit_create("Control-Field Bus", CONDUIT_TYPE_FIELDBUS, 4, 4, 6);
    security_conduit_t* c5 = conduit_create("Control-SIS Link", CONDUIT_TYPE_UNIDIRECTIONAL, 5, 4, 5);

    /* C5 is a data diode: control systems can SEND to safety, but not vice versa */
    conduit_set_direction(c5, true, false);
    c5->is_encrypted = true;
    c5->is_authenticated = true;
    c5->is_monitored = true;

    did_model_add_conduit(model, c1);
    did_model_add_conduit(model, c2);
    did_model_add_conduit(model, c3);
    did_model_add_conduit(model, c4);
    did_model_add_conduit(model, c5);

    /* ---- Defense Measures ---- */
    /* Physical */
    add_measure(model, 1, "Perimeter Fence & Access Control", DEFENSE_LAYER_PHYSICAL, 0.90, 250000, 4, "A.7.2");
    add_measure(model, 2, "CCTV Surveillance", DEFENSE_LAYER_PHYSICAL, 0.70, 150000, 4, "A.7.4");
    /* Network */
    add_measure(model, 3, "OT Firewall (Tofino)", DEFENSE_LAYER_NETWORK, 0.85, 75000, 4, "A.8.22");
    add_measure(model, 4, "Network IDS (Nozomi/Snort)", DEFENSE_LAYER_NETWORK, 0.80, 120000, 4, "A.8.16");
    add_measure(model, 5, "Network Segmentation VLANs", DEFENSE_LAYER_NETWORK, 0.75, 50000, 4, "A.8.22");
    /* Host */
    add_measure(model, 6, "PLC Firmware Integrity Check", DEFENSE_LAYER_HOST, 0.90, 40000, 4, "A.8.7");
    add_measure(model, 7, "HMI Whitelisting (McAfee)", DEFENSE_LAYER_HOST, 0.85, 60000, 3, "A.8.7");
    /* Application */
    add_measure(model, 8, "Modbus DPI Gateway", DEFENSE_LAYER_APPLICATION, 0.80, 90000, 4, "A.8.26");
    add_measure(model, 9, "SCADA Authentication Server", DEFENSE_LAYER_APPLICATION, 0.75, 50000, 3, "A.5.15");
    /* Data */
    add_measure(model, 10, "Historian Backup (daily)", DEFENSE_LAYER_DATA, 0.90, 30000, 3, "A.8.13");
    add_measure(model, 11, "Encrypted Historian Replication", DEFENSE_LAYER_DATA, 0.85, 20000, 3, "A.8.24");
    /* Policy */
    add_measure(model, 12, "ICS Security Policy & Training", DEFENSE_LAYER_POLICY, 0.70, 80000, 0, "A.5.1");
    add_measure(model, 13, "Incident Response Plan", DEFENSE_LAYER_POLICY, 0.75, 40000, 0, "A.5.24");

    /* ---- Analysis ---- */
    printf("--- Zone Compliance Summary ---\n");
    for (uint32_t i=0; i<model->zone_count; i++) {
        security_zone_t* z = model->zones[i];
        printf("  Zone %u %-30s Compliant=%-3s Achievable=%-3s Risk=%.3f\n",
               z->zone_id, z->name,
               zone_is_compliant(z)? "YES":"NO",
               zone_sl_achievable(z)? "YES":"NO",
               zone_risk_score(z));
    }

    printf("\n--- Gap Analysis ---\n");
    char gap_report[4096];
    (void)did_gap_analysis(model, gap_report, sizeof(gap_report));
    printf("%s", gap_report);

    printf("--- Defense-in-Depth Layer Verification ---\n");
    for (uint32_t i=0; i<model->zone_count; i++) {
        int layers = did_verify_layers(model, model->zones[i]->zone_id);
        int independence = did_independence_check(model, model->zones[i]->zone_id);
        printf("  Zone %u: %d/6 layers protected, %d/6 independent after single failure\n",
               model->zones[i]->zone_id, layers, independence);
    }

    printf("\n--- Overall Security Posture ---\n");
    double eff = did_effectiveness_score(model);
    printf("  Defense Effectiveness: %.1f%%\n", eff * 100.0);

    int isolated = did_find_isolated_zones(model);
    printf("  Isolated Zones: %d\n", isolated);

    int nist = did_nist800_82_compliance(model);
    printf("  NIST SP 800-82 Compliance: %d/4 recommendations met\n", nist);

    /* ---- NIST CSF Mapping ---- */
    printf("\n--- NIST CSF to IEC 62443 Mapping (Sample) ---\n");
    const char* csf_pairs[][2] = {
        {"ID.AM", "ID.AM-3"}, {"PR.AC", "PR.AC-3"}, {"DE.CM", "DE.CM-1"}
    };
    for (int i=0; i<3; i++) {
        char ref[32];
        if (nist_csf_to_iec62443(csf_pairs[i][0], csf_pairs[i][1], ref, sizeof(ref))==0) {
            printf("  %s.%s -> IEC 62443 %s\n", csf_pairs[i][0], csf_pairs[i][1], ref);
        }
    }

    /* ---- Risk Assessment for Process Control Zone ---- */
    printf("\n--- Risk Assessment (Process Control Zone) ---\n");
    risk_assessment_t* ra = risk_assessment_create();
    threat_t* t1 = (threat_t*)calloc(1, sizeof(threat_t));
    t1->threat_id = 1;
    strncpy(t1->name, "Remote code execution on HMI", THREAT_NAME_MAX);
    t1->actor_type = THREAT_ACTOR_NATION_STATE;
    t1->likelihood = LIKELIHOOD_MEDIUM;
    t1->consequence = CONSEQUENCE_CATASTROPHIC;
    t1->target_zone_id = 4;
    risk_assessment_add_threat(ra, t1);

    threat_t* t2 = (threat_t*)calloc(1, sizeof(threat_t));
    t2->threat_id = 2;
    strncpy(t2->name, "Insider manipulation of PLC setpoints", THREAT_NAME_MAX);
    t2->actor_type = THREAT_ACTOR_INSIDER_MALICIOUS;
    t2->likelihood = LIKELIHOOD_LOW;
    t2->consequence = CONSEQUENCE_SEVERE;
    t2->target_zone_id = 4;
    risk_assessment_add_threat(ra, t2);

    risk_level_t rl = risk_for_zone(ra, 4);
    printf("  Worst-case risk level for process control: %s\n", risk_level_names[rl]);
    sl_vector_t sl_rec = risk_to_sl_target(rl);
    printf("  Recommended SL-T: [%u %u %u %u %u %u %u]\n",
           sl_rec.levels[0], sl_rec.levels[1], sl_rec.levels[2],
           sl_rec.levels[3], sl_rec.levels[4], sl_rec.levels[5], sl_rec.levels[6]);

    /* ---- Hardening Recommendations ---- */
    printf("\n--- Hardening Recommendations (Top 3) ---\n");
    uint32_t recs[4] = {0};
    int nrec = did_recommend_hardening(model, recs, 4);
    for (int i=0; i<nrec && i<3; i++) {
        printf("  #%d: Implement measure ID %u\n", i+1, recs[i]);
    }

    /* Cleanup */
    risk_assessment_destroy(&ra);
    did_model_destroy(&model);

    printf("\n============================================================\n");
    printf("  Assessment Complete. Water treatment plant security\n");
    printf("  architecture follows IEC 62443 defense-in-depth with\n");
    printf("  6 zones, 5 conduits, and 13 defense measures.\n");
    printf("============================================================\n");

    return 0;
}
