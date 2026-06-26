/**
 * @file power_substation.c
 * @brief L6 Canonical Problem: Electric Power Substation Zone-Conduit Design
 *
 * Implements a defense-in-depth security architecture for an IEC 61850
 * substation automation system, following IEC 62443-3-2 guidelines.
 *
 * Architecture (4 zones, 3 conduits):
 *   Zone 1: Control Center (Remote SCADA) - NCC/EMS connection
 *   Zone 2: Substation LAN - Station HMI, gateway, engineering
 *   Zone 3: Bay Level - Protection relays, bay controllers (IEC 61850)
 *   Zone 4: Process Level - Merging units, circuit breakers, CT/VT
 *
 * Conduits:
 *   C1: Control Center - Substation (WAN/telecom, encrypted)
 *   C2: Station Bus (IEC 61850-8-1 MMS/GOOSE)
 *   C3: Process Bus (IEC 61850-9-2 Sampled Values)
 *
 * Reference: IEEE 1686-2013 Substation IED Cybersecurity
 * Reference: NERC CIP-005-7 Electronic Security Perimeter
 *
 * Knowledge: L6 (Canonical Problem), L7 (Power Grid Application)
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
    printf("  Power Substation - IEC 61850 / IEC 62443 Security Model\n");
    printf("  NERC CIP Defense-in-Depth Assessment\n");
    printf("============================================================\n\n");

    defense_depth_model_t* model = did_model_create();

    /* Zone 1: Control Center */
    security_zone_t* z_cc = zone_create("Control Center (EMS/NCC)", ZONE_TYPE_ENTERPRISE, 1);
    z_cc->criticality = CRITICALITY_MEDIUM;
    z_cc->exposure_score = 0.8;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_cc, (foundational_requirement_t)i, SL_2);
        zone_set_sl_achieved(z_cc, (foundational_requirement_t)i, SL_2);
    }
    did_model_add_zone(model, z_cc);

    /* Zone 2: Substation LAN */
    security_zone_t* z_lan = zone_create("Substation LAN", ZONE_TYPE_SUPERVISORY, 2);
    z_lan->criticality = CRITICALITY_HIGH;
    z_lan->exposure_score = 0.4;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_lan, (foundational_requirement_t)i, SL_3);
        zone_set_sl_achieved(z_lan, (foundational_requirement_t)i, SL_2);
    }
    zone_set_sl_achieved(z_lan, FR_IAC, SL_3);
    zone_set_sl_achieved(z_lan, FR_DC, SL_3);
    did_model_add_zone(model, z_lan);

    /* Zone 3: Bay Level */
    security_zone_t* z_bay = zone_create("Bay Level (Protection Relays)", ZONE_TYPE_CONTROL, 3);
    z_bay->criticality = CRITICALITY_CRITICAL;
    z_bay->exposure_score = 0.2;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_bay, (foundational_requirement_t)i, SL_4);
        zone_set_sl_achieved(z_bay, (foundational_requirement_t)i, SL_3);
    }
    /* Safety-critical: SI must be SL 4 */
    zone_set_sl_achieved(z_bay, FR_SI, SL_4);
    did_model_add_zone(model, z_bay);

    /* Zone 4: Process Level (field) */
    security_zone_t* z_process = zone_create("Process Level (MUs/CBs)", ZONE_TYPE_FIELD, 4);
    z_process->criticality = CRITICALITY_CRITICAL;
    z_process->exposure_score = 0.15;
    for (int i=0; i<IEC62443_NUM_FR; i++) {
        zone_set_sl_target(z_process, (foundational_requirement_t)i, SL_3);
        zone_set_sl_achieved(z_process, (foundational_requirement_t)i, SL_3);
    }
    did_model_add_zone(model, z_process);

    /* Conduits */
    security_conduit_t* c1 = conduit_create("WAN/Telecom Link", CONDUIT_TYPE_NETWORK, 1, 1, 2);
    c1->is_encrypted = true;
    c1->is_authenticated = true;
    did_model_add_conduit(model, c1);

    security_conduit_t* c2 = conduit_create("Station Bus (IEC 61850)", CONDUIT_TYPE_NETWORK, 2, 2, 3);
    c2->is_monitored = true;
    did_model_add_conduit(model, c2);

    security_conduit_t* c3 = conduit_create("Process Bus (SV)", CONDUIT_TYPE_FIELDBUS, 3, 3, 4);
    c3->is_monitored = true;
    c3->latency_ms = 0.1;  /* Sampled Values require ultra-low latency */
    conduit_set_direction(c3, true, true);
    did_model_add_conduit(model, c3);

    /* Defense Measures */
    add_measure(model, 1, "Physical Perimeter Fence", DEFENSE_LAYER_PHYSICAL, 0.95, 300000, 0);
    add_measure(model, 2, "NERC CIP Electronic Security Perimeter", DEFENSE_LAYER_NETWORK, 0.90, 200000, 2);
    add_measure(model, 3, "IEC 62351-6 GOOSE/SV Authentication", DEFENSE_LAYER_NETWORK, 0.85, 80000, 3);
    add_measure(model, 4, "RBAC for IED Access", DEFENSE_LAYER_HOST, 0.80, 60000, 3);
    add_measure(model, 5, "IED Firmware Integrity (IEEE 1686)", DEFENSE_LAYER_HOST, 0.90, 100000, 3);
    add_measure(model, 6, "Syslog/SIEM Integration", DEFENSE_LAYER_APPLICATION, 0.75, 120000, 2);
    add_measure(model, 7, "SOE (Sequence of Events) Recording", DEFENSE_LAYER_DATA, 0.85, 80000, 3);
    add_measure(model, 8, "NERC CIP Training Program", DEFENSE_LAYER_POLICY, 0.70, 60000, 0);

    /* Analysis */
    printf("--- Zone Compliance ---\n");
    for (uint32_t i=0; i<model->zone_count; i++) {
        security_zone_t* z = model->zones[i];
        zone_print_summary(z);
        printf("\n");
    }

    printf("--- Layer Verification ---\n");
    for (uint32_t i=0; i<model->zone_count; i++) {
        int layers = did_verify_layers(model, model->zones[i]->zone_id);
        printf("  Zone %u: %d/6 layers\n", model->zones[i]->zone_id, layers);
    }

    /* Risk Assessment */
    risk_assessment_t* ra = risk_assessment_create();
    threat_t* t = (threat_t*)calloc(1, sizeof(threat_t));
    t->threat_id = 1;
    strncpy(t->name, "GOOSE message spoofing attack", THREAT_NAME_MAX);
    t->actor_type = THREAT_ACTOR_NATION_STATE;
    t->likelihood = LIKELIHOOD_MEDIUM;
    t->consequence = CONSEQUENCE_CATASTROPHIC;
    t->target_zone_id = 3;
    risk_assessment_add_threat(ra, t);

    risk_level_t rl = risk_for_zone(ra, 3);
    sl_vector_t sl_rec = risk_to_sl_target(rl);
    printf("\n--- Risk Assessment (Bay Level) ---\n");
    printf("  Risk Level: %s\n", risk_level_names[rl]);
    printf("  Recommended SL-T: [%u %u %u %u %u %u %u]\n",
           sl_rec.levels[0], sl_rec.levels[1], sl_rec.levels[2],
           sl_rec.levels[3], sl_rec.levels[4], sl_rec.levels[5], sl_rec.levels[6]);

    /* ALE for a substation outage */
    double ale = risk_annualized_loss_expectancy(50000000.0, 0.4, 0.1);
    printf("  ALE ($50M asset, 40%% exposure, 0.1/year): $%.0f/year\n", ale);

    /* NIST compliance */
    int nist = did_nist800_82_compliance(model);
    printf("\n  NIST SP 800-82 Compliance: %d/4\n", nist);

    risk_assessment_destroy(&ra);
    did_model_destroy(&model);

    printf("\n============================================================\n");
    printf("  Power substation assessment complete.\n");
    printf("  Critical gap: Bay level IAC and UC at SL 3, target SL 4.\n");
    printf("  Recommended: Upgrade IED RBAC to support SL 4.\n");
    printf("============================================================\n");

    return 0;
}
