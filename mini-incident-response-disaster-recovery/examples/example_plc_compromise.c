/**
 * example_plc_compromise.c -- PLC firmware compromise IR scenario.
 *
 * L6 Canonical Problem: Unauthorized PLC logic modification.
 * Demonstrates ICS-specific IR with OT engineering involvement.
 *
 * Scenario: An operator notices unexpected valve cycling at a chemical plant.
 * Investigation reveals unauthorized PLC ladder logic modifications. The IR
 * team must trace the engineering workstation used, preserve PLC memory
 * forensics, restore verified logic, and determine root cause.
 *
 * L7 Industrial Application: Chemical plant (AIChE CCPS guidelines).
 * L8 Advanced Topics: PLC firmware forensics, supply chain validation.
 *
 * Key ICS considerations:
 *   - PLCs cannot be taken offline without safe-shutdown procedure
 *   - Memory forensics must happen during scan cycle gaps
 *   - Logic comparison against golden image required
 *   - Engineering workstation access logs are critical evidence
 */
#include "../include/ir_types.h"
#include "../include/ir_forensics.h"
#include "../include/ir_lifecycle.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    printf("==========================================\n");
    printf("PLC COMPROMISE INCIDENT RESPONSE SCENARIO\n");
    printf("==========================================\n\n");

    /* --- Incident Detection --- */
    IncidentRecord ir = {0};
    strcpy(ir.incident_id, "IR-2026-PLC-0103");
    ir.category = IR_CAT_UNAUTHORIZED_ACCESS;
    ir.initial_severity = IR_SEVERITY_HIGH;
    ir.current_severity = IR_SEVERITY_HIGH;
    ir.phase = IR_PHASE_DETECTION_ANALYSIS;
    ir.detection_time = 1719100800;
    strcpy(ir.source_ip, "10.20.30.44");
    strcpy(ir.affected_system, "PLC-Reactor-Temp-03 / Chemical Reactor Control");
    strcpy(ir.short_description,
        "Unauthorized modification of PLC ladder logic detected during routine "
        "logic comparison audit. Modified rung alters temperature setpoint "
        "calculation, potentially causing unsafe exothermic reaction.");
    ir.affected_asset_count = 2;
    ir.is_critical_infrastructure = 0;
    ir.requires_regulatory_report = 0;

    printf("Incident: %s\n", ir.incident_id);
    printf("Type:     %s\n", ir_category_name(ir.category));
    printf("System:   %s\n", ir.affected_system);
    printf("Phase:    %s\n\n", ir_phase_name(ir.phase));

    /* --- Forensic Evidence Collection --- */
    printf("--- FORENSIC EVIDENCE COLLECTION ---\n");

    /* Plan acquisition per volatility order */
    AcquisitionPlan plans[5];
    int plan_count = 0;
    ir_forensics_plan_acquisition(&ir, plans, 5, &plan_count);

    printf("Acquisition plan (%d items, ordered by volatility):\n", plan_count);
    for (int i = 0; i < plan_count; i++) {
        printf("  Priority %d: %s [%s]\n",
            plans[i].priority,
            plans[i].target_system,
            plans[i].is_live_acquisition ? "LIVE" : "OFFLINE");
    }

    /* Create evidence items */
    EvidenceItem evidence[3] = {0};

    /* Evidence 1: PLC memory dump */
    ir_forensics_init_evidence("PLC-Reactor-Temp-03", 1,
        "OT Forensics Engineer - J. Chen",
        "PLC running memory dump including modified logic rungs",
        &evidence[0]);
    strcpy(evidence[0].hash_sha256, "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3");

    /* Evidence 2: Engineering workstation logs */
    ir_forensics_init_evidence("ENG-WS-07", 2,
        "OT Forensics Engineer - J. Chen",
        "Engineering workstation authentication and file access logs",
        &evidence[1]);
    strcpy(evidence[1].hash_sha256, "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4");

    /* Evidence 3: Network capture */
    ir_forensics_init_evidence("Switch-PLC-VLAN", 3,
        "Network Engineer - M. Patel",
        "SPAN port capture of Modbus/TCP traffic to PLC subnet",
        &evidence[2]);
    strcpy(evidence[2].hash_sha256, "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5");

    printf("\nEvidence items collected: %d\n", 3);
    printf("  [1] %s (Memory Dump)\n", evidence[0].evidence_id);
    printf("  [2] %s (Log Files)\n", evidence[1].evidence_id);
    printf("  [3] %s (Network Capture)\n\n", evidence[2].evidence_id);

    /* Transfer custody */
    ir_forensics_transfer_custody(&evidence[0], "Evidence Custodian - S. Park", 1719102600);
    ir_forensics_transfer_custody(&evidence[1], "Evidence Custodian - S. Park", 1719102600);
    ir_forensics_transfer_custody(&evidence[2], "Evidence Custodian - S. Park", 1719102600);

    /* Validate chains */
    for (int i = 0; i < 3; i++) {
        int valid = ir_validate_chain_of_custody(&evidence[i]);
        printf("Chain of custody [%d]: %s\n", i + 1, valid == 0 ? "VALID" : "INVALID");
    }

    /* Seal evidence */
    ir_forensics_seal_evidence(&evidence[0], 1719106200);
    ir_forensics_seal_evidence(&evidence[1], 1719106200);
    ir_forensics_seal_evidence(&evidence[2], 1719106200);
    printf("Evidence sealed and ready for analysis.\n\n");

    /* --- Timeline Reconstruction --- */
    printf("--- ATTACK TIMELINE RECONSTRUCTION ---\n");

    ForensicTimelineEvent events[4] = {0};
    events[0].timestamp = 1719090000;
    strcpy(events[0].source, "VPN-Gateway-01");
    strcpy(events[0].event_type, "remote_login");
    strcpy(events[0].description, "VPN login from external IP using contractor credentials");
    events[0].confidence = 95;
    events[0].is_key_event = 1;

    events[1].timestamp = 1719091800;
    strcpy(events[1].source, "ENG-WS-07");
    strcpy(events[1].event_type, "engineering_software_launch");
    strcpy(events[1].description, "PLC programming software launched on engineering workstation");
    events[1].confidence = 90;
    events[1].is_key_event = 1;

    events[2].timestamp = 1719093600;
    strcpy(events[2].source, "PLC-Reactor-Temp-03");
    strcpy(events[2].event_type, "plc_logic_download");
    strcpy(events[2].description, "Modified ladder logic downloaded to PLC (detected by hash change)");
    events[2].confidence = 100;
    events[2].is_key_event = 1;

    events[3].timestamp = 1719095400;
    strcpy(events[3].source, "SCADA-Primary-01");
    strcpy(events[3].event_type, "alarm_generation");
    strcpy(events[3].description, "First process deviation alarm triggered by modified logic");
    events[3].confidence = 100;
    events[3].is_key_event = 1;

    AttackTimeline timeline;
    if (ir_forensics_reconstruct_timeline(events, 4, &timeline) == 0) {
        printf("Timeline: %d events, %.1f%% confidence\n",
            timeline.event_count, timeline.reconstruction_confidence * 100.0);
        printf("Narrative: %s\n", timeline.narrative);
    }
    printf("\n");

    /* --- Root Cause Analysis --- */
    printf("--- ROOT CAUSE ANALYSIS ---\n");
    RootCauseAnalysis rca;
    if (ir_forensics_root_cause_analysis(&timeline, evidence, 3, &rca) == 0) {
        printf("RCA: %d nodes, %d root causes identified\n",
            rca.node_count, rca.root_cause_count);
        printf("Conclusion: %s\n", rca.conclusion);
    }
    printf("\n");

    /* --- Resolution --- */
    printf("--- RESOLUTION ---\n");
    ir.phase = IR_PHASE_RECOVERY;
    ir.closure_time = 1719187200;
    printf("PLC logic restored from verified golden image.\n");
    printf("Contractor VPN credentials revoked and rotated.\n");
    printf("Engineering workstation access auditing enabled.\n");
    printf("Incident closed. Phase: %s\n\n", ir_phase_name(ir.phase));

    printf("==========================================\n");
    printf("SCENARIO COMPLETE\n");
    printf("==========================================\n");

    return 0;
}
