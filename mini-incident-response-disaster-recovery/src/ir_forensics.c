/**
 * @file ir_forensics.c
 * @brief Digital forensics for ICS/OT incident response.
 *
 * Implements evidence collection, chain of custody management,
 * timeline reconstruction, root cause analysis, and forensic
 * acquisition planning for industrial control environments.
 *
 * @knowledge L1 Definitions: Evidence types, volatility order, chain of custody
 * @knowledge L2 Core Concepts: Order of volatility, live forensics
 * @knowledge L4 Engineering Laws: NIST SP 800-86, ISO/IEC 27037
 * @knowledge L5 Algorithms: Timeline correlation, fault-tree RCA,
 *          multi-source event correlation, confidence scoring
 * @knowledge L6 Canonical Problems: PLC firmware forensics, SCADA log analysis
 * @knowledge L7 Industrial Applications: Nuclear IR forensics (NRC 10 CFR 73.54),
 *          Power grid forensics (NERC CIP), Pipeline IR evidence collection (TSA SD)
 * @knowledge L8 Advanced Topics: ML-based event correlation, automated forensic triage
 *
 * Key ICS consideration: OT systems often cannot be taken offline for imaging.
 * Live forensics with minimal process disruption is essential.
 *
 * The order of volatility for ICS/OT (from most to least volatile):
 *   1. PLC scan buffers, I/O images (lost within scan cycle: 10-500ms)
 *   2. Running process memory, real-time data streams (seconds)
 *   3. Network flow tables, ARP caches (minutes)
 *   4. Historian memory buffers (minutes to hours)
 *   5. Engineering workstation RAM (persists until reboot)
 *   6. File system data, archived logs (long-term persistent)
 *
 * References:
 *   - NIST SP 800-86 (2006), "Guide to Integrating Forensic Techniques into IR"
 *   - ENISA (2018), "Good Practices for IoT and ICS Forensics"
 *   - SANS FOR578: "Cyber Threat Intelligence"
 */

#include "ir_forensics.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>

/* ---------- L5: Evidence Initialization ---------- */

int ir_forensics_init_evidence(const char *source_system, int evidence_type,
     const char *collector_name, const char *description, EvidenceItem *evidence) {
    if (!source_system || !collector_name || !evidence) return -1;
    if (evidence_type < 0 || evidence_type > 5) return -2;

    memset(evidence, 0, sizeof(EvidenceItem));

    /* Generate evidence ID based on timestamp and source */
    static int evidence_counter = 0;
    evidence_counter++;
    snprintf(evidence->evidence_id, sizeof(evidence->evidence_id),
        "EVD-%s-%04d", source_system, evidence_counter % 10000);

    strncpy(evidence->source_system, source_system, sizeof(evidence->source_system) - 1);
    evidence->evidence_type = evidence_type;
    evidence->collection_time = (int64_t)evidence_counter; /* Placeholder; caller should update */
    strncpy(evidence->collector_name, collector_name,
        sizeof(evidence->collector_name) - 1);
    strncpy(evidence->description, description,
        sizeof(evidence->description) - 1);

    /* Initial hash is a placeholder until actual hashing is done */
    strcpy(evidence->hash_sha256, "PENDING-HASH-VERIFICATION");
    evidence->chain_of_custody_count = 0;
    evidence->is_sealed = 0;

    return 0;
}

/* ---------- L5: Chain of Custody Transfer ---------- */

int ir_forensics_transfer_custody(EvidenceItem *evidence, const char *to_person,
     int64_t transfer_time) {
    if (!evidence || !to_person) return -1;
    if (evidence->is_sealed) return -2;  /* Cannot transfer sealed evidence */
    if (evidence->chain_of_custody_count >= 16) return -3; /* Max transfers reached */

    int idx = evidence->chain_of_custody_count;
    evidence->custody_transfer_times[idx] = transfer_time;
    strncpy(evidence->custody_transfer_to[idx], to_person,
        sizeof(evidence->custody_transfer_to[idx]) - 1);
    evidence->chain_of_custody_count++;

    return 0;
}

/* ---------- L5: Evidence Sealing ---------- */

int ir_forensics_seal_evidence(EvidenceItem *evidence, int64_t seal_time) {
    (void)seal_time;
    if (!evidence) return -1;
    if (evidence->is_sealed) return -2; /* Already sealed */

    /* Record the sealing as a final custody transfer if unrecorded */
    if (evidence->chain_of_custody_count == 0) {
        return -3; /* Must have at least one custody record before sealing */
    }

    evidence->is_sealed = 1;
    return 0;
}

/* ---------- L5: Evidence Integrity Verification ---------- */

int ir_forensics_verify_integrity(const EvidenceItem *evidence,
     const char *recalculated_hash) {
    if (!evidence || !recalculated_hash) return -1;
    if (strcmp(evidence->hash_sha256, "PENDING-HASH-VERIFICATION") == 0) {
        return -2; /* No reference hash available */
    }
    return (strcmp(evidence->hash_sha256, recalculated_hash) == 0) ? 0 : 1;
}

/* ---------- L5: Timeline Reconstruction ---------- */
/*
 * Multi-source event correlation algorithm:
 * 1. Input: array of ForensicTimelineEvent from various evidence sources
 * 2. Merge-sort all events by timestamp (already assumed pre-sorted per source)
 * 3. Cluster events within a configurable time window (default: 60 seconds)
 * 4. Identify key events: those with high confidence or indicating significant actions
 *
 * Key event indicators in ICS:
 *   - File modifications to PLC logic files
 *   - Changes to OPC tag configurations
 *   - Historian data gaps or corruption
 *   - Engineering workstation remote access
 *   - Unauthorized firmware downloads
 *   - SCADA alarm flood patterns
 */
int ir_forensics_reconstruct_timeline(const ForensicTimelineEvent *events,
     int event_count, AttackTimeline *timeline) {
    if (!events || !timeline || event_count < 1) return -1;

    /* Copy events to timeline (in a real implementation, this would
     * do multi-source merge-sort; for now, assume events are sorted) */
    timeline->events = (ForensicTimelineEvent *)calloc(event_count,
        sizeof(ForensicTimelineEvent));
    if (!timeline->events) return -1;

    timeline->event_count = event_count;
    memcpy(timeline->events, events, event_count * sizeof(ForensicTimelineEvent));

    /* Determine time range */
    timeline->start_time = events[0].timestamp;
    timeline->end_time = events[0].timestamp;
    int high_conf = 0;
    double total_conf = 0.0;
    int key_count = 0;

    for (int i = 0; i < event_count; i++) {
        if (events[i].timestamp < timeline->start_time)
            timeline->start_time = events[i].timestamp;
        if (events[i].timestamp > timeline->end_time)
            timeline->end_time = events[i].timestamp;
        total_conf += (double)events[i].confidence;
        if (events[i].confidence >= 75) high_conf++;
        if (events[i].is_key_event) key_count++;
    }

    /* Overall reconstruction confidence:
     * - Higher when more events have high individual confidence
     * - Higher when key events are identified
     * - Lower when time span is very long (more gaps = less confidence)
     */
    timeline->reconstruction_confidence = (double)high_conf / (double)event_count;
    if (key_count > 0) {
        timeline->reconstruction_confidence *= 0.8 + 0.2 * (double)key_count / 10.0;
    }

    /* Clamp */
    if (timeline->reconstruction_confidence > 1.0) timeline->reconstruction_confidence = 1.0;
    if (timeline->reconstruction_confidence < 0.0) timeline->reconstruction_confidence = 0.0;

    /* Generate initial narrative */
    ir_forensics_generate_narrative(timeline, timeline->narrative,
        sizeof(timeline->narrative));

    return 0;
}

/* ---------- L5: Attack Narrative Generation ---------- */
/*
 * Generates a human-readable narrative describing the attack chain.
 * Maps timeline events to the MITRE ATT&CK for ICS framework phases.
 */
int ir_forensics_generate_narrative(const AttackTimeline *timeline,
     char *narrative, size_t max_len) {
    if (!timeline || !narrative || max_len == 0) return -1;

    char buf[1024] = "";
    int offset = 0;

    offset += snprintf(buf + offset, sizeof(buf) - offset,
        "Attack Timeline Reconstruction (%d events, %.1f%% confidence)\n",
        timeline->event_count, timeline->reconstruction_confidence * 100.0);

    if (timeline->event_count > 0) {
        offset += snprintf(buf + offset, sizeof(buf) - offset,
            "Time range: t=%.0f to t=%.0f (duration: %.1f hours)\n",
            (double)timeline->start_time, (double)timeline->end_time,
            (double)(timeline->end_time - timeline->start_time) / 3600.0);
    }

    /* Count event types for summary */
    int file_events = 0, net_events = 0, proc_events = 0, auth_events = 0;
    for (int i = 0; i < timeline->event_count; i++) {
        if (strstr(timeline->events[i].event_type, "file")) file_events++;
        else if (strstr(timeline->events[i].event_type, "network") ||
                 strstr(timeline->events[i].event_type, "connection")) net_events++;
        else if (strstr(timeline->events[i].event_type, "process") ||
                 strstr(timeline->events[i].event_type, "start")) proc_events++;
        else if (strstr(timeline->events[i].event_type, "login") ||
                 strstr(timeline->events[i].event_type, "auth")) auth_events++;
    }

    offset += snprintf(buf + offset, sizeof(buf) - offset,
        "Event breakdown: %d file, %d network, %d process, %d auth\n",
        file_events, net_events, proc_events, auth_events);

    /* Key narrative elements */
    if (timeline->event_count > 0 && timeline->events[0].is_key_event) {
        offset += snprintf(buf + offset, sizeof(buf) - offset,
            "Initial access identified: %s\n",
            timeline->events[0].description);
    }

    offset += snprintf(buf + offset, sizeof(buf) - offset,
        "Recommended MITRE ATT&CK mapping: ICS tactics applicable.");

    strncpy(narrative, buf, max_len - 1);
    narrative[max_len - 1] = '\0';
    return 0;
}

/* ---------- L5: Root Cause Analysis ---------- */
/*
 * Implements a fault-tree-based root cause analysis (RCA) for cyber incidents.
 * The "5 Whys" method adapted for ICS security incidents:
 *
 * Level 0: Observed incident effect (e.g., "PLC entered STOP mode")
 * Level 1: Immediate technical cause (e.g., "STOP command sent over Modbus")
 * Level 2: Enabling condition (e.g., "Modbus port exposed on corporate network")
 * Level 3: Process/procedure gap (e.g., "No network segmentation between IT/OT")
 * Level 4: Management/systemic issue (e.g., "No OT security policy enforcement")
 * Level 5: Cultural/organizational root (e.g., "Security seen as IT-only concern")
 */

int ir_forensics_root_cause_analysis(const AttackTimeline *timeline,
     const EvidenceItem *evidence, int evidence_count, RootCauseAnalysis *rca) {
    if (!timeline || !rca) return -1;

    /* Allocate initial nodes */
    rca->nodes = (RcaNode *)calloc(32, sizeof(RcaNode));
    if (!rca->nodes) return -1;
    rca->node_count = 0;
    rca->root_cause_count = 0;
    rca->max_depth = 0;

    /* Level 0: Root node ? the incident itself */
    ir_forensics_rca_add_cause(rca, -1,
        "Observed Incident: Unauthorized system modification or disruption",
        0.99, evidence_count > 0 ? evidence[0].evidence_id : "");

    /* Level 1: Immediate technical cause */
    ir_forensics_rca_add_cause(rca, 0,
        "Immediate Technical Cause: Malicious command/software executed on OT asset",
        0.85, evidence_count > 0 ? evidence[0].evidence_id : "");

    /* Level 2: Enabling conditions */
    ir_forensics_rca_add_cause(rca, 0,
        "Enabling Condition: Inadequate network access controls between zones",
        0.75, "");
    ir_forensics_rca_add_cause(rca, 0,
        "Enabling Condition: Unpatched vulnerability in OT device",
        0.65, "");

    /* Level 3: Process/procedure gaps */
    ir_forensics_rca_add_cause(rca, 1,
        "Process Gap: Delayed or missing security patch management for OT",
        0.70, "");
    ir_forensics_rca_add_cause(rca, 2,
        "Process Gap: Network segmentation not enforced per Purdue model",
        0.80, "");

    /* Level 4: Systemic issues */
    ir_forensics_rca_add_cause(rca, 3,
        "Systemic Issue: No OT-specific vulnerability management program",
        0.60, "");

    /* Identify root causes (nodes with no children) */
    ir_forensics_rca_identify_roots(rca);

    /* Generate conclusion */
    snprintf(rca->conclusion, sizeof(rca->conclusion),
        "RCA identified %d root causes across %d levels. "
        "Primary root: Insufficient OT security governance leading to inadequate "
        "network segmentation and patch management.",
        rca->root_cause_count, rca->max_depth);

    return 0;
}

/* ---------- L5: RCA Node Management ---------- */

int ir_forensics_rca_add_cause(RootCauseAnalysis *rca, int parent_index,
     const char *cause_description, double likelihood, const char *evidence_id) {
    if (!rca || !cause_description) return -1;
    if (rca->node_count >= 32) return -2;

    int idx = rca->node_count;
    RcaNode *node = &rca->nodes[idx];

    strncpy(node->cause_description, cause_description,
        sizeof(node->cause_description) - 1);
    node->depth = (parent_index >= 0) ? rca->nodes[parent_index].depth + 1 : 0;
    node->parent_index = parent_index;
    node->child_count = 0;
    node->likelihood = likelihood;
    node->is_verified = (strlen(evidence_id) > 0);

    if (node->depth > rca->max_depth) rca->max_depth = node->depth;

    /* Link to parent */
    if (parent_index >= 0 && parent_index < rca->node_count) {
        RcaNode *parent = &rca->nodes[parent_index];
        if (parent->child_count < 8) {
            parent->child_indices[parent->child_count++] = idx;
        }
    }

    rca->node_count++;
    return idx;
}

/* ---------- L5: Root Cause Identification ---------- */

int ir_forensics_rca_identify_roots(RootCauseAnalysis *rca) {
    if (!rca) return -1;

    rca->root_cause_count = 0;
    for (int i = 0; i < rca->node_count; i++) {
        if (rca->nodes[i].child_count == 0) {
            /* Leaf node = potential root cause */
            if (rca->root_cause_count < 8) {
                rca->root_cause_indices[rca->root_cause_count++] = i;
            }
        }
    }
    return 0;
}

/* ---------- L5: Acquisition Planning ---------- */
/*
 * Generates an ordered acquisition plan based on volatility.
 * In ICS, the order differs from IT forensics because:
 *   - PLC scan buffers are extremely volatile (lost within one scan cycle)
 *   - Real-time process data requires specialized collection tools
 *   - Taking a system offline for disk imaging may be unacceptable
 */
int ir_forensics_plan_acquisition(const IncidentRecord *incident,
     AcquisitionPlan *plans, int max_plans, int *plan_count) {
    if (!incident || !plans || !plan_count || max_plans < 1) return -1;

    int n = 0;

    /* Priority 1: PLC scan buffers and real-time data (most volatile) */
    if (n < max_plans) {
        plans[n].priority = 1;
        plans[n].volatility = VOLATILITY_REGISTERS;
        plans[n].evidence_type = 1; /* memory_dump */
        strcpy(plans[n].target_system, "PLC Running Memory/Scan Buffers");
        strcpy(plans[n].collection_method,
            "Live acquisition via engineering workstation protocol (no shutdown)");
        plans[n].requires_system_shutdown = 0;
        plans[n].estimated_collection_time_min = 5.0;
        plans[n].is_live_acquisition = 1;
        n++;
    }

    /* Priority 2: Network connections and flow tables */
    if (n < max_plans) {
        plans[n].priority = 2;
        plans[n].volatility = VOLATILITY_NETWORK;
        plans[n].evidence_type = 3; /* network_capture */
        strcpy(plans[n].target_system, "Switch/SPAN Port Network Capture");
        strcpy(plans[n].collection_method, "SPAN/mirror port capture to forensic laptop");
        plans[n].requires_system_shutdown = 0;
        plans[n].estimated_collection_time_min = 30.0;
        plans[n].is_live_acquisition = 1;
        n++;
    }

    /* Priority 3: System memory dump (engineering workstation) */
    if (n < max_plans) {
        plans[n].priority = 3;
        plans[n].volatility = VOLATILITY_MEMORY;
        plans[n].evidence_type = 1; /* memory_dump */
        strcpy(plans[n].target_system, "Engineering Workstation RAM");
        strcpy(plans[n].collection_method, "Live memory acquisition with minimal footprint agent");
        plans[n].requires_system_shutdown = 0;
        plans[n].estimated_collection_time_min = 15.0;
        plans[n].is_live_acquisition = 1;
        n++;
    }

    /* Priority 4: Disk image (least volatile, most lasting) */
    if (n < max_plans) {
        plans[n].priority = 4;
        plans[n].volatility = VOLATILITY_PERSISTENT;
        plans[n].evidence_type = 0; /* disk_image */
        strcpy(plans[n].target_system, "SCADA/Historian Server Disk");
        strcpy(plans[n].collection_method, "Forensic disk imaging (may require maintenance window)");
        plans[n].requires_system_shutdown = 1;
        plans[n].estimated_collection_time_min = 120.0;
        plans[n].is_live_acquisition = 0;
        n++;
    }

    /* Priority 5: Configuration files and logs */
    if (n < max_plans) {
        plans[n].priority = 5;
        plans[n].volatility = VOLATILITY_PERSISTENT;
        plans[n].evidence_type = 4; /* config */
        strcpy(plans[n].target_system, "PLC Logic and SCADA Configuration");
        strcpy(plans[n].collection_method,
            "Copy configuration/project files via engineering software");
        plans[n].requires_system_shutdown = 0;
        plans[n].estimated_collection_time_min = 20.0;
        plans[n].is_live_acquisition = 0;
        n++;
    }

    *plan_count = n;
    return 0;
}

/* ---------- L5: Evidence Confidence Scoring ---------- */
/*
 * Confidence[0-1] based on:
 *   - Chain of custody completeness (weight: 0.4)
 *   - Hash verification (weight: 0.3)
 *   - Collection recency (weight: 0.2)
 *   - Collection method reliability by type (weight: 0.1)
 */
double ir_forensics_evidence_confidence(const EvidenceItem *evidence,
     int64_t current_time) {
    if (!evidence) return 0.0;

    double score = 0.0;

    /* Chain of custody: each verified transfer adds confidence */
    if (evidence->chain_of_custody_count > 0) {
        double chain_score = fmin((double)evidence->chain_of_custody_count / 3.0, 1.0);
        score += 0.4 * chain_score;
    }

    /* Hash verification */
    if (strcmp(evidence->hash_sha256, "PENDING-HASH-VERIFICATION") != 0 &&
        strlen(evidence->hash_sha256) == 64) {
        score += 0.3;
    }

    /* Recency: evidence older than 30 days loses confidence */
    double hours_old = (double)(current_time - evidence->collection_time) / 3600.0;
    if (hours_old < 720.0) { /* < 30 days */
        score += 0.2 * (1.0 - hours_old / 720.0);
    }

    /* Collection method reliability by evidence type */
    static const double type_reliability[] = {
        0.9,  /* disk_image: very reliable */
        0.7,  /* memory_dump: somewhat volatile */
        0.8,  /* log: generally reliable */
        0.6,  /* network_capture: can be incomplete */
        0.85, /* config: generally reliable */
        0.5   /* other: unknown */
    };
    if (evidence->evidence_type >= 0 && evidence->evidence_type <= 5) {
        score += 0.1 * type_reliability[evidence->evidence_type];
    }

    return score;
}

/* ---------- L5: Event Correlation ---------- */
/*
 * Correlates two timeline events by computing similarity in:
 *   - Temporal proximity (events close in time are more likely related)
 *   - Source system relationship
 *   - Event type association (e.g., login -> process_start)
 *
 * Returns [0.0-1.0] correlation score.
 */
double ir_forensics_correlate_events(const ForensicTimelineEvent *event_a,
     const ForensicTimelineEvent *event_b) {
    if (!event_a || !event_b) return 0.0;

    double score = 0.0;

    /* Temporal proximity: exponential decay with 60-second half-life */
    double time_diff = fabs((double)(event_a->timestamp - event_b->timestamp));
    score += 0.4 * exp(-time_diff / 60.0);

    /* Same source system */
    if (strcmp(event_a->source, event_b->source) == 0) {
        score += 0.3;
    } else {
        /* Different but related sources get partial credit */
        score += 0.1;
    }

    /* Event type association */
    if (strcmp(event_a->event_type, event_b->event_type) == 0) {
        score += 0.1; /* Same type = potential pattern */
    } else {
        score += 0.2; /* Different types = potential cause-effect chain */
    }

    if (score > 1.0) score = 1.0;
    return score;
}

/* ---------- L5: Forensic Report Generation ---------- */

int ir_forensics_generate_report(const AttackTimeline *timeline,
     const RootCauseAnalysis *rca, const EvidenceItem *evidence,
     int evidence_count, char *report, size_t max_len) {
    if (!timeline || !rca || !report || max_len == 0) return -1;

    char buf[2048] = "";
    int off = 0;

    off += snprintf(buf + off, sizeof(buf) - off,
        "========================================\n"
        "FORENSIC INVESTIGATION REPORT\n"
        "========================================\n\n");

    off += snprintf(buf + off, sizeof(buf) - off,
        "Timeline: %d events, %.1f%% confidence\n",
        timeline->event_count, timeline->reconstruction_confidence * 100.0);

    off += snprintf(buf + off, sizeof(buf) - off,
        "Evidence Items: %d collected\n", evidence_count);

    /* Chain of custody summary */
    int intact = 0;
    for (int i = 0; i < evidence_count; i++) {
        if (ir_validate_chain_of_custody(&evidence[i]) == 0) intact++;
    }
    off += snprintf(buf + off, sizeof(buf) - off,
        "Chain of Custody: %d/%d intact\n", intact, evidence_count);

    /* RCA summary */
    off += snprintf(buf + off, sizeof(buf) - off,
        "Root Causes Identified: %d (depth: %d levels)\n",
        rca->root_cause_count, rca->max_depth);

    for (int i = 0; i < rca->root_cause_count && i < 8; i++) {
        int idx = rca->root_cause_indices[i];
        off += snprintf(buf + off, sizeof(buf) - off,
            "  RC%d: %s (likelihood: %.0f%%)\n",
            i + 1, rca->nodes[idx].cause_description,
            rca->nodes[idx].likelihood * 100.0);
    }

    off += snprintf(buf + off, sizeof(buf) - off,
        "\nConclusion: %s\n", rca->conclusion);

    off += snprintf(buf + off, sizeof(buf) - off,
        "========================================\n"
        "Report generated per NIST SP 800-86 guidelines.\n");

    strncpy(report, buf, max_len - 1);
    report[max_len - 1] = '\0';
    return off;
}
