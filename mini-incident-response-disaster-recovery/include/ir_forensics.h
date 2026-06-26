/**
 * @file ir_forensics.h
 * @brief Digital forensics for ICS/OT incident response.
 *
 * Implements forensic evidence collection, chain of custody management,
 * timeline reconstruction, and root cause analysis for industrial control
 * system incidents. Follows NIST SP 800-86 and IEC 62443-4-2 guidelines
 * with adaptations for OT constraints (no system shutdown, real-time requirements).
 *
 * @knowledge L1 Definitions: Evidence types, chain of custody, forensic imaging
 * @knowledge L2 Core Concepts: Order of volatility, evidence preservation
 * @knowledge L4 Engineering Laws: NIST SP 800-86, ISO/IEC 27037
 * @knowledge L5 Algorithms: Timeline reconstruction, root cause tree analysis
 *
 * Key ICS consideration: OT systems often cannot be taken offline for
 * forensic imaging. Live forensics techniques are required. The order of
 * volatility in ICS differs from IT due to real-time process data flows.
 *
 * Order of Volatility (ICS-specific, from most to least volatile):
 *   1. Registers, cache (milliseconds)
 *   2. Running process memory, network connections (seconds)
 *   3. Real-time process data (seconds to minutes)
 *   4. Historian buffers (minutes to hours)
 *   5. PLC scan buffers, I/O images (scan cycle: 10-500ms)
 *   6. File system data (persistent)
 *   7. Archived logs and backups (long-term persistent)
 *
 * References:
 *   - NIST SP 800-86 (2006), "Guide to Integrating Forensic Techniques into Incident Response"
 *   - IEC 62443-4-2:2019, "Technical security requirements for IACS components"
 *   - ENISA (2018), "Good Practices for IoT and ICS Forensics"
 */

#ifndef IR_FORENSICS_H
#define IR_FORENSICS_H

#include "ir_types.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L1: Evidence volatility levels for OT systems */
typedef enum {
    VOLATILITY_REGISTERS    = 0,  /* CPU registers, cache (highest volatility) */
    VOLATILITY_MEMORY       = 1,  /* RAM, running process memory */
    VOLATILITY_NETWORK      = 2,  /* Active network connections, ARP cache */
    VOLATILITY_PROCESS      = 3,  /* Process table, running services */
    VOLATILITY_DISK_CACHE   = 4,  /* File system cache, temp files */
    VOLATILITY_PERSISTENT   = 5   /* Disk files, logs, configurations (lowest) */
} EvidenceVolatility;

/* L2: Forensic timeline event */
typedef struct {
    int64_t  timestamp;        /* Unix timestamp of the event */
    char     source[128];      /* Source system/device */
    char     event_type[64];   /* e.g., file_modified, process_start, login, etc. */
    char     description[512]; /* Detailed event description */
    char     artifact_hash[65];/* Hash of the artifact associated with this event */
    int      confidence;       /* Confidence score [1-100] */
    int      is_key_event;     /* 1 if this is a critical timeline event */
} ForensicTimelineEvent;

/* L2: Reconstructed attack timeline */
typedef struct {
    ForensicTimelineEvent *events;
    int                    event_count;
    int64_t                start_time;      /* Earliest event timestamp */
    int64_t                end_time;        /* Latest event timestamp */
    double                 reconstruction_confidence; /* [0.0-1.0] overall confidence */
    char                   narrative[1024]; /* Human-readable narrative */
} AttackTimeline;

/* L2: Root cause analysis tree node */
typedef struct {
    char    cause_description[256];  /* Description of this cause */
    int     depth;                   /* Depth in the tree (0 = root) */
    int     parent_index;            /* Index of parent node (-1 for root) */
    int     child_indices[8];        /* Indices of child causes */
    int     child_count;            /* Number of child causes */
    double  likelihood;             /* Likelihood this cause contributed [0.0-1.0] */
    int     is_verified;            /* 1 if supported by evidence */
    char    supporting_evidence_id[48]; /* Evidence ID that supports this cause */
} RcaNode;

/* L2: Root cause analysis result */
typedef struct {
    RcaNode *nodes;
    int      node_count;
    int      root_cause_indices[8];  /* Indices of root cause nodes */
    int      root_cause_count;
    int      max_depth;              /* Maximum depth of the analysis tree */
    char     conclusion[1024];       /* Final RCA conclusion */
} RootCauseAnalysis;

/* L2: Forensic acquisition plan */
typedef struct {
    char     target_system[128];
    int      priority;              /* 1=highest priority */
    EvidenceVolatility volatility;
    int      evidence_type;
    char     collection_method[256];
    int      requires_system_shutdown; /* 1 if collection needs shutdown */
    double   estimated_collection_time_min;
    int      is_live_acquisition;    /* 1 if collected from running system */
} AcquisitionPlan;

/* L5: Forensics API */

/*
 * Initialize a new evidence item with chain of custody.
 * Generates a unique evidence ID, records the collector, and
 * computes an initial placeholder hash (caller should update with real hash).
 */
int ir_forensics_init_evidence(const char *source_system, int evidence_type,
     const char *collector_name, const char *description, EvidenceItem *evidence);

/*
 * Transfer custody of an evidence item from one custodian to another.
 * Records the transfer timestamp and recipient. Maintains the complete
 * chain of custody for legal admissibility.
 *
 * Maximum 16 custody transfers per evidence item (per EvidenceItem structure).
 */
int ir_forensics_transfer_custody(EvidenceItem *evidence, const char *to_person,
     int64_t transfer_time);

/*
 * Seal an evidence item, preventing further custody transfers.
 * After sealing, the chain of custody is frozen.
 */
int ir_forensics_seal_evidence(EvidenceItem *evidence, int64_t seal_time);

/*
 * Verify evidence integrity by comparing stored hash with recalculated hash.
 * Returns 0 if hashes match, 1 if mismatch (tampering detected).
 */
int ir_forensics_verify_integrity(const EvidenceItem *evidence,
     const char *recalculated_hash);

/**
 * Reconstruct the attack timeline from multiple evidence sources.
 * Merges events from disk forensics, memory analysis, log analysis,
 * and network captures into a single chronological timeline.
 *
 * Algorithm: Multi-source event correlation
 * 1. Parse timestamps from each evidence source
 * 2. Normalize to UTC
 * 3. Merge-sort all events by timestamp
 * 4. Cluster events within configurable time windows
 * 5. Identify key events (file modifications, privilege escalations,
 *    lateral movement indicators)
 */
int ir_forensics_reconstruct_timeline(const ForensicTimelineEvent *events,
     int event_count, AttackTimeline *timeline);

/*
 * Generate a human-readable narrative from a reconstructed timeline.
 * Identifies the attack chain: initial access -> execution -> persistence ->
 * privilege escalation -> defense evasion -> credential access ->
 * discovery -> lateral movement -> collection -> exfiltration -> impact.
 */
int ir_forensics_generate_narrative(const AttackTimeline *timeline,
     char *narrative, size_t max_len);

/*
 * Perform root cause analysis using a fault-tree-like approach.
 * Starting from the observed incident effect, iteratively ask "why"
 * to build a causal tree. The analysis terminates when root causes
 * are identified (nodes with no further children that are verifiable).
 *
 * The "5 Whys" method adapted for cyber incidents:
 *   Why1: What immediate technical failure caused the incident?
 *   Why2: What allowed that failure to occur?
 *   Why3: What process/procedure gap existed?
 *   Why4: What management/systemic issue underlies the gap?
 *   Why5: What cultural/organizational root cause exists?
 */
int ir_forensics_root_cause_analysis(const AttackTimeline *timeline,
     const EvidenceItem *evidence, int evidence_count, RootCauseAnalysis *rca);

/*
 * Add a cause node to an RCA tree.
 */
int ir_forensics_rca_add_cause(RootCauseAnalysis *rca, int parent_index,
     const char *cause_description, double likelihood, const char *evidence_id);

/*
 * Identify the most likely root causes based on likelihood and verification status.
 */
int ir_forensics_rca_identify_roots(RootCauseAnalysis *rca);

/*
 * Plan forensic acquisition based on the order of volatility.
 * Generates an ordered list of acquisition steps, prioritizing the most
 * volatile evidence first.
 *
 * For ICS: live acquisition of PLC memory and real-time data buffers
 * takes highest priority, before these volatile data sources are lost.
 */
int ir_forensics_plan_acquisition(const IncidentRecord *incident,
     AcquisitionPlan *plans, int max_plans, int *plan_count);

/*
 * Calculate the forensic evidence confidence score based on:
 * - Chain of custody completeness
 * - Hash verification status
 * - Time since collection (evidence staleness)
 * - Collection method reliability
 * Returns [0.0-1.0].
 */
double ir_forensics_evidence_confidence(const EvidenceItem *evidence,
     int64_t current_time);

/*
 * Correlate events from two evidence items.
 * Returns a correlation score [0.0-1.0] indicating how likely
 * two evidence items relate to the same incident.
 */
double ir_forensics_correlate_events(const ForensicTimelineEvent *event_a,
     const ForensicTimelineEvent *event_b);

/*
 * Generate an ICS-specific forensics report suitable for
 * regulatory submission (CISA, NERC CIP, etc.).
 */
int ir_forensics_generate_report(const AttackTimeline *timeline,
     const RootCauseAnalysis *rca, const EvidenceItem *evidence,
     int evidence_count, char *report, size_t max_len);

#ifdef __cplusplus
}
#endif

#endif /* IR_FORENSICS_H */
