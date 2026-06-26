/**
 * @file threat_intel.h
 * @brief Threat Intelligence Integration for ICS SOC — L7/L8
 *
 * Manages Indicators of Compromise (IOC), threat actor
 * profiles, and intelligence feed ingestion. Supports
 * both automated feed processing and manual IOC entry.
 * Includes threat scoring using MITRE ATT&CK for ICS.
 *
 * References:
 *   - MITRE ATT&CK for ICS v15
 *   - STIX 2.1 / TAXII 2.1: Threat intel exchange
 *   - NIST SP 800-150: Cyber Threat Information Sharing
 *   - FIRST CVSS v3.1
 *
 * Knowledge Mapping:
 *   L3 - Structures: IOC data model, threat actor profile
 *   L5 - Algorithms: IOC matching, threat scoring
 *   L7 - Industrial Applications: ICS-specific IOCs
 *   L8 - Advanced: Automated threat intel enrichment
 */

#ifndef THREAT_INTEL_H
#define THREAT_INTEL_H

#include "siem_defs.h"

/* ──────────────────────────────────────────────────
 * Threat Intel Database Configuration
 * ────────────────────────────────────────────────── */
#define SIEM_MAX_IOCS            128
#define SIEM_MAX_IOC_VALUE_LEN   256
#define SIEM_MAX_THREAT_ACTORS   64
#define SIEM_MAX_TI_FEEDS        16
#define SIEM_MAX_TAGS            16
#define SIEM_MAX_ACTOR_ALIASES   8

/* ──────────────────────────────────────────────────
 * Indicator of Compromise (L3)
 *
 * A single IOC with metadata, confidence, and
 * threat actor attribution.
 * ────────────────────────────────────────────────── */
typedef struct {
    uint64_t           ioc_id;
    siem_ioc_type_t    type;
    char               value[SIEM_MAX_IOC_VALUE_LEN];
    siem_ti_source_type_t source;      /**< Origin of this IOC */
    char               source_name[64];/**< Feed/provider name */
    double             confidence;     /**< [0,1] confidence in IOC validity */
    siem_severity_t    severity;       /**< Worst-case severity if matched */
    uint32_t           threat_actor_id;/**< Linked threat actor */
    time_t             first_seen;
    time_t             last_seen;
    time_t             added_time;
    time_t             expires_time;   /**< 0 = never expires */
    int                active;
    uint32_t           match_count;    /**< Times matched in logs */
    float              cvss_score;     /**< CVSS v3.1 score if applicable */
    char               tags[SIEM_MAX_TAGS][32];
    uint32_t           tag_count;
} siem_ioc_t;

/** Initialize an IOC */
void siem_ioc_init(siem_ioc_t* ioc);

/**
 * @brief Check if an IOC has expired.
 * @return 1 if expired, 0 if still valid
 */
int siem_ioc_is_expired(const siem_ioc_t* ioc, time_t now);

/* ──────────────────────────────────────────────────
 * Threat Actor Profile (L3/L8)
 *
 * Profiles a known threat actor group targeting ICS.
 * Based on MITRE ATT&CK Group definitions.
 * ────────────────────────────────────────────────── */
typedef struct {
    uint32_t          actor_id;
    char              name[64];                        /**< Group name */
    char              aliases[SIEM_MAX_ACTOR_ALIASES][64];
    uint32_t          alias_count;
    char              description[512];
    char              motivation[128];                 /**< Financial, espionage, sabotage */
    char              target_sectors[128];             /**< Energy, manufacturing, water */
    char              region[64];                      /**< Geographic focus */
    siem_technique_t  known_techniques[16];            /**< Techniques used */
    uint32_t          technique_count;
    double            sophistication;                  /**< [0,1] */
    double            resource_level;                  /**< [0,1] */
    int               is_apt;                          /**< Advanced Persistent Threat */
    time_t            first_observed;
    time_t            last_observed;
    int               active;
} siem_threat_actor_t;

/** Initialize a threat actor profile */
void siem_threat_actor_init(siem_threat_actor_t* actor);

/* ──────────────────────────────────────────────────
 * Threat Intel Feed (L7)
 *
 * Configuration for an external threat intel feed.
 * ────────────────────────────────────────────────── */
typedef enum {
    SIEM_TI_PROTO_TAXII21  = 0,
    SIEM_TI_PROTO_STIX_JSON = 1,
    SIEM_TI_PROTO_CSV       = 2,
    SIEM_TI_PROTO_MISP      = 3,
    SIEM_TI_PROTO_CUSTOM    = 4,
    SIEM_TI_PROTO_NUM       = 5
} siem_ti_protocol_t;

typedef struct {
    uint32_t            feed_id;
    char                name[64];
    siem_ti_source_type_t source_type;
    siem_ti_protocol_t  protocol;
    char                endpoint_url[256];
    char                api_key[128];
    uint32_t            poll_interval_sec;
    time_t              last_poll_time;
    uint64_t            indicators_imported;
    int                 enabled;
    int                 auto_activate;    /**< Auto-activate imported IOCs */
} siem_ti_feed_t;

/* ──────────────────────────────────────────────────
 * Threat Intel Manager (L3)
 *
 * Central manager for IOC database, threat actor
 * profiles, and feed integration.
 * ────────────────────────────────────────────────── */
typedef struct {
    siem_ioc_t          iocs[SIEM_MAX_IOCS];
    uint32_t            ioc_count;
    siem_threat_actor_t actors[SIEM_MAX_THREAT_ACTORS];
    uint32_t            actor_count;
    siem_ti_feed_t      feeds[SIEM_MAX_TI_FEEDS];
    uint32_t            feed_count;
    uint64_t            total_iocs_imported;
    uint64_t            total_ioc_matches;
    uint32_t            active_ioc_count;
    time_t              last_feed_update;
} siem_ti_manager_t;

/** Initialize the threat intel manager */
void siem_ti_manager_init(siem_ti_manager_t* ti);

/**
 * @brief Add an IOC to the database.
 * @return ioc_id on success, -1 on full or duplicate
 */
int siem_ti_manager_add_ioc(siem_ti_manager_t* ti,
                             siem_ioc_type_t type,
                             const char* value,
                             siem_ti_source_type_t source,
                             double confidence,
                             siem_severity_t severity);

/**
 * @brief Check a value (IP, hash, domain, etc.) against
 * all active IOCs in the database.
 *
 * @param type  Type of the value being checked
 * @param value Value to check
 * @param matched_ioc If non-NULL, filled with first matching IOC
 * @return 1 if match found, 0 if clean
 */
int siem_ti_match(const siem_ti_manager_t* ti,
                   siem_ioc_type_t type,
                   const char* value,
                   siem_ioc_t* matched_ioc);

/**
 * @brief Add a threat actor profile.
 * @return actor_id on success, -1 on failure
 */
int siem_ti_manager_add_actor(siem_ti_manager_t* ti,
                               const char* name,
                               const char* motivation,
                               double sophistication,
                               int is_apt);

/**
 * @brief Link an IOC to a threat actor.
 * @return 0 on success, -1 if either not found
 */
int siem_ti_manager_link_ioc_to_actor(siem_ti_manager_t* ti,
                                       uint64_t ioc_id,
                                       uint32_t actor_id);

/**
 * @brief Expire old IOCs past their expiry time.
 * @return Number of IOCs expired
 */
uint32_t siem_ti_manager_expire_iocs(siem_ti_manager_t* ti, time_t now);

/**
 * @brief Load standard ICS threat actor profiles.
 *
 * Preloaded profiles:
 *   - Dragonfly/Energetic Bear (energy sector APT)
 *   - ELECTRUM/TRISIS (SIS-targeting group)
 *   - BlackEnergy group (Ukraine grid attacks)
 *   - Stuxnet operators (Natanz centrifuge attack)
 *   - Havex/ISAGON (ICS reconnaissance)
 *
 * @return number of actors loaded
 */
uint32_t siem_ti_manager_load_ics_actors(siem_ti_manager_t* ti);

/**
 * @brief Compute a composite threat score for an event.
 *
 * score = IOC_match * confidence + technique_score * sophistication
 * where technique_score comes from MITRE ATT&CK technique metadata.
 */
double siem_ti_compute_threat_score(int ioc_matched,
                                     double ioc_confidence,
                                     double actor_sophistication,
                                     double technique_prevalence);

/**
 * @brief Determine if an event constitutes a "reportable incident"
 * per IEC 62443-2-1 and sector-specific regulations.
 *
 * Criteria: IOC match with high confidence + safety-impacting
 * technique + critical zone.
 */
int siem_ti_is_reportable(double threat_score,
                           uint32_t zone_criticality,
                           int safety_impact);

#endif /* THREAT_INTEL_H */
