/**
 * @file threat_intel.c
 * @brief Threat Intelligence Integration — L7/L8
 *
 * Manages IOC database, threat actor profiles, and
 * intelligence feed integration for the ICS SOC.
 *
 * Knowledge points:
 *   L3 - IOC data model, threat actor profiles
 *   L5 - IOC matching algorithms, threat scoring
 *   L7 - ICS-specific threat actors (Dragonfly, TRISIS, Stuxnet)
 *   L8 - Automated threat intel enrichment
 */
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "../include/threat_intel.h"

/* ──────────────────────────────────────────────────
 * L3: IOC Initialization
 * ────────────────────────────────────────────────── */
void siem_ioc_init(siem_ioc_t* ioc)
{
    if (ioc == NULL) return;
    memset(ioc, 0, sizeof(*ioc));
    ioc->active = 1;
    ioc->confidence = 0.5;
}

int siem_ioc_is_expired(const siem_ioc_t* ioc, time_t now)
{
    if (ioc == NULL) return 1;
    if (ioc->expires_time == 0) return 0;  /* Never expires */
    return (now > ioc->expires_time) ? 1 : 0;
}

/* ──────────────────────────────────────────────────
 * L3: Threat Actor Initialization
 * ────────────────────────────────────────────────── */
void siem_threat_actor_init(siem_threat_actor_t* actor)
{
    if (actor == NULL) return;
    memset(actor, 0, sizeof(*actor));
    actor->active = 1;
    actor->sophistication = 0.5;
    actor->resource_level = 0.5;
}

/* ──────────────────────────────────────────────────
 * L3: TI Manager Initialization
 * ────────────────────────────────────────────────── */
void siem_ti_manager_init(siem_ti_manager_t* ti)
{
    if (ti == NULL) return;
    memset(ti, 0, sizeof(*ti));
}

/* ──────────────────────────────────────────────────
 * L3: Add IOC
 *
 * Adds an indicator of compromise to the database.
 * Performs deduplication: if the exact same (type, value)
 * exists, updates confidence and last_seen instead.
 * ────────────────────────────────────────────────── */
int siem_ti_manager_add_ioc(siem_ti_manager_t* ti,
                             siem_ioc_type_t type,
                             const char* value,
                             siem_ti_source_type_t source,
                             double confidence,
                             siem_severity_t severity)
{
    if (ti == NULL || value == NULL) return -1;

    /* Check for duplicate */
    for (uint32_t i = 0; i < ti->ioc_count; i++) {
        if (ti->iocs[i].type == type &&
            strcmp(ti->iocs[i].value, value) == 0) {
            /* Update existing IOC */
            ti->iocs[i].last_seen = time(NULL);
            if (confidence > ti->iocs[i].confidence) {
                ti->iocs[i].confidence = confidence;
            }
            if (severity > ti->iocs[i].severity) {
                ti->iocs[i].severity = severity;
            }
            ti->iocs[i].active = 1;
            return (int)ti->iocs[i].ioc_id;
        }
    }

    /* Add new IOC */
    if (ti->ioc_count >= SIEM_MAX_IOCS) return -1;

    siem_ioc_t* ioc = &ti->iocs[ti->ioc_count];
    siem_ioc_init(ioc);
    ioc->ioc_id = ti->ioc_count + 1;
    ioc->type = type;
    strncpy(ioc->value, value, SIEM_MAX_IOC_VALUE_LEN - 1);
    ioc->value[SIEM_MAX_IOC_VALUE_LEN - 1] = '\0';
    ioc->source = source;
    ioc->confidence = confidence;
    ioc->severity = severity;
    ioc->added_time = time(NULL);
    ioc->first_seen = ioc->added_time;
    ti->ioc_count++;
    ti->total_iocs_imported++;
    ti->active_ioc_count++;

    return (int)ioc->ioc_id;
}

/* ──────────────────────────────────────────────────
 * L5: IOC Matching
 *
 * Checks a value against all active IOCs of the
 * specified type. Uses exact string matching for
 * simplicity; production systems would use hash
 * lookups for performance.
 *
 * Complexity: O(n) in active IOC count
 * ────────────────────────────────────────────────── */
int siem_ti_match(const siem_ti_manager_t* ti,
                   siem_ioc_type_t type,
                   const char* value,
                   siem_ioc_t* matched_ioc)
{
    if (ti == NULL || value == NULL) return 0;
    time_t now = time(NULL);

    for (uint32_t i = 0; i < ti->ioc_count; i++) {
        const siem_ioc_t* ioc = &ti->iocs[i];
        if (!ioc->active) continue;
        if (ioc->type != type) continue;
        if (siem_ioc_is_expired(ioc, now)) continue;

        if (strcmp(ioc->value, value) == 0) {
            /* Match found */
            if (matched_ioc != NULL) {
                *matched_ioc = *ioc;
            }
            /* Update match stats (const cast for statistics) */
            ((siem_ioc_t*)ioc)->match_count++;
            ((siem_ti_manager_t*)ti)->total_ioc_matches++;
            return 1;
        }
    }
    return 0;
}

/* ──────────────────────────────────────────────────
 * L3: Add Threat Actor
 * ────────────────────────────────────────────────── */
int siem_ti_manager_add_actor(siem_ti_manager_t* ti,
                               const char* name,
                               const char* motivation,
                               double sophistication,
                               int is_apt)
{
    if (ti == NULL || name == NULL) return -1;
    if (ti->actor_count >= SIEM_MAX_THREAT_ACTORS) return -1;

    siem_threat_actor_t* actor = &ti->actors[ti->actor_count];
    siem_threat_actor_init(actor);
    actor->actor_id = ti->actor_count + 1;
    strncpy(actor->name, name, sizeof(actor->name) - 1);
    if (motivation) {
        strncpy(actor->motivation, motivation, sizeof(actor->motivation) - 1);
    }
    actor->sophistication = sophistication;
    actor->is_apt = is_apt;
    actor->first_observed = time(NULL);
    actor->last_observed = actor->first_observed;
    ti->actor_count++;

    return (int)actor->actor_id;
}

/* ──────────────────────────────────────────────────
 * L3: Link IOC to Actor
 * ────────────────────────────────────────────────── */
int siem_ti_manager_link_ioc_to_actor(siem_ti_manager_t* ti,
                                       uint64_t ioc_id,
                                       uint32_t actor_id)
{
    if (ti == NULL) return -1;

    /* Find IOC */
    siem_ioc_t* ioc = NULL;
    for (uint32_t i = 0; i < ti->ioc_count; i++) {
        if (ti->iocs[i].ioc_id == ioc_id) {
            ioc = &ti->iocs[i];
            break;
        }
    }
    if (ioc == NULL) return -1;

    /* Validate actor exists */
    int actor_found = 0;
    for (uint32_t i = 0; i < ti->actor_count; i++) {
        if (ti->actors[i].actor_id == actor_id) {
            actor_found = 1;
            /* Add technique to actor if IOC has technique mapping */
            break;
        }
    }
    if (!actor_found) return -1;

    ioc->threat_actor_id = actor_id;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Expire Old IOCs
 *
 * Deactivates IOCs past their expiration time.
 * Returns count of expired IOCs.
 * ────────────────────────────────────────────────── */
uint32_t siem_ti_manager_expire_iocs(siem_ti_manager_t* ti, time_t now)
{
    if (ti == NULL) return 0;
    uint32_t expired = 0;

    for (uint32_t i = 0; i < ti->ioc_count; i++) {
        if (ti->iocs[i].active && siem_ioc_is_expired(&ti->iocs[i], now)) {
            ti->iocs[i].active = 0;
            ti->active_ioc_count--;
            expired++;
        }
    }
    return expired;
}

/* ──────────────────────────────────────────────────
 * L7: Load ICS Threat Actor Profiles
 *
 * Preloaded profiles of known ICS-targeting threat actors
 * based on MITRE ATT&CK for ICS and public threat intel.
 * ────────────────────────────────────────────────── */
uint32_t siem_ti_manager_load_ics_actors(siem_ti_manager_t* ti)
{
    if (ti == NULL) return 0;
    uint32_t count = 0;

    /* Dragonfly / Energetic Bear (Russia)
     * Energy sector espionage and sabotage.
     * MITRE ATT&CK Group G0074
     */
    {
        siem_threat_actor_t a;
        siem_threat_actor_init(&a);
        strcpy(a.name, "Dragonfly/Energetic Bear");
        strcpy(a.aliases[0], "Dragonfly 2.0");
        strcpy(a.aliases[1], "TEMP.Isotope");
        a.alias_count = 2;
        strcpy(a.motivation, "Espionage/Sabotage");
        strcpy(a.target_sectors, "Energy,Nuclear,Water,Aviation");
        strcpy(a.region, "Russia");
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0839_MODULE_FIRMWARE;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0843_PROGRAM_DOWNLOAD;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0866_MODIFY_PROGRAM;
        a.sophistication = 0.85;
        a.resource_level = 0.90;
        a.is_apt = 1;
        ti->actors[ti->actor_count++] = a;
        count++;
    }

    /* ELECTRUM / TEMP.Veles (TRISIS/TRITON)
     * Saudi petrochemical SIS attack.
     * MITRE ATT&CK Group G0087
     */
    {
        siem_threat_actor_t a;
        siem_threat_actor_init(&a);
        strcpy(a.name, "ELECTRUM/TRISIS");
        strcpy(a.aliases[0], "TEMP.Veles");
        strcpy(a.aliases[1], "XENOTIME");
        a.alias_count = 2;
        strcpy(a.motivation, "Sabotage/Disruption");
        strcpy(a.target_sectors, "Petrochemical,Oil & Gas");
        strcpy(a.region, "Russia");
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0878_ALARM_SUPPRESSION;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0855_SERVICE_STOP;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0866_MODIFY_PROGRAM;
        a.sophistication = 0.95;
        a.resource_level = 0.90;
        a.is_apt = 1;
        ti->actors[ti->actor_count++] = a;
        count++;
    }

    /* BlackEnergy / Sandworm (Russia)
     * Ukraine grid attacks 2015/2016.
     * MITRE ATT&CK Group G0034
     */
    {
        siem_threat_actor_t a;
        siem_threat_actor_init(&a);
        strcpy(a.name, "BlackEnergy/Sandworm");
        strcpy(a.aliases[0], "Sandworm Team");
        a.alias_count = 1;
        strcpy(a.motivation, "Sabotage");
        strcpy(a.target_sectors, "Electric Grid,ICS");
        strcpy(a.region, "Russia");
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0855_SERVICE_STOP;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0800_VALID_ACCOUNTS;
        a.sophistication = 0.80;
        a.resource_level = 0.85;
        a.is_apt = 1;
        ti->actors[ti->actor_count++] = a;
        count++;
    }

    /* Stuxnet Operators (US/Israel)
     * Natanz centrifuge attack 2010.
     * MITRE ATT&CK Group G0088
     */
    {
        siem_threat_actor_t a;
        siem_threat_actor_init(&a);
        strcpy(a.name, "Stuxnet Operators");
        strcpy(a.aliases[0], "Olympic Games");
        a.alias_count = 1;
        strcpy(a.motivation, "Sabotage");
        strcpy(a.target_sectors, "Nuclear,ICS");
        strcpy(a.region, "US/Israel");
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0839_MODULE_FIRMWARE;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0843_PROGRAM_DOWNLOAD;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0849_MASQUERADING;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0861_POINT_TAG_MANIP;
        a.sophistication = 1.00;
        a.resource_level = 0.95;
        a.is_apt = 1;
        ti->actors[ti->actor_count++] = a;
        count++;
    }

    /* Havex / Energetic Bear (ICS Reconnaissance)
     * Widespread ICS scanning and enumeration 2013-2014.
     */
    {
        siem_threat_actor_t a;
        siem_threat_actor_init(&a);
        strcpy(a.name, "Havex/ISAGON");
        strcpy(a.aliases[0], "Energetic Bear");
        strcpy(a.aliases[1], "Crouching Yeti");
        a.alias_count = 2;
        strcpy(a.motivation, "Espionage/Reconnaissance");
        strcpy(a.target_sectors, "Energy,Manufacturing,Pharma");
        strcpy(a.region, "Russia");
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0882_NETWORK_LISTEN;
        a.known_techniques[a.technique_count++] = SIEM_TECH_T0885_C2_PROTOCOL;
        a.sophistication = 0.70;
        a.resource_level = 0.75;
        a.is_apt = 1;
        ti->actors[ti->actor_count++] = a;
        count++;
    }

    return count;
}

/* ──────────────────────────────────────────────────
 * L5: Compute Threat Score
 *
 * Composite score from multiple intelligence sources:
 *   threat = ioc_match * ioc_confidence * actor_weight
 *            + (1 - ioc_match) * technique_prevalence * actor_sophistication
 *
 * Scaled to [0, 1].
 * ────────────────────────────────────────────────── */
double siem_ti_compute_threat_score(int ioc_matched,
                                     double ioc_confidence,
                                     double actor_sophistication,
                                     double technique_prevalence)
{
    double ioc_component = (double)ioc_matched
                           * fmax(ioc_confidence, 0.0)
                           * fmax(actor_sophistication, 0.0);

    double technique_component = (1.0 - (double)ioc_matched)
                                  * fmax(technique_prevalence, 0.0)
                                  * fmax(actor_sophistication, 0.3);

    double score = ioc_component + technique_component;
    if (score > 1.0) score = 1.0;
    if (score < 0.0) score = 0.0;
    return score;
}

/* ──────────────────────────────────────────────────
 * L7: Reportability Determination
 *
 * Per IEC 62443-2-1 and NERC CIP-008:
 * A security event is reportable if:
 *   - Threat score exceeds 0.7 (high confidence)
 *   - Affected zone is critical (level 4+)
 *   - Safety impact is possible
 *
 * Additionally, sector-specific regulations may trigger
 * mandatory reporting at lower thresholds.
 * ────────────────────────────────────────────────── */
int siem_ti_is_reportable(double threat_score,
                           uint32_t zone_criticality,
                           int safety_impact)
{
    /* High-confidence threat → always reportable */
    if (threat_score > 0.7) return 1;

    /* Critical zone with moderate threat → reportable */
    if (zone_criticality >= 4 && threat_score > 0.4) return 1;

    /* Safety impact → always reportable */
    if (safety_impact) return 1;

    return 0;
}
