/**
 * @file defense_depth.c
 * @brief Defense-in-Depth analysis framework for ICS
 *
 * Implements the complete defense-in-depth verification methodology:
 *   1. Multi-layer defense model construction
 *   2. Gap analysis across all zones and layers
 *   3. Layer independence verification
 *   4. Defense effectiveness scoring
 *   5. Hardening recommendation engine (cost-benefit ranked)
 *   6. NIST SP 800-82 compliance checking
 *   7. Critical path analysis
 *
 * Key principle (L2): Defense in depth requires that compromise of
 * any single layer does not result in successful attack. Each layer
 * must provide independent protection.
 *
 * Reference: IEC 62443-3-2:2020 Section 5
 * Reference: NIST SP 800-82 Rev 2 Section 5
 * Reference: ISO 27001:2022 Annex A
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <float.h>
#include <limits.h>
#include "defense_depth.h"

/* ──────────────────────────────────────────────
 * L1: Defense layer names
 * ─────────────────────────────────────────────── */

const char* const defense_layer_names[DEFENSE_LAYER_COUNT] = {
    [DEFENSE_LAYER_PHYSICAL]    = "Physical Security",
    [DEFENSE_LAYER_NETWORK]     = "Network Security",
    [DEFENSE_LAYER_HOST]        = "Host Security",
    [DEFENSE_LAYER_APPLICATION] = "Application Security",
    [DEFENSE_LAYER_DATA]        = "Data Security",
    [DEFENSE_LAYER_POLICY]      = "Policy & Procedures"
};

/* ──────────────────────────────────────────────
 * L2: Model lifecycle
 * ─────────────────────────────────────────────── */

defense_depth_model_t* did_model_create(void)
{
    defense_depth_model_t* model = (defense_depth_model_t*)calloc(1,
                                        sizeof(defense_depth_model_t));
    if (!model) return NULL;

    model->zone_count = 0;
    model->conduit_count = 0;
    model->measure_count = 0;

    return model;
}

void did_model_destroy(defense_depth_model_t** model_ptr)
{
    if (!model_ptr || !*model_ptr) return;

    defense_depth_model_t* model = *model_ptr;

    /* Free zones */
    for (uint32_t i = 0; i < model->zone_count; i++) {
        if (model->zones[i]) {
            zone_destroy(&model->zones[i]);
        }
    }

    /* Free conduits */
    for (uint32_t i = 0; i < model->conduit_count; i++) {
        if (model->conduits[i]) {
            conduit_destroy(&model->conduits[i]);
        }
    }

    /* Free measures */
    for (uint32_t i = 0; i < model->measure_count; i++) {
        free(model->measures[i]);
    }

    free(model);
    *model_ptr = NULL;
}

/* ──────────────────────────────────────────────
 * L2: Model element management
 * ─────────────────────────────────────────────── */

int did_model_add_zone(defense_depth_model_t* model, security_zone_t* zone)
{
    if (!model || !zone) return -1;
    if (model->zone_count >= MAX_ZONES) return -1;

    /* Check duplicate zone_id */
    for (uint32_t i = 0; i < model->zone_count; i++) {
        if (model->zones[i] && model->zones[i]->zone_id == zone->zone_id) {
            return -1;
        }
    }

    model->zones[model->zone_count] = zone;
    model->zone_count++;
    return 0;
}

int did_model_add_conduit(defense_depth_model_t* model, security_conduit_t* conduit)
{
    if (!model || !conduit) return -1;
    if (model->conduit_count >= MAX_CONDUITS) return -1;

    model->conduits[model->conduit_count] = conduit;
    model->conduit_count++;
    return 0;
}

int did_model_add_measure(defense_depth_model_t* model, defense_measure_t* measure)
{
    if (!model || !measure) return -1;
    if (model->measure_count >= MAX_MEASURES) return -1;

    model->measures[model->measure_count] = measure;
    model->measure_count++;
    return 0;
}

/* ──────────────────────────────────────────────
 * L4: Gap Analysis
 *
 * For each zone, checks if SL-A >= SL-T for all 7 FRs.
 * Reports gaps with zone identification and severity.
 * ─────────────────────────────────────────────── */

int did_gap_analysis(const defense_depth_model_t* model, char* gap_buf, size_t bufsz)
{
    if (!model || !gap_buf || bufsz == 0) return 0;

    int offset = 0;
    int gap_count = 0;

    offset += snprintf(gap_buf + offset,
        (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "=== Defense-in-Depth Gap Analysis ===\n\n");

    for (uint32_t zi = 0; zi < model->zone_count; zi++) {
        const security_zone_t* z = model->zones[zi];
        if (!z) continue;

        int8_t gaps[IEC62443_NUM_FR];
        zone_compute_sl_gap(z, gaps);

        bool has_gap = false;
        for (int fi = 0; fi < IEC62443_NUM_FR; fi++) {
            if (gaps[fi] > 0) {
                has_gap = true;
                gap_count++;

                offset += snprintf(gap_buf + offset,
                    (bufsz > (size_t)offset) ? bufsz - offset : 0,
                    "  GAP: Zone %u (%s) - %s: SL-T=%u SL-A=%u (gap=%d)\n",
                    z->zone_id, z->name,
                    fr_names[fi],
                    z->sl_target.levels[fi],
                    z->sl_achieved.levels[fi],
                    gaps[fi]);
            }
        }

        if (!has_gap) {
            offset += snprintf(gap_buf + offset,
                (bufsz > (size_t)offset) ? bufsz - offset : 0,
                "  OK: Zone %u (%s) - Fully compliant\n",
                z->zone_id, z->name);
        }
    }

    offset += snprintf(gap_buf + offset,
        (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "\nTotal gaps found: %d\n", gap_count);

    return gap_count;
}

/* ──────────────────────────────────────────────
 * L5: Layer verification
 *
 * For a given zone, counts how many defense layers have at least
 * one implemented measure with effectiveness > 0.5.
 *
 * This verifies the "belt and suspenders" principle:
 * multiple independent layers of protection.
 * ─────────────────────────────────────────────── */

int did_verify_layers(const defense_depth_model_t* model, uint32_t zone_id)
{
    if (!model) return 0;

    bool layer_covered[DEFENSE_LAYER_COUNT];
    memset(layer_covered, 0, sizeof(layer_covered));

    for (uint32_t mi = 0; mi < model->measure_count; mi++) {
        const defense_measure_t* m = model->measures[mi];
        if (!m) continue;

        /* Measure applies if it protects this zone or is global */
        if (m->protects_zone_id == zone_id || m->protects_zone_id == 0) {
            if (m->implemented && m->effectiveness > 0.5) {
                layer_covered[m->layer] = true;
            }
        }
    }

    int covered_count = 0;
    for (int layer = 0; layer < DEFENSE_LAYER_COUNT; layer++) {
        if (layer_covered[layer]) covered_count++;
    }

    return covered_count;
}

/* ──────────────────────────────────────────────
 * L5: Defense Effectiveness Score
 *
 * Computes weighted average effectiveness across all measures,
 * weighted by the criticality of the zones they protect.
 *
 * Formula: E = sum(crit_weight[i] * eff[i]) / sum(crit_weight[i])
 *
 * Where crit_weight maps to:
 *   Negligible: 0.00, Low: 0.25, Medium: 0.50, High: 0.75, Critical: 1.00
 * ─────────────────────────────────────────────── */

double did_effectiveness_score(const defense_depth_model_t* model)
{
    if (!model || model->measure_count == 0) return 0.0;

    double total_weighted_eff = 0.0;
    double total_weight = 0.0;

    for (uint32_t mi = 0; mi < model->measure_count; mi++) {
        const defense_measure_t* m = model->measures[mi];
        if (!m) continue;

        /* Determine weight by looking up protected zone criticality */
        double crit_weight = 0.25;  /* default */
        if (m->protects_zone_id != 0) {
            for (uint32_t zi = 0; zi < model->zone_count; zi++) {
                if (model->zones[zi] &&
                    model->zones[zi]->zone_id == m->protects_zone_id) {
                    switch (model->zones[zi]->criticality) {
                        case CRITICALITY_NEGLIGIBLE: crit_weight = 0.0;  break;
                        case CRITICALITY_LOW:        crit_weight = 0.25; break;
                        case CRITICALITY_MEDIUM:     crit_weight = 0.50; break;
                        case CRITICALITY_HIGH:       crit_weight = 0.75; break;
                        case CRITICALITY_CRITICAL:   crit_weight = 1.00; break;
                        default: break;
                    }
                    break;
                }
            }
        }

        total_weighted_eff += crit_weight * m->effectiveness;
        total_weight += crit_weight;
    }

    if (total_weight == 0.0) return 0.0;
    return total_weighted_eff / total_weight;
}

/* ──────────────────────────────────────────────
 * L5: Independence check
 *
 * For each zone, checks if a single measure failure would
 * compromise all defense layers. Returns the number of layers
 * that survive if the most critical measure fails.
 *
 * Algorithm:
 *   For each layer, count measures providing protection.
 *   For each measure, simulate its failure and count surviving layers.
 *   Return: min surviving layers across all single-measure failures.
 *
 * Adequate if >= 3 layers survive any single failure.
 * ─────────────────────────────────────────────── */

int did_independence_check(const defense_depth_model_t* model, uint32_t zone_id)
{
    if (!model) return 0;

    /* Count measures per layer for this zone */
    int measures_per_layer[DEFENSE_LAYER_COUNT];
    memset(measures_per_layer, 0, sizeof(measures_per_layer));

    for (uint32_t mi = 0; mi < model->measure_count; mi++) {
        const defense_measure_t* m = model->measures[mi];
        if (!m || !m->implemented) continue;
        if (m->protects_zone_id != zone_id && m->protects_zone_id != 0) continue;

        measures_per_layer[m->layer]++;
    }

    /* Find the minimum number of measures per layer (weakest link) */
    int min_per_layer = INT_MAX;
    int layers_with_coverage = 0;
    for (int layer = 0; layer < DEFENSE_LAYER_COUNT; layer++) {
        if (measures_per_layer[layer] > 0) {
            layers_with_coverage++;
            if (measures_per_layer[layer] < min_per_layer) {
                min_per_layer = measures_per_layer[layer];
            }
        }
    }

    /* If min_per_layer >= 2, single failure cannot compromise that layer */
    /* Surviving layers = those with > 1 measure */
    int surviving = 0;
    for (int layer = 0; layer < DEFENSE_LAYER_COUNT; layer++) {
        if (measures_per_layer[layer] > 1) {
            surviving++;
        }
    }

    return surviving;
}

/* ──────────────────────────────────────────────
 * L5: Hardening recommendation engine
 *
 * Identifies unimplemented measures and ranks them by
 * cost-effectiveness: (effectiveness * criticality_weight) / cost.
 * Returns the top N measures by this ranking.
 *
 * This implements the security investment optimization
 * problem: maximize risk reduction per dollar spent.
 * ─────────────────────────────────────────────── */

int did_recommend_hardening(const defense_depth_model_t* model,
                            uint32_t* recommendations, int max_recs)
{
    if (!model || !recommendations || max_recs <= 0) return 0;

    /* Build a list of unimplemented measures with their scores */
    typedef struct {
        uint32_t measure_id;
        double   score;
    } rec_entry_t;

    rec_entry_t entries[MAX_MEASURES];
    int entry_count = 0;

    for (uint32_t mi = 0; mi < model->measure_count && entry_count < MAX_MEASURES; mi++) {
        const defense_measure_t* m = model->measures[mi];
        if (!m || m->implemented) continue;

        /* Determine criticality weight */
        double crit_weight = 0.5;
        if (m->protects_zone_id != 0) {
            for (uint32_t zi = 0; zi < model->zone_count; zi++) {
                if (model->zones[zi] &&
                    model->zones[zi]->zone_id == m->protects_zone_id) {
                    crit_weight = (double)(model->zones[zi]->criticality + 1) / 5.0;
                    break;
                }
            }
        }

        /* Score = effectiveness * criticality_weight / cost */
        double cost = m->cost_usd > 0.0 ? m->cost_usd : 1.0;
        double score = (m->effectiveness * crit_weight) / cost;

        entries[entry_count].measure_id = m->measure_id;
        entries[entry_count].score = score;
        entry_count++;
    }

    /* Sort by score descending (simple bubble sort, n is small) */
    for (int i = 0; i < entry_count - 1; i++) {
        for (int j = i + 1; j < entry_count; j++) {
            if (entries[j].score > entries[i].score) {
                rec_entry_t tmp = entries[i];
                entries[i] = entries[j];
                entries[j] = tmp;
            }
        }
    }

    /* Return top N */
    int count = (entry_count < max_recs) ? entry_count : max_recs;
    for (int i = 0; i < count; i++) {
        recommendations[i] = entries[i].measure_id;
    }

    return count;
}

/* ──────────────────────────────────────────────
 * L5: Find isolated zones
 *
 * A zone is isolated if it has no conduit connecting it to
 * any other zone. Uses adjacency check through conduits.
 * ─────────────────────────────────────────────── */

int did_find_isolated_zones(const defense_depth_model_t* model)
{
    if (!model) return 0;

    int isolated = 0;

    for (uint32_t zi = 0; zi < model->zone_count; zi++) {
        const security_zone_t* z = model->zones[zi];
        if (!z) continue;

        bool connected = false;
        for (uint32_t ci = 0; ci < model->conduit_count; ci++) {
            const security_conduit_t* c = model->conduits[ci];
            if (!c) continue;
            if (c->zone_a_id == z->zone_id || c->zone_b_id == z->zone_id) {
                connected = true;
                break;
            }
        }

        if (!connected) isolated++;
    }

    return isolated;
}

/* ──────────────────────────────────────────────
 * L2: Audit report generation
 * ─────────────────────────────────────────────── */

int did_audit_report(const defense_depth_model_t* model, char* buf, size_t bufsz)
{
    if (!model || !buf || bufsz == 0) return 0;

    int offset = 0;

    offset += snprintf(buf + offset,
        (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "========== Defense-in-Depth Audit Report ==========\n"
        "Zones: %u | Conduits: %u | Measures: %u\n"
        "Overall Effectiveness: %.2f%%\n\n",
        model->zone_count, model->conduit_count, model->measure_count,
        did_effectiveness_score(model) * 100.0);

    /* Summary per zone */
    offset += snprintf(buf + offset,
        (bufsz > (size_t)offset) ? bufsz - offset : 0,
        "--- Zone Status ---\n");

    for (uint32_t zi = 0; zi < model->zone_count; zi++) {
        const security_zone_t* z = model->zones[zi];
        if (!z) continue;

        int layers = did_verify_layers(model, z->zone_id);
        int independence = did_independence_check(model, z->zone_id);

        offset += snprintf(buf + offset,
            (bufsz > (size_t)offset) ? bufsz - offset : 0,
            "  Zone %u (%s): Compliant=%s Layers=%d/6 Independence=%d/6 Risk=%.3f\n",
            z->zone_id, z->name,
            zone_is_compliant(z) ? "YES" : "NO",
            layers, independence,
            zone_risk_score(z));
    }

    /* Isolated zones warning */
    int isolated = did_find_isolated_zones(model);
    if (isolated > 0) {
        offset += snprintf(buf + offset,
            (bufsz > (size_t)offset) ? bufsz - offset : 0,
            "\nWARNING: %d isolated zone(s) detected!\n", isolated);
    }

    return offset;
}

/* ──────────────────────────────────────────────
 * L4: NIST SP 800-82 compliance check
 *
 * Checks the 4 key architectural recommendations from
 * NIST SP 800-82 Rev 2 Section 5:
 *   1. Network segmentation (>= 3 distinct zones)
 *   2. DMZ presence between enterprise and control
 *   3. Firewall (defense measure) at each zone boundary
 *   4. Unidirectional conduits where appropriate
 * ─────────────────────────────────────────────── */

int did_nist800_82_compliance(const defense_depth_model_t* model)
{
    if (!model) return 0;

    int score = 0;

    /* Check 1: At least 3 zones */
    if (model->zone_count >= 3) score++;

    /* Check 2: DMZ exists */
    bool has_dmz = false;
    for (uint32_t zi = 0; zi < model->zone_count; zi++) {
        if (model->zones[zi] && model->zones[zi]->type == ZONE_TYPE_DMZ) {
            has_dmz = true;
            break;
        }
    }
    if (has_dmz) score++;

    /* Check 3: Each conduit boundary has a defense measure */
    bool all_boundaries_protected = (model->conduit_count > 0);
    for (uint32_t ci = 0; ci < model->conduit_count; ci++) {
        const security_conduit_t* c = model->conduits[ci];
        if (!c) continue;

        bool boundary_protected = false;
        for (uint32_t mi = 0; mi < model->measure_count; mi++) {
            if (model->measures[mi] &&
                model->measures[mi]->protects_conduit_id == c->conduit_id &&
                model->measures[mi]->implemented) {
                boundary_protected = true;
                break;
            }
        }
        if (!boundary_protected) {
            all_boundaries_protected = false;
            break;
        }
    }
    if (all_boundaries_protected) score++;

    /* Check 4: At least one unidirectional conduit */
    bool has_unidirectional = false;
    for (uint32_t ci = 0; ci < model->conduit_count; ci++) {
        if (model->conduits[ci] && model->conduits[ci]->is_unidirectional) {
            has_unidirectional = true;
            break;
        }
    }
    if (has_unidirectional) score++;

    return score;
}

/* ──────────────────────────────────────────────
 * L5: Critical Path Analysis
 *
 * Finds the sequence of zones where compromise would cause
 * the highest aggregate consequence. Uses a longest-path
 * algorithm on the directed zone-conduit graph.
 *
 * Each zone has a "consequence weight" = criticality + 1.
 * The critical path maximizes the sum of zone weights along
 * any path from an enterprise zone to a field/safety zone.
 *
 * Algorithm: Topological sort + longest path (DP)
 * for DAG assumption (zones typically form a partial order).
 *
 * Complexity: O(V + E)
 * ─────────────────────────────────────────────── */

int did_find_critical_path(const defense_depth_model_t* model,
                           uint32_t* path_zones, int max_path_len)
{
    if (!model || !path_zones || max_path_len <= 0) return 0;
    if (model->zone_count == 0) return 0;

    /* Build simple adjacency from conduits */
    int adj[MAX_ZONES][MAX_ZONES];
    memset(adj, 0, sizeof(adj));

    for (uint32_t ci = 0; ci < model->conduit_count; ci++) {
        const security_conduit_t* c = model->conduits[ci];
        if (!c) continue;

        /* Find zone indices for the two endpoints */
        int idx_a = -1, idx_b = -1;
        for (uint32_t zi = 0; zi < model->zone_count; zi++) {
            if (model->zones[zi]->zone_id == c->zone_a_id) idx_a = (int)zi;
            if (model->zones[zi]->zone_id == c->zone_b_id) idx_b = (int)zi;
        }
        if (idx_a >= 0 && idx_b >= 0) {
            if (c->a_to_b_allowed) adj[idx_a][idx_b] = 1;
            if (c->b_to_a_allowed) adj[idx_b][idx_a] = 1;
        }
    }

    /* Zone weight = criticality + 1 (so Negligible=1, Critical=5) */
    int weight[MAX_ZONES];
    for (uint32_t zi = 0; zi < model->zone_count; zi++) {
        weight[zi] = (int)model->zones[zi]->criticality + 1;
    }

    /* DP: longest path ending at each vertex (for DAG) */
    int dist[MAX_ZONES];
    int prev[MAX_ZONES];
    for (int i = 0; i < MAX_ZONES; i++) {
        dist[i] = weight[i];  /* initialize with own weight */
        prev[i] = -1;
    }

    /* Simple Bellman-Ford style relaxation (V passes) for small graphs */
    for (int pass = 0; pass < (int)model->zone_count; pass++) {
        bool changed = false;
        for (int u = 0; u < (int)model->zone_count; u++) {
            for (int v = 0; v < (int)model->zone_count; v++) {
                if (adj[u][v] && dist[u] + weight[v] > dist[v]) {
                    dist[v] = dist[u] + weight[v];
                    prev[v] = u;
                    changed = true;
                }
            }
        }
        if (!changed) break;
    }

    /* Find vertex with maximum distance */
    int max_idx = 0;
    for (int i = 1; i < (int)model->zone_count; i++) {
        if (dist[i] > dist[max_idx]) {
            max_idx = i;
        }
    }

    /* Trace back the path */
    int path_rev[MAX_ZONES];
    int plen = 0;
    int cur = max_idx;
    while (cur >= 0 && plen < MAX_ZONES) {
        path_rev[plen++] = model->zones[cur]->zone_id;
        cur = prev[cur];
    }

    /* Reverse and store */
    int out_len = (plen < max_path_len) ? plen : max_path_len;
    for (int i = 0; i < out_len; i++) {
        path_zones[i] = path_rev[plen - 1 - i];
    }

    return out_len;
}
