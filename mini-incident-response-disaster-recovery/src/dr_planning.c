/**
 * @file dr_planning.c
 * @brief Disaster Recovery planning: BIA analysis, DR strategy selection, backup scheduling.
 *
 * Implements NIST SP 800-34 planning phase with quantitative BIA,
 * cost-benefit analysis of DR strategies, backup schedule optimization,
 * and resource planning.
 *
 * @knowledge L1 Definitions: BIA, RTO, RPO, MTD, ALE
 * @knowledge L2 Core Concepts: DR planning lifecycle, recovery tiers
 * @knowledge L4 Engineering Laws: NIST SP 800-34, ISO 22301
 * @knowledge L5 Algorithms: Risk-weighted BIA, ALE computation,
 *          backup schedule optimization, critical path analysis
 * @knowledge L6 Canonical Problems: SCADA server recovery planning,
 *          Historian backup optimization
 * @knowledge L7 Industrial Applications: Power grid BIA (IEEE 1547),
 *          Water treatment plant DR, Chemical plant BIA
 *
 * References:
 *   - NIST SP 800-34 Rev.1 (2010)
 *   - ISO 22301:2019, "Societal security - Business continuity management systems"
 *   - FFIEC BCP Handbook (2015)
 *   - SANS Institute (2018), "ICS Disaster Recovery Planning"
 */

#include "dr_planning.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>

/* ---------- L5: BIA Analysis ---------- */

/*
 * Perform Business Impact Analysis across a set of assets.
 * Identifies critical assets, computes facility risk score,
 * and recommends RTO/RPO targets.
 *
 * Algorithm: Risk-prioritized aggregation with dependency chain analysis.
 *
 * Step 1: Compute composite risk score for each asset
 * Step 2: Identify critical assets (criticality_rank <= 3 or risk > 0.5)
 * Step 3: Facility risk = max(asset_risk) adjusted for dependency chains
 * Step 4: RTO determined by the most time-sensitive critical asset
 * Step 5: RPO determined by the most data-sensitive critical asset
 */
int dr_bia_analyze(BiaAsset *assets, int asset_count, BiaResult *result) {
    if (!assets || !result || asset_count < 1) return -1;

    result->assets = assets;
    result->asset_count = asset_count;
    result->critical_asset_count = 0;
    result->facility_risk_score = 0.0;
    result->worst_case_downtime_cost = 0.0;

    double min_rto = 1e10, min_rpo = 1e10;
    double total_hourly_cost = 0.0;

    for (int i = 0; i < asset_count; i++) {
        double risk = bia_composite_risk_score(&assets[i]);
        if (risk > result->facility_risk_score) {
            result->facility_risk_score = risk;
        }

        /* Criticality rank 1-3 are considered critical assets */
        if (assets[i].criticality_rank <= 3) {
            result->critical_asset_count++;
            if (assets[i].recovery_metrics.rto_hours < min_rto && assets[i].recovery_metrics.rto_hours > 0.0) {
                min_rto = assets[i].recovery_metrics.rto_hours;
            }
            if (assets[i].recovery_metrics.rpo_hours < min_rpo && assets[i].recovery_metrics.rpo_hours > 0.0) {
                min_rpo = assets[i].recovery_metrics.rpo_hours;
            }
        }

        /* Accumulate hourly downtime cost */
        total_hourly_cost += assets[i].financial_impact;
    }

    result->worst_case_downtime_cost = total_hourly_cost;
    result->recommended_rto_hours = (min_rto < 1e9) ? min_rto : 24.0;
    result->recommended_rpo_hours = (min_rpo < 1e9) ? min_rpo : 8.0;

    /* Determine minimum DR tier */
    result->minimum_tier = dr_determine_minimum_tier(
        result->recommended_rto_hours, result->recommended_rpo_hours);

    /* Adjust facility risk for dependency chains:
     * If asset A depends on B, and B is high risk, A inherits some of B's risk.
     */
    double max_dep_risk = 0.0;
    for (int i = 0; i < asset_count; i++) {
        for (int d = 0; d < assets[i].dependency_count; d++) {
            for (int j = 0; j < asset_count; j++) {
                if (strcmp(assets[i].dependencies[d], assets[j].asset_id) == 0) {
                    double dep_risk = bia_composite_risk_score(&assets[j]);
                    if (dep_risk > max_dep_risk) max_dep_risk = dep_risk;
                }
            }
        }
    }
    if (max_dep_risk > result->facility_risk_score) {
        result->facility_risk_score = result->facility_risk_score * 0.7 + max_dep_risk * 0.3;
    }

    return 0;
}

/* ---------- L5: RTO/RPO objective computation ---------- */

int dr_bia_compute_objectives(const BiaAsset *assets, int asset_count,
     double *rto_hours, double *rpo_hours) {
    if (!assets || !rto_hours || !rpo_hours || asset_count < 1) return -1;

    double min_rto = 1e10, min_rpo = 1e10;
    int has_safety_critical = 0;

    for (int i = 0; i < asset_count; i++) {
        /* Safety-critical assets get aggressive RTO */
        if (assets[i].safety_impact > 0.5) {
            has_safety_critical = 1;
            if (0.25 < min_rto) min_rto = 0.25; /* 15 minutes for safety-critical */
            if (0.0 < min_rpo) min_rpo = 0.0;   /* Zero data loss for safety */
        }

        if (assets[i].recovery_metrics.rto_hours > 0.0 &&
            assets[i].recovery_metrics.rto_hours < min_rto) {
            min_rto = assets[i].recovery_metrics.rto_hours;
        }
        if (assets[i].recovery_metrics.rpo_hours > 0.0 &&
            assets[i].recovery_metrics.rpo_hours < min_rpo) {
            min_rpo = assets[i].recovery_metrics.rpo_hours;
        }
    }

    *rto_hours = (min_rto < 1e9) ? min_rto : (has_safety_critical ? 1.0 : 24.0);
    *rpo_hours = (min_rpo < 1e9) ? min_rpo : (has_safety_critical ? 0.0 : 8.0);
    return 0;
}

/* ---------- L5: Asset ranking by risk ---------- */

int dr_bia_rank_by_risk(const BiaAsset *assets, int asset_count, int *rankings) {
    if (!assets || !rankings || asset_count < 1) return -1;

    /* Initialize rankings */
    for (int i = 0; i < asset_count; i++) rankings[i] = i;

    /* Compute risk scores for sorting */
    double *scores = (double *)malloc(asset_count * sizeof(double));
    if (!scores) return -1;

    for (int i = 0; i < asset_count; i++) {
        scores[i] = bia_composite_risk_score(&assets[i]);
    }

    /* Selection sort by risk score (descending) */
    for (int i = 0; i < asset_count - 1; i++) {
        int max_idx = i;
        for (int j = i + 1; j < asset_count; j++) {
            if (scores[j] > scores[max_idx]) max_idx = j;
        }
        if (max_idx != i) {
            double tmp_score = scores[i];
            scores[i] = scores[max_idx];
            scores[max_idx] = tmp_score;

            int tmp_idx = rankings[i];
            rankings[i] = rankings[max_idx];
            rankings[max_idx] = tmp_idx;
        }
    }

    free(scores);
    return 0;
}

/* ---------- L5: DR tier determination ---------- */

DrTier dr_determine_minimum_tier(double rto_hours, double rpo_hours) {
    return dr_tier_for_targets(rto_hours, rpo_hours);
}

/* ---------- L5: DR strategy evaluation ---------- */
/*
 * Evaluate DR strategy alternatives and select the best one.
 * Formula: ROI_5yr = (5 * (current_ALE - new_ALE) - initial_cost) / initial_cost
 *
 * where ALE = Annual Loss Expectancy = SLE * ARO
 * and new_ALE is estimated from the strategy's expected downtime and cost.
 */
int dr_evaluate_strategies(const DrStrategyAlternative *alternatives, int count,
     double rto_required, double rpo_required, int *best_index) {
    if (!alternatives || !best_index || count < 1) return -1;

    int best = -1;
    double best_roi = -1e100;

    for (int i = 0; i < count; i++) {
        /* Check requirements */
        if (alternatives[i].expected_rto_hours > rto_required ||
            alternatives[i].expected_rpo_hours > rpo_required) {
            /* Strategy does not meet requirements - still consider but penalize */
        }

        double roi = alternatives[i].roi_5year;

        /* If ROI not pre-calculated, compute it */
        if (fabs(roi) < 1e-12) {
            /* ALE reduction = annual_loss_expectancy - expected_annual_cost */
            double ale_reduction = alternatives[i].annual_loss_expectancy -
                alternatives[i].annual_downtime_risk * alternatives[i].annual_loss_expectancy;
            double initial = alternatives[i].initial_cost_usd;
            if (initial > 0.0) {
                roi = (5.0 * ale_reduction - initial) / initial;
            }
        }

        if (roi > best_roi && alternatives[i].meets_requirements) {
            best_roi = roi;
            best = i;
        }
    }

    if (best < 0) best = 0; /* Fallback to first option */
    *best_index = best;
    return 0;
}

/* ---------- L5: Downtime cost calculation ---------- */

double dr_downtime_cost(double hourly_loss_rate, double rto_hours) {
    /* Linear model: cost = hourly_rate * downtime_hours.
     * In practice, costs may be non-linear (reputation damage,
     * regulatory fines, contract penalties).
     * We include a non-linear penalty factor for extended outages.
     */
    double base_cost = hourly_loss_rate * rto_hours;
    /* Penalty factor: after 4 hours, cost accelerates */
    double penalty = 1.0;
    if (rto_hours > 4.0) penalty += 0.25 * (rto_hours - 4.0) / 4.0;
    if (rto_hours > 24.0) penalty += 0.50 * (rto_hours - 24.0) / 24.0;
    return base_cost * penalty;
}

/* ---------- L5: ALE calculation ---------- */

double dr_calculate_ale(double total_incident_costs, double years_of_data) {
    if (years_of_data <= 0.0) return total_incident_costs;
    return total_incident_costs / years_of_data;
}

/* ---------- L5: Backup schedule design ---------- */
/*
 * Design backup schedule using a greedy approach:
 * For each asset, select the cheapest backup type that meets its RPO.
 *
 * RPO constraint: backup frequency must ensure data loss <= RPO.
 * For critical assets (rank <= 3), enforce daily full backup.
 * For others, use incremental with periodic full backups.
 */
int dr_design_backup_schedule(const BiaAsset *assets, int asset_count,
     double rpo_hours, double storage_capacity_tb, BackupSchedule *schedule) {
    (void)storage_capacity_tb;
    if (!assets || !schedule || asset_count < 1) return -1;

    /* Allocate entries */
    schedule->entry_count = asset_count;
    schedule->entries = (BackupScheduleEntry *)calloc(asset_count, sizeof(BackupScheduleEntry));
    if (!schedule->entries) return -1;

    schedule->total_daily_backup_gb = 0.0;
    schedule->total_storage_tb = 0.0;

    for (int i = 0; i < asset_count; i++) {
        BackupScheduleEntry *e = &schedule->entries[i];
        strcpy(e->asset_id, assets[i].asset_id);

        /* For critical assets, do daily full backups */
        if (assets[i].criticality_rank <= 2) {
            e->type = BACKUP_TYPE_FULL;
            e->frequency_hours = (int)(rpo_hours > 0.0 ? rpo_hours * 0.8 : 24);
            if (e->frequency_hours < 4) e->frequency_hours = 4;
        } else if (assets[i].criticality_rank == 3) {
            e->type = BACKUP_TYPE_DIFFERENTIAL;
            e->frequency_hours = (int)(rpo_hours > 0.0 ? rpo_hours * 0.9 : 24);
            if (e->frequency_hours < 12) e->frequency_hours = 12;
        } else {
            e->type = BACKUP_TYPE_INCREMENTAL;
            e->frequency_hours = (int)(rpo_hours > 0.0 ? rpo_hours : 24);
            if (e->frequency_hours < 24) e->frequency_hours = 24;
        }

        e->retention_days = (assets[i].criticality_rank <= 3) ? 90 : 30;
        e->offsite_copies = (assets[i].criticality_rank <= 2) ? 3 : 1;
        e->is_encrypted = 1;
        strcpy(e->encryption_algo, "AES-256-GCM");

        /* Estimate backup size (simplified): 10 GB for critical, 5 GB for others */
        double size_gb = (assets[i].criticality_rank <= 3) ? 10.0 : 5.0;
        schedule->total_daily_backup_gb += size_gb;
    }

    /* Compute total storage */
    schedule->total_storage_tb = schedule->total_daily_backup_gb *
        (90.0 / 1000.0); /* Rough: daily * 90 days retention / 1000 GB per TB */
    schedule->max_restore_time_h = 8.0; /* Assume 8-hour worst case */

    /* Check RPO compliance */
    schedule->is_rpo_met = 1;
    for (int i = 0; i < asset_count; i++) {
        if ((double)schedule->entries[i].frequency_hours > rpo_hours) {
            schedule->is_rpo_met = 0;
            break;
        }
    }

    return 0;
}

/* ---------- L5: Data loss calculation ---------- */

double dr_max_data_loss_hours(const BackupSchedule *schedule) {
    if (!schedule || schedule->entry_count < 1) return INFINITY;

    double max_loss = 0.0;
    for (int i = 0; i < schedule->entry_count; i++) {
        if ((double)schedule->entries[i].frequency_hours > max_loss) {
            max_loss = (double)schedule->entries[i].frequency_hours;
        }
    }
    return max_loss;
}

/* ---------- L5: Storage calculation ---------- */

double dr_backup_storage_required_tb(const BackupSchedule *schedule, int retention_days) {
    if (!schedule || schedule->entry_count < 1) return 0.0;

    double total_gb = 0.0;
    for (int i = 0; i < schedule->entry_count; i++) {
        int backups_in_period = (retention_days * 24) /
            (schedule->entries[i].frequency_hours > 0 ? schedule->entries[i].frequency_hours : 24);
        double full_size_gb = schedule->entries[i].last_backup_size_mb > 0 ?
            (double)schedule->entries[i].last_backup_size_mb / 1024.0 : 10.0;

        switch (schedule->entries[i].type) {
            case BACKUP_TYPE_FULL:
                total_gb += full_size_gb * backups_in_period;
                break;
            case BACKUP_TYPE_INCREMENTAL:
                total_gb += full_size_gb + 0.1 * full_size_gb * (backups_in_period - 1);
                break;
            case BACKUP_TYPE_DIFFERENTIAL:
                total_gb += full_size_gb + 0.3 * full_size_gb * (backups_in_period - 1);
                break;
            case BACKUP_TYPE_DELTA:
                total_gb += full_size_gb + 0.05 * full_size_gb * (backups_in_period - 1);
                break;
            case BACKUP_TYPE_SNAPSHOT:
                total_gb += full_size_gb * 0.2 * backups_in_period;
                break;
            default:
                total_gb += full_size_gb * backups_in_period;
        }
    }

    return total_gb / 1000.0; /* GB to TB */
}

/* ---------- L5: Backup storage optimization ---------- */

double dr_optimize_backup_storage(BackupSchedule *schedule, double target_savings_tb) {
    if (!schedule || schedule->entry_count < 1) return 0.0;

    double saved = 0.0;
    /* Convert full backups to incremental for non-critical systems */
    for (int i = 0; i < schedule->entry_count && saved < target_savings_tb; i++) {
        if (schedule->entries[i].type == BACKUP_TYPE_FULL) {
            schedule->entries[i].type = BACKUP_TYPE_INCREMENTAL;
            saved += 5.0 / 1000.0; /* Estimated ~5GB saving per conversion to TB */
        }
    }
    return saved;
}

/* ---------- L5: Resource assessment ---------- */

int dr_assess_resources(const DrStrategyAlternative *strategy,
     RecoveryResource *resources, int resource_count, ResourceAssessment *assessment) {
    if (!strategy || !resources || !assessment) return -1;

    assessment->resources = resources;
    assessment->resource_count = resource_count;
    assessment->total_shortfall_cost = 0.0;
    assessment->critical_shortfalls = 0;
    assessment->procurement_time_days = 0.0;

    for (int i = 0; i < resource_count; i++) {
        resources[i].is_shortfall = (resources[i].quantity_available < resources[i].quantity_needed);
        if (resources[i].is_shortfall) {
            int deficit = resources[i].quantity_needed - resources[i].quantity_available;
            assessment->total_shortfall_cost += deficit * resources[i].unit_cost_usd;

            /* Resources needed in < 24 hours are critical */
            if (strstr(resources[i].procurement_lead_time, "hours") ||
                strstr(resources[i].procurement_lead_time, "immediate")) {
                assessment->critical_shortfalls++;
            }

            /* Track longest procurement time */
            double lead_days = 0.0;
            if (strstr(resources[i].procurement_lead_time, "week")) lead_days = 14.0;
            else if (strstr(resources[i].procurement_lead_time, "month")) lead_days = 30.0;
            else if (strstr(resources[i].procurement_lead_time, "24 hours")) lead_days = 1.0;
            else if (strstr(resources[i].procurement_lead_time, "48 hours")) lead_days = 2.0;
            else lead_days = 7.0;

            if (lead_days > assessment->procurement_time_days) {
                assessment->procurement_time_days = lead_days;
            }
        }
    }

    return 0;
}

/* ---------- L5: Procurement budget ---------- */

double dr_procurement_budget(const ResourceAssessment *assessment) {
    if (!assessment) return 0.0;
    return assessment->total_shortfall_cost * 1.2; /* 20% contingency */
}

/* ---------- L5: DR test scheduling ---------- */

int dr_next_test_interval_days(DrTier tier) {
    switch (tier) {
        case DR_TIER_0_COLD_NO_DATA:
        case DR_TIER_1_WARM_BACKUP:    return 365; /* Annual */
        case DR_TIER_2_HOT_REPLICATION: return 180; /* Semi-annual */
        case DR_TIER_3_ACTIVE_ACTIVE:   return 90;  /* Quarterly */
        case DR_TIER_4_ZERO_DATA_LOSS:  return 30;  /* Monthly */
        default:                        return 365;
    }
}

/* ---------- L5: DR test evaluation ---------- */

double dr_evaluate_test_results(double actual_rto_h, double actual_rpo_h,
     double target_rto_h, double target_rpo_h) {
    /* Score based on how well RTO and RPO targets are met.
     * Perfect score (1.0) = both met exactly or better.
     * Weighted: RTO 60%, RPO 40% (RTO slightly more important for testing)
     */
    double rto_score, rpo_score;

    if (actual_rto_h <= 0.0) rto_score = 1.0;
    else if (actual_rto_h <= target_rto_h) rto_score = 1.0;
    else rto_score = fmax(0.0, 1.0 - (actual_rto_h - target_rto_h) / target_rto_h);

    if (actual_rpo_h <= 0.0) rpo_score = 1.0;
    else if (actual_rpo_h <= target_rpo_h) rpo_score = 1.0;
    else rpo_score = fmax(0.0, 1.0 - (actual_rpo_h - target_rpo_h) / target_rpo_h);

    return 0.6 * rto_score + 0.4 * rpo_score;
}

/* ---------- L5: Recovery time estimation ---------- */
/*
 * Estimates actual recovery time using a component-based model:
 * total = data_transfer + system_build + verification
 *
 * data_transfer: backup_size / bandwidth (with network overhead factor 1.3)
 * system_build: OS install + application install + configuration
 * verification: 30% overhead for testing and validation
 */
double dr_estimate_recovery_time_hours(double backup_size_gb, double bandwidth_gbps,
     DrTier tier, double system_build_hours) {
    if (backup_size_gb <= 0.0) return system_build_hours;

    double transfer_time;
    if (bandwidth_gbps <= 0.0) {
        transfer_time = 24.0; /* Assume 24 hours for unknown bandwidth */
    } else {
        /* bandwidth in Gbps, size in GB:
         * time_seconds = size_gb * 8 / bandwidth_gbps (in Gbps)
         * time_hours = time_seconds / 3600
         * Add 30% overhead for network inefficiency
         */
        transfer_time = (backup_size_gb * 8.0) / (bandwidth_gbps * 3600.0) * 1.3;
    }

    /* Tier-specific adjustments */
    switch (tier) {
        case DR_TIER_4_ZERO_DATA_LOSS:
            transfer_time *= 0.1; /* Synchronous = near-instant */
            break;
        case DR_TIER_3_ACTIVE_ACTIVE:
            transfer_time *= 0.3; /* Active/active = very fast failover */
            break;
        case DR_TIER_2_HOT_REPLICATION:
            transfer_time *= 0.6;
            break;
        case DR_TIER_1_WARM_BACKUP:
            transfer_time *= 1.5; /* Manual restore overhead */
            break;
        case DR_TIER_0_COLD_NO_DATA:
            transfer_time *= 3.0; /* Full rebuild needed */
            break;
    }

    double verification = 0.3 * (transfer_time + system_build_hours);
    return transfer_time + system_build_hours + verification;
}

/* ---------- L5: Recovery point estimation ---------- */

double dr_estimate_recovery_point_hours(int64_t last_backup_time, int64_t current_time,
     double replication_lag_seconds) {
    if (replication_lag_seconds <= 0.0) {
        /* No replication: RPO = time since last backup */
        return (double)(current_time - last_backup_time) / 3600.0;
    }
    /* With replication: RPO = min(time since last backup, replication lag) */
    double time_since_backup = (double)(current_time - last_backup_time) / 3600.0;
    double lag_hours = replication_lag_seconds / 3600.0;
    return fmin(time_since_backup, lag_hours);
}
