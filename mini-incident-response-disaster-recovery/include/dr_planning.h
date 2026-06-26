/**
 * @file dr_planning.h
 * @brief Disaster Recovery planning: BIA, RTO/RPO calculation, DR strategy selection.
 *
 * Implements the planning phase of DR per NIST SP 800-34: Business Impact Analysis,
 * recovery objective computation, DR tier selection, backup scheduling optimization,
 * and cost-benefit analysis of DR alternatives.
 *
 * @knowledge L1 Definitions: BIA, RTO, RPO, MTD, DR tiers
 * @knowledge L2 Core Concepts: DR planning lifecycle, recovery strategies
 * @knowledge L4 Engineering Laws: NIST SP 800-34, ISO 22301, IEC 62443-2-1
 * @knowledge L5 Algorithms: Risk-weighted BIA prioritization, RTO optimization,
 *                          backup schedule optimization
 *
 * References:
 *   - NIST SP 800-34 Rev.1 (2010), "Contingency Planning Guide"
 *   - ISO 22301:2019, "Business continuity management systems"
 *   - IEC 62443-2-1:2010, Section 4.3.4.6 "System backup and recovery"
 *   - FFIEC BCP Handbook (2015), "Business Continuity Planning"
 */

#ifndef DR_PLANNING_H
#define DR_PLANNING_H

#include "ir_types.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* L2: BIA result for an entire facility/site */
typedef struct {
    BiaAsset *assets;
    int       asset_count;
    int       critical_asset_count;     /* Assets with criticality_rank <= 3 */
    double    facility_risk_score;      /* Aggregate facility risk [0.0-1.0] */
    double    worst_case_downtime_cost; /* Worst-case cost per hour [USD/hour] */
    double    recommended_rto_hours;    /* Facility-level recommended RTO */
    double    recommended_rpo_hours;    /* Facility-level recommended RPO */
    DrTier    minimum_tier;             /* Minimum DR tier required */
} BiaResult;

/* L2: DR strategy alternative */
typedef struct {
    char        strategy_name[128];
    DrTier      tier;
    double      initial_cost_usd;     /* Capital expenditure */
    double      annual_cost_usd;      /* Operating expenditure */
    double      expected_rto_hours;   /* Expected RTO under this strategy */
    double      expected_rpo_hours;   /* Expected RPO under this strategy */
    double      annual_downtime_risk; /* Expected annual downtime [hours/year] */
    double      annual_loss_expectancy; /* ALE = SLE * ARO [USD/year] */
    double      roi_5year;            /* 5-year ROI (positive = savings) */
    int         meets_requirements;   /* 1 if RTO/RPO meets requirements */
} DrStrategyAlternative;

/* L2: Backup schedule for a site */
typedef struct {
    BackupScheduleEntry *entries;
    int                  entry_count;
    double               total_daily_backup_gb;   /* Total backup volume per day [GB] */
    double               total_storage_tb;         /* Total storage required [TB] */
    double               max_restore_time_h;       /* Worst-case restore time [hours] */
    int                  is_rpo_met;               /* 1 if schedule meets RPO requirements */
} BackupSchedule;

/* L2: Recovery resource requirements */
typedef struct {
    char   resource_name[128];
    int    quantity_needed;
    int    quantity_available;
    int    is_shortfall;
    double unit_cost_usd;
    char   procurement_lead_time[64];  /* e.g., "24 hours", "2 weeks" */
} RecoveryResource;

/* L2: Recovery resource assessment */
typedef struct {
    RecoveryResource *resources;
    int               resource_count;
    double            total_shortfall_cost;
    int               critical_shortfalls;  /* Shortfalls that block recovery */
    double            procurement_time_days;/* Longest lead time among shortfalls */
} ResourceAssessment;

/* L5: BIA analysis */

/*
 * Perform BIA across a set of assets. Computes the facility-wide risk score,
 * identifies critical assets, and recommends RTO/RPO targets.
 *
 * Algorithm: Risk-prioritized weighted aggregation.
 * 1. For each asset, compute composite_risk = weighted sum of impact factors
 * 2. Sort by criticality_rank, then by composite_risk
 * 3. Top-N assets (criticality_rank <= 3) drive the recommended RTO/RPO
 * 4. Facility_risk_score = max(asset_risks) with dependency chain analysis
 */
int dr_bia_analyze(BiaAsset *assets, int asset_count, BiaResult *result);

/*
 * Compute recommended RTO/RPO based on BIA asset criticality.
 * For safety-critical assets (safety_impact > 0.5), RTO is set to minimum.
 */
int dr_bia_compute_objectives(const BiaAsset *assets, int asset_count,
     double *rto_hours, double *rpo_hours);

/*
 * Rank assets by composite risk for DR prioritization.
 * Highest risk assets get priority for recovery resources.
 */
int dr_bia_rank_by_risk(const BiaAsset *assets, int asset_count, int *rankings);

/*
 * Determine the minimum DR tier needed to meet given RTO and RPO targets.
 */
DrTier dr_determine_minimum_tier(double rto_hours, double rpo_hours);

/* L5: DR strategy evaluation */

/*
 * Evaluate multiple DR strategy alternatives and rank them by 5-year ROI.
 * The best strategy minimizes ALE while meeting RTO/RPO requirements.
 *
 * Formula:
 *   ALE = SLE * ARO  (Annual Loss Expectancy = Single Loss Expectancy * Annual Rate of Occurrence)
 *   ROI_5yr = (5 * (current_ALE - new_ALE) - initial_cost) / initial_cost
 */
int dr_evaluate_strategies(const DrStrategyAlternative *alternatives, int count,
     double rto_required, double rpo_required, int *best_index);

/*
 * Calculate the cost of downtime for an asset given hourly loss rate and RTO.
 */
double dr_downtime_cost(double hourly_loss_rate, double rto_hours);

/*
 * Calculate Annual Loss Expectancy from historical incident data.
 * ALE = (total incident costs) / (years of data)
 */
double dr_calculate_ale(double total_incident_costs, double years_of_data);

/* L5: Backup scheduling */

/*
 * Design an optimal backup schedule that meets RPO requirements.
 * Uses a greedy algorithm: for each asset, select the backup type
 * and frequency that minimizes storage cost while meeting RPO.
 *
 * Constraints:
 *   - RPO must be met (backup interval <= RPO for critical data)
 *   - Total storage must not exceed storage_capacity_tb
 *   - Backup windows must not overlap process-critical periods
 */
int dr_design_backup_schedule(const BiaAsset *assets, int asset_count,
     double rpo_hours, double storage_capacity_tb, BackupSchedule *schedule);

/*
 * Calculate the maximum data loss under a given backup schedule
 * (i.e., verify the schedule actually meets RPO).
 */
double dr_max_data_loss_hours(const BackupSchedule *schedule);

/*
 * Calculate total storage required for a backup schedule over retention period.
 */
double dr_backup_storage_required_tb(const BackupSchedule *schedule, int retention_days);

/*
 * Optimize backup schedule storage: identifies entries that can be
 * consolidated or converted to delta backups to save space.
 * Returns storage saved [TB].
 */
double dr_optimize_backup_storage(BackupSchedule *schedule, double target_savings_tb);

/* L5: Resource planning */

/*
 * Assess whether recovery resources (hardware, software, personnel,
 * facilities) are sufficient for a given DR strategy.
 */
int dr_assess_resources(const DrStrategyAlternative *strategy,
     RecoveryResource *resources, int resource_count, ResourceAssessment *assessment);

/*
 * Calculate the procurement budget needed to address resource shortfalls.
 */
double dr_procurement_budget(const ResourceAssessment *assessment);

/* L5: DR testing and validation */

/*
 * Schedule the next DR test based on tier and last test date.
 * Higher tiers require more frequent testing:
 *   Tier 0-1: Annual
 *   Tier 2: Semi-annual
 *   Tier 3: Quarterly
 *   Tier 4: Monthly
 * Returns recommended days until next test.
 */
int dr_next_test_interval_days(DrTier tier);

/*
 * Evaluate DR test results against RTO/RPO targets.
 * Returns performance score [0.0-1.0], where 1.0 = all objectives met.
 */
double dr_evaluate_test_results(double actual_rto_h, double actual_rpo_h,
     double target_rto_h, double target_rpo_h);

/* L5: Recovery Time Estimator */

/*
 * Estimate actual recovery time based on DR tier, backup size,
 * and network bandwidth to recovery site.
 *
 * Formula (Tier 1 warm backup):
 *   recovery_time = data_transfer_time + system_build_time + verification_time
 *   data_transfer_time = backup_size_gb / bandwidth_gbps * 8 / 3600
 *   system_build_time = OS_install_h + app_install_h + config_h
 *   verification_time = 0.3 * (data_transfer_time + system_build_time)
 */
double dr_estimate_recovery_time_hours(double backup_size_gb, double bandwidth_gbps,
     DrTier tier, double system_build_hours);

/*
 * Estimate recovery point based on last backup time and replication lag.
 * For synchronous replication (Tier 3-4), RPO ~ 0.
 * For periodic backups, RPO = time since last backup.
 */
double dr_estimate_recovery_point_hours(int64_t last_backup_time, int64_t current_time,
     double replication_lag_seconds);

#ifdef __cplusplus
}
#endif

#endif /* DR_PLANNING_H */
