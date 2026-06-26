/**
 * anomaly_detector.h — Statistical Anomaly Detection for ICS Networks
 *
 * Implements statistical and machine learning techniques for detecting
 * anomalous behavior in industrial control system network traffic.
 *
 * Knowledge Coverage:
 *   L1: Anomaly types (point, contextual, collective), true/false positives
 *   L2: Baseline profiling, deviation scoring, threshold tuning
 *   L3: Welford's online algorithm, exponential moving average, Z-score
 *   L4: NIST SP 800-137 ISCM, ISA TR84.00.09 cybersecurity metrics
 *   L5: Z-score, MAD, IQR, CUSUM, seasonal decomposition
 *   L6: SCADA polling rate anomaly, PLC scan time deviation
 *   L7: Nozomi/Claroty/Dragos anomaly detection principles
 *   L8: One-class SVM, isolation forest concepts, autoencoder
 *   L9: Federated anomaly detection across OT sites
 *
 * References:
 *   - Chandola, Banerjee & Kumar (2009): Anomaly Detection — A Survey
 *   - Ahmed, Mahmood & Hu (2016): Survey of Network Anomaly Detection
 *   - Welford (1962): Note on a Method for Calculating Corrected Sums
 */

#ifndef ANOMALY_DETECTOR_H
#define ANOMALY_DETECTOR_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

typedef enum {
    ANOM_POINT        = 0,
    ANOM_CONTEXTUAL   = 1,
    ANOM_COLLECTIVE   = 2
} anomaly_type_t;

typedef struct {
    uint32_t flow_id;
    double   value;
    double   z_score;
    double   mad_score;
    time_t   timestamp;
    anomaly_type_t type;
} anomaly_event_t;

/* L3: Welford's online variance — O(1) per sample, numerically stable */
typedef struct {
    double   mean;
    double   m2;
    uint64_t count;
    double   min_val;
    double   max_val;
    time_t   last_update;
} ad_welford_t;

/* L3: Exponential Moving Average with adaptive alpha */
typedef struct {
    double   ema;
    double   ema_variance;
    double   alpha;
    double   beta;
    uint64_t count;
} ad_ema_t;

/* L3: Cumulative Sum (CUSUM) for change detection */
typedef struct {
    double   pos_sum;
    double   neg_sum;
    double   threshold;
    double   drift;
    uint64_t count;
    time_t   last_signal;
} ad_cusum_t;

/* L5: Multi-dimensional anomaly profile */
typedef struct {
    uint32_t src_ip;
    ad_welford_t packet_size;
    ad_welford_t inter_arrival_time;
    ad_welford_t connection_duration;
    ad_welford_t bytes_per_second;
    ad_ema_t     packet_rate_ema;
    ad_cusum_t   packet_rate_cusum;
    double       current_anomaly_score;
    time_t       baseline_start;
    time_t       baseline_end;
    uint8_t      baseline_complete;
} ad_flow_profile_t;

#define AD_MAX_PROFILES    1024
#define AD_BASELINE_PERIOD 3600

typedef struct {
    ad_flow_profile_t profiles[AD_MAX_PROFILES];
    size_t            profile_count;
    double            z_score_threshold;
    double            mad_threshold;
    double            cusum_threshold;
    double            ensemble_weight[3];
    uint64_t          total_anomalies;
    uint64_t          total_events;
    time_t            start_time;
    uint8_t           initialized;
} ad_engine_t;

/* API */

int ad_engine_init(ad_engine_t *engine);
void ad_welford_init(ad_welford_t *w);
void ad_welford_update(ad_welford_t *w, double value);
double ad_welford_mean(const ad_welford_t *w);
double ad_welford_variance(const ad_welford_t *w);
double ad_welford_stddev(const ad_welford_t *w);
double ad_welford_zscore(const ad_welford_t *w, double value);
void ad_ema_init(ad_ema_t *ema, double alpha, double beta);
void ad_ema_update(ad_ema_t *ema, double value);
double ad_ema_get(const ad_ema_t *ema);
double ad_ema_deviation(const ad_ema_t *ema, double value);
void ad_cusum_init(ad_cusum_t *c, double threshold, double drift);
int ad_cusum_update(ad_cusum_t *c, double value, time_t now);
void ad_cusum_reset(ad_cusum_t *c);
ad_flow_profile_t *ad_profile_get(ad_engine_t *engine, uint32_t src_ip);
int ad_profile_update(ad_engine_t *engine, uint32_t src_ip,
                      double pkt_size, double iat, double duration,
                      double bps, time_t now);
double ad_anomaly_score(const ad_flow_profile_t *profile, double packet_size,
                        double inter_arrival_time, double bytes_per_sec);
int ad_detect(ad_engine_t *engine, uint32_t src_ip, double pkt_size,
              double iat, double bps, time_t now, anomaly_event_t *event);
double ad_mad_threshold(const double *values, size_t count, double *mad_out);
double ad_modified_zscore(double value, double median, double mad);
int ad_ensemble_score(const ad_flow_profile_t *profile, double *scores, double *final_score);
void ad_engine_set_thresholds(ad_engine_t *engine, double z_thresh, double mad_thresh, double cusum_thresh);
void ad_get_stats(const ad_engine_t *engine, uint64_t *anomalies, uint64_t *events, size_t *profiles);

#endif /* ANOMALY_DETECTOR_H */
