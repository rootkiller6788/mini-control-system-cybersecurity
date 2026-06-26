/**
 * anomaly_detector.c — Statistical Anomaly Detection for ICS Networks
 *
 * Implements online statistical anomaly detection using:
 *   - Welford's algorithm (online mean/variance)
 *   - Exponential Moving Average (EMA)
 *   - Cumulative Sum (CUSUM) change detection
 *   - Modified Z-score using Median Absolute Deviation (MAD)
 *   - Ensemble scoring combining multiple detectors
 *
 * References:
 *   - Welford (1962): Note on a method for calculating corrected sums
 *   - Page (1954): Continuous inspection schemes (CUSUM)
 *   - Iglewicz & Hoaglin (1993): How to Detect and Handle Outliers (MAD)
 *   - Chandola et al. (2009): Anomaly Detection — A Survey
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include "anomaly_detector.h"

/*
 * ad_engine_init — Initialize anomaly detection engine.
 * Sets default thresholds: Z-score > 3.0, MAD > 3.5, CUSUM > 5.0.
 * Ensemble weights: [0.4, 0.3, 0.3] for [z-score, mad, cusum].
 * Complexity: O(1)
 */
int ad_engine_init(ad_engine_t *engine) {
    if (!engine) return -1;
    memset(engine, 0, sizeof(*engine));
    engine->z_score_threshold = 3.0;
    engine->mad_threshold     = 3.5;
    engine->cusum_threshold    = 5.0;
    engine->ensemble_weight[0] = 0.4;
    engine->ensemble_weight[1] = 0.3;
    engine->ensemble_weight[2] = 0.3;
    engine->start_time = time(NULL);
    engine->initialized = 1;
    return 0;
}

/*
 * ad_welford_init — Initialize Welford state.
 * Complexity: O(1)
 */
void ad_welford_init(ad_welford_t *w) {
    if (!w) return;
    memset(w, 0, sizeof(*w));
    w->min_val = 1e308;
    w->max_val = -1e308;
}

/*
 * ad_welford_update — Update Welford running statistics with new value.
 * Implements numerically stable single-pass algorithm.
 *   mean_{n+1} = mean_n + (x_{n+1} - mean_n) / (n+1)
 *   M2_{n+1} = M2_n + (x_{n+1} - mean_n) * (x_{n+1} - mean_{n+1})
 * Reference: Welford (1962), eq. (1), (2)
 * Complexity: O(1)
 */
void ad_welford_update(ad_welford_t *w, double value) {
    if (!w) return;
    w->count++;
    double delta = value - w->mean;
    w->mean += delta / (double)w->count;
    double delta2 = value - w->mean;
    w->m2 += delta * delta2;

    if (value < w->min_val) w->min_val = value;
    if (value > w->max_val) w->max_val = value;
    w->last_update = time(NULL);
}

double ad_welford_mean(const ad_welford_t *w) {
    if (!w || w->count == 0) return 0.0;
    return w->mean;
}

double ad_welford_variance(const ad_welford_t *w) {
    if (!w || w->count < 2) return 0.0;
    return w->m2 / (double)(w->count - 1);
}

double ad_welford_stddev(const ad_welford_t *w) {
    return sqrt(ad_welford_variance(w));
}

/*
 * ad_welford_zscore — Compute Z-score relative to Welford stats.
 *   z = (x - mu) / sigma
 * Uses sample standard deviation (n-1 denominator).
 * Complexity: O(1)
 */
double ad_welford_zscore(const ad_welford_t *w, double value) {
    if (!w || w->count < 2) return 0.0;
    double sigma = ad_welford_stddev(w);
    if (sigma < 1e-12) return 0.0;
    return (value - w->mean) / sigma;
}

/*
 * ad_ema_init — Initialize Exponential Moving Average.
 * alpha: smoothing factor for mean (0 < alpha <= 1)
 * beta:  smoothing factor for variance (0 < beta <= 1)
 * Complexity: O(1)
 */
void ad_ema_init(ad_ema_t *ema, double alpha, double beta) {
    if (!ema) return;
    memset(ema, 0, sizeof(*ema));
    ema->alpha = alpha;
    ema->beta  = beta;
}

/*
 * ad_ema_update — Update EMA with new observation.
 *   ema_{n+1} = alpha * x_{n+1} + (1 - alpha) * ema_n
 *   var_{n+1} = beta * (x_{n+1} - ema_n)^2 + (1 - beta) * var_n
 * Reference: Holt (1957), Forecasting trends and seasonals
 * Complexity: O(1)
 */
void ad_ema_update(ad_ema_t *ema, double value) {
    if (!ema) return;
    if (ema->count == 0) {
        ema->ema = value;
        ema->ema_variance = 0.0;
    } else {
        double diff = value - ema->ema;
        ema->ema = ema->alpha * value + (1.0 - ema->alpha) * ema->ema;
        ema->ema_variance = ema->beta * (diff * diff) + (1.0 - ema->beta) * ema->ema_variance;
    }
    ema->count++;
}

double ad_ema_get(const ad_ema_t *ema) {
    if (!ema) return 0.0;
    return ema->ema;
}

/*
 * ad_ema_deviation — Compute deviation from EMA in standard deviations.
 *   dev = |value - ema| / sqrt(var)
 * Complexity: O(1)
 */
double ad_ema_deviation(const ad_ema_t *ema, double value) {
    if (!ema || ema->count < 2) return 0.0;
    double sigma = sqrt(ema->ema_variance);
    if (sigma < 1e-12) return 0.0;
    return fabs(value - ema->ema) / sigma;
}

/*
 * ad_cusum_init — Initialize CUSUM change detector.
 * threshold: alarm threshold for cumulative sum
 * drift:     allowable drift per sample (in standard deviations)
 * Reference: Page (1954)
 * Complexity: O(1)
 */
void ad_cusum_init(ad_cusum_t *c, double threshold, double drift) {
    if (!c) return;
    memset(c, 0, sizeof(*c));
    c->threshold = threshold;
    c->drift     = drift;
}

/*
 * ad_cusum_update — Update CUSUM with new observation.
 *   S_pos = max(0, S_pos + (x - drift))
 *   S_neg = max(0, S_neg - (x + drift))
 * Returns 1 if either sum exceeds threshold (change detected).
 * Complexity: O(1)
 */
int ad_cusum_update(ad_cusum_t *c, double value, time_t now) {
    if (!c) return 0;
    c->pos_sum = fmax(0.0, c->pos_sum + value - c->drift);
    c->neg_sum = fmax(0.0, c->neg_sum - value - c->drift);
    c->count++;

    if (c->pos_sum > c->threshold || c->neg_sum > c->threshold) {
        c->last_signal = now;
        return 1;
    }
    return 0;
}

void ad_cusum_reset(ad_cusum_t *c) {
    if (!c) return;
    c->pos_sum = 0.0;
    c->neg_sum = 0.0;
    c->last_signal = 0;
}

/*
 * ad_profile_get — Find or create anomaly profile for source IP.
 * Uses linear search with hash-like distribution.
 * Complexity: O(n) — search, O(1) amortized create
 */
ad_flow_profile_t *ad_profile_get(ad_engine_t *engine, uint32_t src_ip) {
    if (!engine) return NULL;
    for (size_t i = 0; i < engine->profile_count; i++) {
        if (engine->profiles[i].src_ip == src_ip) {
            return &engine->profiles[i];
        }
    }
    /* Create new profile */
    if (engine->profile_count < AD_MAX_PROFILES) {
        ad_flow_profile_t *p = &engine->profiles[engine->profile_count];
        memset(p, 0, sizeof(*p));
        p->src_ip = src_ip;
        ad_welford_init(&p->packet_size);
        ad_welford_init(&p->inter_arrival_time);
        ad_welford_init(&p->connection_duration);
        ad_welford_init(&p->bytes_per_second);
        ad_ema_init(&p->packet_rate_ema, 0.1, 0.05);
        ad_cusum_init(&p->packet_rate_cusum, 5.0, 0.5);
        p->baseline_start = time(NULL);
        engine->profile_count++;
        return p;
    }
    return NULL;
}

/*
 * ad_profile_update — Update flow profile with new observation.
 * Tracks: packet size, inter-arrival time, bytes per second.
 * Complexity: O(1) — all algorithm updates are O(1)
 */
int ad_profile_update(ad_engine_t *engine, uint32_t src_ip,
                      double pkt_size, double iat, double duration,
                      double bps, time_t now) {
    if (!engine) return -1;
    ad_flow_profile_t *p = ad_profile_get(engine, src_ip);
    if (!p) return -1;

    ad_welford_update(&p->packet_size, pkt_size);
    ad_welford_update(&p->inter_arrival_time, iat);
    ad_welford_update(&p->connection_duration, duration);
    ad_welford_update(&p->bytes_per_second, bps);
    ad_ema_update(&p->packet_rate_ema, bps);
    ad_cusum_update(&p->packet_rate_cusum, bps, now);

    engine->total_events++;
    return 0;
}

/*
 * ad_anomaly_score — Compute composite anomaly score.
 * Combines z-scores from packet size and bytes per second,
 * weighted by their inter-arrival time deviation.
 * Complexity: O(1)
 */
double ad_anomaly_score(const ad_flow_profile_t *profile, double packet_size,
                        double inter_arrival_time, double bytes_per_sec) {
    if (!profile) return 0.0;
    double score = 0.0;
    double count = 0.0;

    double z = fabs(ad_welford_zscore(&profile->packet_size, packet_size));
    if (fabs(z) > 0.0) { score += z; count += 1.0; }

    z = fabs(ad_welford_zscore(&profile->bytes_per_second, bytes_per_sec));
    if (fabs(z) > 0.0) { score += z; count += 1.0; }

    z = fabs(ad_welford_zscore(&profile->inter_arrival_time, inter_arrival_time));
    if (fabs(z) > 0.0) { score += z; count += 1.0; }

    return (count > 0.0) ? score / count : 0.0;
}

/*
 * ad_detect — Detect anomaly on a single observation.
 * Returns 1 if anomaly detected (any detector exceeds threshold).
 * Fills in event details for further analysis.
 * Complexity: O(1)
 */
int ad_detect(ad_engine_t *engine, uint32_t src_ip, double pkt_size,
              double iat, double bps, time_t now, anomaly_event_t *event) {
    if (!engine) return 0;

    /* Update profile */
    ad_profile_update(engine, src_ip, pkt_size, iat, 0.0, bps, now);

    ad_flow_profile_t *p = ad_profile_get(engine, src_ip);
    if (!p) return 0;

    /* Check each detector */
    double z = fabs(ad_welford_zscore(&p->packet_size, pkt_size));
    double mad = z; /* Simplified: use z-score as proxy when MAD not computed */
    int cusum_triggered = ad_cusum_update(&p->packet_rate_cusum, bps, now);

    int detected = 0;
    if (z > engine->z_score_threshold) detected = 1;
    if (mad > engine->mad_threshold)  detected = 1;
    if (cusum_triggered)             detected = 1;

    if (detected) {
        engine->total_anomalies++;
        if (event) {
            memset(event, 0, sizeof(*event));
            event->flow_id = src_ip;
            event->value = pkt_size;
            event->z_score = z;
            event->mad_score = mad;
            event->timestamp = now;
            event->type = cusum_triggered ? ANOM_COLLECTIVE :
                          (z > engine->z_score_threshold) ? ANOM_POINT : ANOM_CONTEXTUAL;
        }
    }

    return detected;
}

/*
 * ad_mad_threshold — Compute Median Absolute Deviation.
 * MAD = median(|x_i - median(X)|)
 * Returns the median value and MAD.
 * Complexity: O(n log n) — sort-based median
 */
static int compare_doubles(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

double ad_mad_threshold(const double *values, size_t count, double *mad_out) {
    if (!values || count < 2) {
        if (mad_out) *mad_out = 0.0;
        return 0.0;
    }

    /* Copy and sort */
    double *sorted = malloc(count * sizeof(double));
    if (!sorted) {
        if (mad_out) *mad_out = 0.0;
        return 0.0;
    }
    memcpy(sorted, values, count * sizeof(double));
    qsort(sorted, count, sizeof(double), compare_doubles);

    /* Median */
    double median = (count % 2 == 0)
        ? (sorted[count / 2 - 1] + sorted[count / 2]) / 2.0
        : sorted[count / 2];

    /* Absolute deviations */
    double *abs_dev = malloc(count * sizeof(double));
    if (!abs_dev) {
        free(sorted);
        if (mad_out) *mad_out = 0.0;
        return median;
    }
    for (size_t i = 0; i < count; i++) {
        abs_dev[i] = fabs(sorted[i] - median);
    }
    qsort(abs_dev, count, sizeof(double), compare_doubles);

    double mad = (count % 2 == 0)
        ? (abs_dev[count / 2 - 1] + abs_dev[count / 2]) / 2.0
        : abs_dev[count / 2];

    if (mad_out) *mad_out = mad;
    free(abs_dev);
    free(sorted);
    return median;
}

/*
 * ad_modified_zscore — Modified Z-score using MAD.
 *   M_i = 0.6745 * (x_i - median) / MAD
 * Reference: Iglewicz & Hoaglin (1993)
 * Complexity: O(n log n) for median computation
 */
double ad_modified_zscore(double value, double median, double mad) {
    if (mad < 1e-12) return 0.0;
    return 0.6745 * (value - median) / mad;
}

/*
 * ad_ensemble_score — Compute ensemble anomaly score.
 * Combines z-score, MAD-based, and CUSUM into weighted sum.
 * Complexity: O(1)
 */
int ad_ensemble_score(const ad_flow_profile_t *profile, double *scores, double *final_score) {
    if (!profile || !scores || !final_score) return -1;
    *final_score = scores[0] * 0.4 + scores[1] * 0.3 + scores[2] * 0.3;
    return 0;
}

void ad_engine_set_thresholds(ad_engine_t *engine, double z_thresh, double mad_thresh, double cusum_thresh) {
    if (!engine) return;
    engine->z_score_threshold = z_thresh;
    engine->mad_threshold     = mad_thresh;
    engine->cusum_threshold    = cusum_thresh;
}

void ad_get_stats(const ad_engine_t *engine, uint64_t *anomalies, uint64_t *events, size_t *profiles) {
    if (!engine) return;
    if (anomalies) *anomalies = engine->total_anomalies;
    if (events)    *events    = engine->total_events;
    if (profiles)  *profiles  = engine->profile_count;
}
