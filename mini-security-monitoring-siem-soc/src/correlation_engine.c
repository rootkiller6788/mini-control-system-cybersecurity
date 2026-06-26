/**
 * @file correlation_engine.c
 * @brief Event Correlation Engine Implementation — L5/L6
 *
 * Implements rule-based and statistical event correlation
 * for the ICS SIEM. Processes events through loaded rules
 * and generates alerts when correlation conditions are met.
 *
 * Knowledge points:
 *   L5 - Rule matching, sliding window, CUSUM, Z-score, MAD
 *   L6 - Brute-force detection, lateral movement, baseline deviation
 */
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <math.h>
#include "../include/correlation_engine.h"

/* ──────────────────────────────────────────────────
 * L1: Rule operator names
 * ────────────────────────────────────────────────── */
const char* siem_rule_op_name(siem_rule_op_t op)
{
    switch (op) {
        case SIEM_OP_EQUALS:       return "=";
        case SIEM_OP_NOT_EQUALS:   return "!=";
        case SIEM_OP_GREATER_THAN: return ">";
        case SIEM_OP_LESS_THAN:    return "<";
        case SIEM_OP_CONTAINS:     return "contains";
        case SIEM_OP_STARTS_WITH:  return "starts_with";
        case SIEM_OP_REGEX_MATCH:  return "regex";
        case SIEM_OP_IN_LIST:      return "in_list";
        default: return "unknown";
    }
}

const char* siem_rule_field_name(siem_rule_field_t f)
{
    switch (f) {
        case SIEM_FIELD_SRC_IP:     return "src_ip";
        case SIEM_FIELD_DST_IP:     return "dst_ip";
        case SIEM_FIELD_SRC_PORT:   return "src_port";
        case SIEM_FIELD_DST_PORT:   return "dst_port";
        case SIEM_FIELD_USERNAME:   return "username";
        case SIEM_FIELD_HOSTNAME:   return "hostname";
        case SIEM_FIELD_SEVERITY:   return "severity";
        case SIEM_FIELD_SOURCE_TYPE:return "source_type";
        case SIEM_FIELD_TACTIC:     return "tactic";
        case SIEM_FIELD_TECHNIQUE:  return "technique";
        case SIEM_FIELD_SOURCE_ZONE:return "source_zone";
        case SIEM_FIELD_DEST_ZONE:  return "dest_zone";
        case SIEM_FIELD_EVENT_CODE: return "event_code";
        case SIEM_FIELD_PROCESS:    return "process";
        case SIEM_FIELD_MESSAGE:    return "message";
        case SIEM_FIELD_ANOMALY:    return "anomaly_score";
        default: return "unknown";
    }
}

const char* siem_rule_type_name(siem_rule_type_t t)
{
    switch (t) {
        case SIEM_RULE_SINGLE:     return "Single Event";
        case SIEM_RULE_COUNT:      return "Count-based";
        case SIEM_RULE_SEQUENCE:   return "Sequence";
        case SIEM_RULE_THRESHOLD:  return "Threshold";
        case SIEM_RULE_COMPOSITE:  return "Composite";
        case SIEM_RULE_BASELINE:   return "Baseline Deviation";
        default: return "unknown";
    }
}

/* ──────────────────────────────────────────────────
 * L5: Get field value from event as string
 *
 * Extracts the specified field from a siem_event_t
 * and writes it to the provided buffer.
 * ────────────────────────────────────────────────── */
static void rule_get_field_str(const siem_event_t* evt,
                                siem_rule_field_t field,
                                char* buf, size_t buf_len)
{
    if (evt == NULL || buf == NULL) return;
    buf[0] = '\0';
    switch (field) {
        case SIEM_FIELD_SRC_IP:  strncpy(buf, evt->source_ip, buf_len); break;
        case SIEM_FIELD_DST_IP:  strncpy(buf, evt->dest_ip, buf_len);   break;
        case SIEM_FIELD_USERNAME:strncpy(buf, evt->username, buf_len);   break;
        case SIEM_FIELD_HOSTNAME:strncpy(buf, evt->hostname, buf_len);   break;
        case SIEM_FIELD_EVENT_CODE:strncpy(buf, evt->event_code, buf_len); break;
        case SIEM_FIELD_PROCESS: strncpy(buf, evt->process_name, buf_len); break;
        case SIEM_FIELD_MESSAGE: strncpy(buf, evt->raw_message, buf_len); break;
        case SIEM_FIELD_SRC_PORT: snprintf(buf, buf_len, "%u", evt->source_port); break;
        case SIEM_FIELD_DST_PORT: snprintf(buf, buf_len, "%u", evt->dest_port); break;
        case SIEM_FIELD_SEVERITY: snprintf(buf, buf_len, "%d", (int)evt->severity); break;
        case SIEM_FIELD_SOURCE_TYPE: snprintf(buf, buf_len, "%d", (int)evt->source_type); break;
        case SIEM_FIELD_TACTIC:  snprintf(buf, buf_len, "%d", (int)evt->tactic); break;
        case SIEM_FIELD_TECHNIQUE: snprintf(buf, buf_len, "%d", (int)evt->technique); break;
        case SIEM_FIELD_SOURCE_ZONE: snprintf(buf, buf_len, "%u", evt->source_zone); break;
        case SIEM_FIELD_DEST_ZONE: snprintf(buf, buf_len, "%u", evt->dest_zone); break;
        case SIEM_FIELD_ANOMALY: snprintf(buf, buf_len, "%.6f", evt->anomaly_score); break;
        default: break;
    }
    buf[buf_len - 1] = '\0';
}

/* ──────────────────────────────────────────────────
 * L5: Evaluate a single condition against an event
 *
 * Returns 1 if condition matches, 0 otherwise.
 * Considers the negate flag.
 * ────────────────────────────────────────────────── */
static int rule_eval_condition(const siem_rule_condition_t* cond,
                                const siem_event_t* evt)
{
    if (cond == NULL || evt == NULL) return 0;

    char field_val[512];
    rule_get_field_str(evt, cond->field, field_val, sizeof(field_val));

    int result = 0;

    switch (cond->op) {
        case SIEM_OP_EQUALS:
            result = (strcmp(field_val, cond->value) == 0);
            break;
        case SIEM_OP_NOT_EQUALS:
            result = (strcmp(field_val, cond->value) != 0);
            break;
        case SIEM_OP_CONTAINS:
            result = (strstr(field_val, cond->value) != NULL);
            break;
        case SIEM_OP_STARTS_WITH:
            result = (strncmp(field_val, cond->value, strlen(cond->value)) == 0);
            break;
        case SIEM_OP_GREATER_THAN: {
            double fv = atof(field_val);
            result = (fv > cond->numeric_value);
            break;
        }
        case SIEM_OP_LESS_THAN: {
            double fv = atof(field_val);
            result = (fv < cond->numeric_value);
            break;
        }
        case SIEM_OP_IN_LIST:
            /* value contains comma-separated list */
            result = 0;
            {
                char* list = strdup(cond->value);
                if (list) {
                    char* token = strtok(list, ",");
                    while (token) {
                        while (*token == ' ') token++;
                        if (strcmp(field_val, token) == 0) {
                            result = 1;
                            break;
                        }
                        token = strtok(NULL, ",");
                    }
                    free(list);
                }
            }
            break;
        case SIEM_OP_REGEX_MATCH:
            /* Simplified glob matching: * matches any sequence */
            result = 0;
            {
                const char* pattern = cond->value;
                const char* candidate = field_val;
                /* Simple wildcard match */
                while (*pattern) {
                    if (*pattern == '*') {
                        pattern++;
                        if (!*pattern) { result = 1; break; }
                        while (*candidate) {
                            if (rule_eval_condition(
                                    &(siem_rule_condition_t){
                                        .field=SIEM_FIELD_MESSAGE,.op=SIEM_OP_STARTS_WITH
                                    }, evt)) { break; }
                            const char* found = strstr(candidate, pattern);
                            if (found) { candidate = found; result = 1; break; }
                            candidate++;
                        }
                    } else {
                        if (*pattern != *candidate) break;
                        pattern++; candidate++;
                    }
                }
                if (!*pattern && !*candidate) result = 1;
            }
            break;
        default:
            result = 0;
            break;
    }

    if (cond->negate) result = !result;
    return result;
}

/* ──────────────────────────────────────────────────
 * L5: Evaluate a complete rule against an event and window
 *
 * Returns 1 if rule matches, 0 otherwise.
 * ────────────────────────────────────────────────── */
static int rule_evaluate(const siem_correlation_rule_t* rule,
                          const siem_event_t* evt,
                          const siem_event_window_t* win)
{
    if (rule == NULL || evt == NULL) return 0;
    if (!rule->enabled) return 0;

    switch (rule->type) {
        case SIEM_RULE_SINGLE:
            /* All conditions must match the current event */
            if (rule->condition_count == 0) return 0;
            for (uint32_t i = 0; i < rule->condition_count; i++) {
                if (!rule_eval_condition(&rule->conditions[i], evt)) {
                    return 0;
                }
            }
            return 1;

        case SIEM_RULE_COUNT:
        case SIEM_RULE_THRESHOLD: {
            /* Count matching events in window including current event */
            uint32_t match_count = 0;
            uint32_t total = (win->count < SIEM_MAX_EVENT_WINDOW)
                ? win->count : SIEM_MAX_EVENT_WINDOW;
            for (uint32_t i = 0; i < total; i++) {
                uint32_t idx = (win->head - total + i + SIEM_MAX_EVENT_WINDOW)
                               % SIEM_MAX_EVENT_WINDOW;
                int all_match = 1;
                for (uint32_t j = 0; j < rule->condition_count; j++) {
                    if (!rule_eval_condition(&rule->conditions[j],
                                              &win->events[idx])) {
                        all_match = 0;
                        break;
                    }
                }
                if (all_match) match_count++;
            }
            /* Also check current event */
            {
                int all_match = 1;
                for (uint32_t j = 0; j < rule->condition_count; j++) {
                    if (!rule_eval_condition(&rule->conditions[j], evt)) {
                        all_match = 0; break;
                    }
                }
                if (all_match) match_count++;
            }
            return (match_count >= rule->threshold_count) ? 1 : 0;
        }

        case SIEM_RULE_SEQUENCE:
            /* Check if required sequence appears in window */
            {
                const char* seq_values[SIEM_MAX_RULE_CONDITIONS];
                uint32_t seq_count = rule->condition_count;
                /* For sequence rules, conditions specify ordered values on same field */
                siem_rule_field_t field = SIEM_FIELD_MESSAGE;
                if (rule->condition_count > 0) {
                    field = rule->conditions[0].field;
                    for (uint32_t i = 0; i < rule->condition_count; i++) {
                        seq_values[i] = rule->conditions[i].value;
                    }
                }
                return siem_event_window_check_sequence(
                    (siem_event_window_t*)win, field,
                    seq_values, seq_count);
            }

        case SIEM_RULE_COMPOSITE:
            /* Logical AND of first condition on current event
             * plus threshold on window */
            if (rule->condition_count < 2) return 0;
            if (!rule_eval_condition(&rule->conditions[0], evt)) return 0;
            /* Remaining conditions form a threshold check on window */
            {
                uint32_t match_count = 0;
                uint32_t total = (win->count < SIEM_MAX_EVENT_WINDOW)
                    ? win->count : SIEM_MAX_EVENT_WINDOW;
                for (uint32_t i = 0; i < total; i++) {
                    uint32_t idx = (win->head - total + i + SIEM_MAX_EVENT_WINDOW)
                                   % SIEM_MAX_EVENT_WINDOW;
                    int all_match = 1;
                    for (uint32_t j = 1; j < rule->condition_count; j++) {
                        if (!rule_eval_condition(&rule->conditions[j],
                                                  &win->events[idx])) {
                            all_match = 0; break;
                        }
                    }
                    if (all_match) match_count++;
                }
                return (match_count >= rule->threshold_count) ? 1 : 0;
            }

        case SIEM_RULE_BASELINE: {
            /* Check if value deviates from baseline by sigma threshold */
            char field_val[64];
            rule_get_field_str(evt, SIEM_FIELD_ANOMALY, field_val, sizeof(field_val));
            double value = atof(field_val);
            if (rule->baseline_stddev < 1e-9) {
                /* Use Z-score if we have mean/stddev */
                double z = siem_z_score(value, rule->baseline_mean,
                                        rule->baseline_stddev > 0 ? rule->baseline_stddev : 1.0);
                return (fabs(z) > rule->deviation_sigma) ? 1 : 0;
            } else {
                double z = siem_z_score(value, rule->baseline_mean,
                                        rule->baseline_stddev);
                return (fabs(z) > rule->deviation_sigma) ? 1 : 0;
            }
        }

        default:
            return 0;
    }
}

/* ──────────────────────────────────────────────────
 * L5: Correlation Rule Initialization
 * ────────────────────────────────────────────────── */
void siem_correlation_rule_init(siem_correlation_rule_t* rule)
{
    if (rule == NULL) return;
    memset(rule, 0, sizeof(*rule));
    rule->enabled = 1;
    rule->baseline_stddev = 1.0;
    rule->deviation_sigma = 3.0;
}

int siem_correlation_rule_add_condition(siem_correlation_rule_t* rule,
                                         siem_rule_field_t field,
                                         siem_rule_op_t op,
                                         const char* value)
{
    if (rule == NULL || value == NULL) return -1;
    if (rule->condition_count >= SIEM_MAX_RULE_CONDITIONS) return -1;

    siem_rule_condition_t* cond = &rule->conditions[rule->condition_count];
    cond->field = field;
    cond->op = op;
    strncpy(cond->value, value, SIEM_MAX_CONDITION_PATTERN - 1);
    cond->value[SIEM_MAX_CONDITION_PATTERN - 1] = '\0';
    cond->numeric_value = atof(value);
    cond->negate = 0;
    rule->condition_count++;
    return 0;
}

/* ──────────────────────────────────────────────────
 * L5: Event Window Implementation
 *
 * Circular buffer with time-based expiration.
 * ────────────────────────────────────────────────── */
void siem_event_window_init(siem_event_window_t* win, uint32_t window_sec)
{
    if (win == NULL) return;
    memset(win, 0, sizeof(*win));
    win->window_size_sec = window_sec;
    win->window_start = time(NULL);
}

void siem_event_window_push(siem_event_window_t* win, const siem_event_t* evt)
{
    if (win == NULL || evt == NULL) return;

    /* Expire entries older than window */
    time_t now = time(NULL);
    time_t cutoff = now - win->window_size_sec;

    /* Simple approach: just push and count. Full expiration
     * happens in housekeeping or on-demand. */
    win->events[win->head] = *evt;
    win->head = (win->head + 1) % SIEM_MAX_EVENT_WINDOW;
    if (win->count < SIEM_MAX_EVENT_WINDOW) {
        win->count++;
    }

    /* Shift window_start if the oldest event expired */
    uint32_t oldest_idx = (win->head - win->count + SIEM_MAX_EVENT_WINDOW)
                          % SIEM_MAX_EVENT_WINDOW;
    if (win->count > 0 && win->events[oldest_idx].timestamp < cutoff) {
        /* Expire: just reduce count. Proper cleanup in housekeep. */
        /* We'll handle expiration more thoroughly in housekeep */
    }
    (void)cutoff;
}

uint32_t siem_event_window_count_match(const siem_event_window_t* win,
                                        siem_rule_field_t field,
                                        siem_rule_op_t op,
                                        const char* value)
{
    if (win == NULL) return 0;

    siem_rule_condition_t cond;
    cond.field = field;
    cond.op = op;
    strncpy(cond.value, value, sizeof(cond.value) - 1);
    cond.value[sizeof(cond.value) - 1] = '\0';
    cond.numeric_value = atof(value);
    cond.negate = 0;

    uint32_t matched = 0;
    uint32_t total = (win->count < SIEM_MAX_EVENT_WINDOW)
        ? win->count : SIEM_MAX_EVENT_WINDOW;
    for (uint32_t i = 0; i < total; i++) {
        uint32_t idx = (win->head - total + i + SIEM_MAX_EVENT_WINDOW)
                       % SIEM_MAX_EVENT_WINDOW;
        if (rule_eval_condition(&cond, &win->events[idx])) {
            matched++;
        }
    }
    return matched;
}

int siem_event_window_check_sequence(const siem_event_window_t* win,
                                      siem_rule_field_t field,
                                      const char** values,
                                      uint32_t count)
{
    if (win == NULL || values == NULL || count == 0) return 0;
    if (count > win->count) return 0;

    uint32_t total = (win->count < SIEM_MAX_EVENT_WINDOW)
        ? win->count : SIEM_MAX_EVENT_WINDOW;
    uint32_t seq_idx = 0;

    for (uint32_t i = 0; i < total && seq_idx < count; i++) {
        uint32_t idx = (win->head - total + i + SIEM_MAX_EVENT_WINDOW)
                       % SIEM_MAX_EVENT_WINDOW;
        char field_val[512];
        rule_get_field_str(&win->events[idx], field, field_val, sizeof(field_val));

        if (strstr(field_val, values[seq_idx]) != NULL) {
            seq_idx++;
        } else {
            seq_idx = 0;
            /* Check if this event matches first value */
            if (strstr(field_val, values[0]) != NULL) {
                seq_idx = 1;
            }
        }
    }
    return (seq_idx == count) ? 1 : 0;
}

/* ──────────────────────────────────────────────────
 * L5: Correlation Engine
 * ────────────────────────────────────────────────── */
void siem_correlation_engine_init(siem_correlation_engine_t* eng,
                                   uint32_t window_size_sec)
{
    if (eng == NULL) return;
    memset(eng, 0, sizeof(*eng));
    siem_event_window_init(&eng->window, window_size_sec);
    eng->engine_start_time = time(NULL);
    eng->running = 1;
}

int siem_correlation_engine_load_rule(siem_correlation_engine_t* eng,
                                       const siem_correlation_rule_t* rule)
{
    if (eng == NULL || rule == NULL) return -1;
    if (eng->rule_count >= SIEM_MAX_CORRELATION_RULES) return -1;

    eng->rules[eng->rule_count] = *rule;
    eng->rules[eng->rule_count].rule_id = eng->rule_count;
    eng->rule_count++;
    return (int)(eng->rule_count - 1);
}

uint32_t siem_correlation_engine_process(siem_correlation_engine_t* eng,
                                          const siem_event_t* evt,
                                          siem_alert_t* alerts,
                                          uint32_t max_alerts)
{
    if (eng == NULL || evt == NULL || alerts == NULL) return 0;

    uint32_t generated = 0;
    uint64_t next_alert_id = eng->total_alerts_generated + 1;

    /* Push event into window for future correlations */
    siem_event_window_push(&eng->window, evt);

    /* Evaluate all loaded rules */
    for (uint32_t i = 0; i < eng->rule_count && generated < max_alerts; i++) {
        siem_correlation_rule_t* rule = &eng->rules[i];
        if (!rule->enabled) continue;

        if (rule_evaluate(rule, evt, &eng->window)) {
            /* Generate alert */
            siem_alert_t* alert = &alerts[generated];
            siem_alert_init(alert);

            alert->alert_id = next_alert_id++;
            snprintf(alert->title, SIEM_MAX_ALERT_TITLE_LEN,
                     "Rule Match: %s", rule->name);
            snprintf(alert->description, SIEM_MAX_ALERT_DESC_LEN,
                     "Correlation rule '%s' matched at %lu. "
                     "Type: %s, Priority: %s, Severity: %s. %s",
                     rule->name, (unsigned long)time(NULL),
                     siem_rule_type_name(rule->type),
                     siem_priority_name(rule->alert_priority),
                     siem_severity_name(rule->alert_severity),
                     rule->description);

            alert->priority = rule->alert_priority;
            alert->max_severity = rule->alert_severity;
            alert->primary_tactic = rule->mapped_tactic;
            alert->primary_technique = rule->mapped_technique;
            alert->rule_id = rule->rule_id;
            alert->source_zone = evt->source_zone;
            alert->target_zone = evt->dest_zone;
            alert->correlated_count = 1;
            alert->correlated_events[0] = evt->event_id;
            alert->confidence = 0.8;  /* Default for rule matches */
            alert->risk_score = (double)(alert->max_severity + 1) / 8.0
                                * (double)(alert->priority + 1) / 4.0
                                * alert->confidence;

            rule->match_count++;
            rule->last_match_time = time(NULL);
            eng->rule_hits[i]++;

            generated++;
        }
    }

    eng->total_events_processed++;
    eng->total_alerts_generated += generated;
    if (generated > 0) eng->total_rules_matched++;

    return generated;
}

void siem_correlation_engine_housekeep(siem_correlation_engine_t* eng)
{
    if (eng == NULL) return;

    time_t now = time(NULL);
    time_t cutoff = now - eng->window.window_size_sec;

    /* Remove expired events from window */
    uint32_t total = (eng->window.count < SIEM_MAX_EVENT_WINDOW)
        ? eng->window.count : SIEM_MAX_EVENT_WINDOW;
    uint32_t keep_start = 0;
    for (uint32_t i = 0; i < total; i++) {
        uint32_t idx = (eng->window.head - total + i + SIEM_MAX_EVENT_WINDOW)
                       % SIEM_MAX_EVENT_WINDOW;
        if (eng->window.events[idx].timestamp >= cutoff) {
            keep_start = i;
            break;
        }
    }
    /* Compaction: move retained events to front */
    if (keep_start > 0) {
        uint32_t retained = total - keep_start;
        for (uint32_t i = 0; i < retained; i++) {
            uint32_t src = (eng->window.head - total + keep_start + i
                           + SIEM_MAX_EVENT_WINDOW) % SIEM_MAX_EVENT_WINDOW;
            eng->window.events[i] = eng->window.events[src];
        }
        eng->window.count = retained;
        eng->window.head = retained % SIEM_MAX_EVENT_WINDOW;
    }
}

/* ──────────────────────────────────────────────────
 * L5: Z-Score
 * z = (value - mean) / stddev
 * ────────────────────────────────────────────────── */
double siem_z_score(double value, double mean, double stddev)
{
    if (stddev < 1e-12) return 0.0;
    return (value - mean) / stddev;
}

/* ──────────────────────────────────────────────────
 * L5: Baseline Update (EMA for mean and variance)
 * Welford-style online algorithm.
 *
 * mean_new = alpha * value + (1-alpha) * mean_old
 * var_new = alpha * (value - mean_old)^2 + (1-alpha) * var_old
 * ────────────────────────────────────────────────── */
void siem_update_baseline(double* mean, double* stddev,
                           double value, double alpha)
{
    if (mean == NULL || stddev == NULL) return;
    if (alpha < 0.0) alpha = 0.0;
    if (alpha > 1.0) alpha = 1.0;

    double delta = value - *mean;
    *mean = *mean + alpha * delta;
    double var = (*stddev) * (*stddev);
    var = (1.0 - alpha) * (var + alpha * delta * delta);
    if (var < 0.0) var = 0.0;
    *stddev = sqrt(var);
}

/* ──────────────────────────────────────────────────
 * L5: Modified Z-Score using MAD
 *
 * Mi = 0.6745 * (xi - median) / MAD
 * MAD = median(|xi - median|)
 *
 * Reference: Iglewicz & Hoaglin (1993), "How to Detect
 * and Handle Outliers", ASQC Quality Press.
 * ────────────────────────────────────────────────── */

/* Helper: comparison function for qsort */
static int cmp_double(const void* a, const void* b)
{
    double da = *(const double*)a;
    double db = *(const double*)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

double siem_modified_z_score(double value,
                              const double* data, uint32_t n)
{
    if (data == NULL || n < 3) return 0.0;

    /* Copy and sort data */
    double* sorted = (double*)malloc(n * sizeof(double));
    if (sorted == NULL) return 0.0;
    memcpy(sorted, data, n * sizeof(double));
    qsort(sorted, n, sizeof(double), cmp_double);

    /* Median */
    double median;
    if (n % 2 == 0) {
        median = (sorted[n/2 - 1] + sorted[n/2]) / 2.0;
    } else {
        median = sorted[n/2];
    }

    /* MAD: median absolute deviation */
    double* abs_dev = (double*)malloc(n * sizeof(double));
    if (abs_dev == NULL) { free(sorted); return 0.0; }
    for (uint32_t i = 0; i < n; i++) {
        abs_dev[i] = fabs(data[i] - median);
    }
    qsort(abs_dev, n, sizeof(double), cmp_double);
    double mad;
    if (n % 2 == 0) {
        mad = (abs_dev[n/2 - 1] + abs_dev[n/2]) / 2.0;
    } else {
        mad = abs_dev[n/2];
    }

    free(sorted);
    free(abs_dev);

    if (mad < 1e-12) return 0.0;

    return 0.6745 * (value - median) / mad;
}

/* ──────────────────────────────────────────────────
 * L5: CUSUM Change-Point Detection
 *
 * One-sided upper CUSUM:
 *   S_n = max(0, S_{n-1} + (x_n - mu_0) - k)
 * Alarms when S_n > h.
 *
 * Parameters:
 *   k = 0.5 * delta (allowable slack, typically 0.5 * shift_magnitude)
 *   h = decision interval (typically 4-5 * sigma)
 *
 * Reference: Page (1954), "Continuous Inspection Schemes",
 * Biometrika 41(1):100-115.
 * ────────────────────────────────────────────────── */
int siem_cusum_detect(double* cusum_state, double value,
                       double target_mean, double k, double h)
{
    if (cusum_state == NULL) return 0;

    double deviation = (value - target_mean) - k;
    *cusum_state = fmax(0.0, *cusum_state + deviation);

    return (*cusum_state > h) ? 1 : 0;
}

/* ──────────────────────────────────────────────────
 * L5: Inter-Arrival Time Coefficient of Variation
 *
 * CV = stddev(inter_arrival_times) / mean(inter_arrival_times)
 *
 * Low CV (< 0.5): suggests automated, scheduled access
 *                 (potential scripted attack or beaconing)
 * High CV (> 1.5): suggests bursty, human-driven access
 *
 * Reference: Paxson & Floyd (1995), "Wide Area Traffic:
 * The Failure of Poisson Modeling", IEEE/ACM ToN.
 * ────────────────────────────────────────────────── */
double siem_inter_arrival_cv(const time_t* timestamps, uint32_t n)
{
    if (timestamps == NULL || n < 2) return 0.0;

    double sum = 0.0, sum_sq = 0.0;
    uint32_t valid = 0;

    for (uint32_t i = 1; i < n; i++) {
        if (timestamps[i] > timestamps[i-1]) {
            double interval = (double)(timestamps[i] - timestamps[i-1]);
            sum += interval;
            sum_sq += interval * interval;
            valid++;
        }
    }

    if (valid == 0) return 0.0;

    double mean = sum / (double)valid;
    double var = (sum_sq / (double)valid) - (mean * mean);
    if (var < 0.0) var = 0.0;
    double stddev = sqrt(var);

    if (mean < 1e-6) return 0.0; /* Prevent division by zero */
    return stddev / mean;
}
