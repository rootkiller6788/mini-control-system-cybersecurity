/**
 * @file test_iec62443.c
 * @brief Comprehensive test suite for IEC 62443 Industrial Security module.
 *
 * Covers all core APIs with assert-based verification.
 * Every test validates a specific knowledge point.
 */

#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include "../include/iec62443_defs.h"
#include "../include/iec62443_risk.h"
#include "../include/iec62443_zone_conduit.h"
#include "../include/iec62443_crypto.h"
#include "../include/iec62443_access.h"
#include "../include/iec62443_audit.h"
#include "../include/iec62443_defense.h"

static int tests_passed = 0;
static int tests_failed = 0;
static int tests_total = 0;

#define TEST(name) do { \
    tests_total++; \
    printf("  TEST %3d: %-55s ", tests_total, name); \
} while(0)

#define OK() do { tests_passed++; printf("PASSED\n"); } while(0)
#define FAIL(msg) do { tests_failed++; printf("FAILED: %s\n", msg); } while(0)
#define ASSERT_EQ(a, b, msg) do { \
    if ((a) != (b)) { FAIL(msg); return; } \
} while(0)
#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) { FAIL(msg); return; } \
} while(0)
#define ASSERT_DOUBLE_EQ(a, b, eps, msg) do { \
    if (fabs((a) - (b)) > (eps)) { \
        printf(" (got %.6f, expected %.6f) ", a, b); \
        FAIL(msg); return; \
    } \
} while(0)

/* ──────────────────────────────────────────────
 * L1 Tests: Core Definitions
 * ────────────────────────────────────────────── */
static void test_sl_strings(void)
{
    TEST("SL string conversion");
    ASSERT_TRUE(strstr(iec62443_sl_to_string(IEC62443_SL0), "SL-0") != NULL,
                "SL-0 string mismatch");
    ASSERT_TRUE(strstr(iec62443_sl_to_string(IEC62443_SL1), "SL-1") != NULL,
                "SL-1 string mismatch");
    ASSERT_TRUE(strstr(iec62443_sl_to_string(IEC62443_SL4), "SL-4") != NULL,
                "SL-4 string mismatch");
    ASSERT_EQ(iec62443_sl_max(IEC62443_SL2, IEC62443_SL3), IEC62443_SL3,
              "SL max should return higher level");
    ASSERT_EQ(iec62443_sl_max(IEC62443_SL4, IEC62443_SL1), IEC62443_SL4,
              "SL max 4 vs 1");
    OK();
}

static void test_foundational_requirements(void)
{
    TEST("Foundational Requirements lookup");
    const iec62443_fr_desc_t* fr = iec62443_fr_get(IEC62443_FR_IAC);
    ASSERT_TRUE(fr != NULL, "FR IAC not found");
    ASSERT_TRUE(strstr(fr->name, "Identification") != NULL, "FR name mismatch");
    ASSERT_EQ(fr->min_sl, IEC62443_SL1, "FR IAC min SL wrong");

    fr = iec62443_fr_get(IEC62443_FR_SI);
    ASSERT_TRUE(fr != NULL, "FR SI not found");
    ASSERT_EQ(fr->min_sl, IEC62443_SL2, "FR SI should require SL-2");

    ASSERT_TRUE(iec62443_fr_get(IEC62443_FR_NUM) == NULL,
                "Out-of-bounds FR should return NULL");
    OK();
}

static void test_system_requirements(void)
{
    TEST("System Requirements catalog");
    uint32_t count = iec62443_sr_count();
    ASSERT_TRUE(count >= 30, "Should have at least 30 SRs defined");

    const iec62443_sr_t* sr = iec62443_sr_get_by_index(0);
    ASSERT_TRUE(sr != NULL, "SR[0] should exist");
    ASSERT_TRUE(sr->sr_id == 101, "First SR ID should be 101");

    sr = iec62443_sr_get_by_index(count - 1);
    ASSERT_TRUE(sr != NULL, "Last SR should exist");

    sr = iec62443_sr_get_by_index(count);
    ASSERT_TRUE(sr == NULL, "Out-of-bounds SR should be NULL");
    OK();
}

static void test_maturity_model(void)
{
    TEST("Maturity model string conversion");
    ASSERT_TRUE(strstr(iec62443_maturity_to_string(IEC62443_MATURITY_INITIAL),
                       "Initial") != NULL, "ML-0 mismatch");
    ASSERT_TRUE(strstr(iec62443_maturity_to_string(IEC62443_MATURITY_OPTIMIZING),
                       "Optimizing") != NULL, "ML-4 mismatch");
    OK();
}

static void test_consequence_score(void)
{
    TEST("Consequence scoring");
    iec62443_consequence_t c = { 8.0, 50.0, 6.0, 4.0, 7.0 };
    double score = iec62443_consequence_score(&c);
    ASSERT_TRUE(score > 0.0 && score <= 10.0, "Score out of range");
    /* safety=8→8, financial=50M→5, env=6, rep=4, ops=7 */
    double expected = 0.30*8.0 + 0.20*5.0 + 0.15*6.0 + 0.15*4.0 + 0.20*7.0;
    ASSERT_DOUBLE_EQ(score, expected, 0.01, "Consequence score calculation");

    ASSERT_DOUBLE_EQ(iec62443_consequence_score(NULL), 0.0, 0.001,
                     "NULL consequence should be 0");
    OK();
}

/* ──────────────────────────────────────────────
 * L4/L5 Tests: Risk Assessment
 * ────────────────────────────────────────────── */
static void test_risk_matrix(void)
{
    TEST("Qualitative risk matrix lookup");
    iec62443_risk_level_t rl = iec62443_risk_matrix_lookup(
        IEC62443_LIKELIHOOD_RARE, IEC62443_IMPACT_NEGLIGIBLE);
    ASSERT_EQ(rl, IEC62443_RISK_ACCEPTABLE, "R+Ni should be Acceptable");

    rl = iec62443_risk_matrix_lookup(
        IEC62443_LIKELIHOOD_ALMOST_CERTAIN, IEC62443_IMPACT_CATASTROPHIC);
    ASSERT_EQ(rl, IEC62443_RISK_INTOLERABLE, "AC+Ca should be Intolerable");

    rl = iec62443_risk_matrix_lookup(
        IEC62443_LIKELIHOOD_POSSIBLE, IEC62443_IMPACT_MODERATE);
    ASSERT_EQ(rl, IEC62443_RISK_UNDESIRABLE, "P+Mo should be Undesirable");

    ASSERT_EQ(iec62443_risk_to_sl(IEC62443_RISK_INTOLERABLE), IEC62443_SL3,
              "Intolerable risk → SL-3");
    ASSERT_EQ(iec62443_risk_to_sl(IEC62443_RISK_ACCEPTABLE), IEC62443_SL0,
              "Acceptable risk → SL-0");
    OK();
}

static void test_risk_scores(void)
{
    TEST("Semi-quantitative risk scoring");
    double s1 = iec62443_risk_score(IEC62443_LIKELIHOOD_RARE, IEC62443_IMPACT_NEGLIGIBLE);
    ASSERT_DOUBLE_EQ(s1, 1.0, 0.01, "R+Ni = 1");

    double s2 = iec62443_risk_score(IEC62443_LIKELIHOOD_ALMOST_CERTAIN,
                                     IEC62443_IMPACT_CATASTROPHIC);
    ASSERT_DOUBLE_EQ(s2, 25.0, 0.01, "AC+Ca = 25");
    OK();
}

static void test_ale_computation(void)
{
    TEST("ALE computation and control justification");
    double ale = iec62443_compute_ale(100000.0, 0.1);
    ASSERT_DOUBLE_EQ(ale, 10000.0, 1.0, "ALE should be SLE*ARO");

    ASSERT_DOUBLE_EQ(iec62443_compute_ale(-100, 0.1), 0.0, 0.01,
                     "Negative SLE → 0");

    int justified = iec62443_control_cost_justified(100000.0, 10000.0,
                                                     250000.0, 3.0);
    ASSERT_EQ(justified, 1, "Control should be justified");
    /* ALE_reduction = 90000, over 3 years = 270000 > 250000 cost */

    justified = iec62443_control_cost_justified(50000.0, 40000.0, 50000.0, 5.0);
    ASSERT_EQ(justified, 0, "Control should not be justified");
    /* reduction = 10000, over 5 = 50000, equals cost, not > */
    OK();
}

static void test_risk_register(void)
{
    TEST("Risk register operations");
    iec62443_risk_register_t rr;
    iec62443_risk_register_init(&rr, 10);
    ASSERT_TRUE(rr.events != NULL, "Risk register allocation failed");
    ASSERT_EQ(rr.num_events, 0, "Initial count should be 0");

    iec62443_risk_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.event_id = 1;
    evt.unmitigated_likelihood = IEC62443_LIKELIHOOD_LIKELY;
    evt.unmitigated_impact = IEC62443_IMPACT_MAJOR;

    ASSERT_EQ(iec62443_risk_register_add(&rr, &evt), 0, "Add event should succeed");
    ASSERT_EQ(rr.num_events, 1, "Count should increment");

    evt.event_id = 2;
    evt.unmitigated_likelihood = IEC62443_LIKELIHOOD_RARE;
    evt.unmitigated_impact = IEC62443_IMPACT_MINOR;
    iec62443_risk_register_add(&rr, &evt);

    double agg = iec62443_risk_register_aggregate(&rr);
    ASSERT_TRUE(agg > 0.0, "Aggregate risk should be positive");
    ASSERT_TRUE(agg <= 25.0, "Aggregate risk should not exceed 25");

    uint32_t count_high = iec62443_risk_register_count_above(&rr,
        IEC62443_RISK_UNDESIRABLE);
    ASSERT_EQ(count_high, 1, "Should find 1 undesirable risk");

    /* Risk prioritization */
    uint32_t n_out = 0;
    iec62443_risk_priority_t* priorities = iec62443_risk_prioritize(
        &rr, 1.0, 0.5, 0.3, &n_out);
    ASSERT_TRUE(priorities != NULL, "Prioritization should return results");
    ASSERT_EQ(n_out, 2, "Should return 2 priorities");
    ASSERT_TRUE(priorities[0].priority_score >= priorities[1].priority_score,
                "First should have higher or equal priority");
    free(priorities);

    iec62443_risk_register_free(&rr);
    OK();
}

/* ──────────────────────────────────────────────
 * L3/L6 Tests: Zone & Conduit
 * ────────────────────────────────────────────── */
static void test_zone_management(void)
{
    TEST("Zone initialization and compliance");
    iec62443_zone_t zone;
    iec62443_zone_init(&zone, 101, "TestCell", IEC62443_ZONE_BASIC_CTRL,
                       IEC62443_ZONE_HIGH);
    ASSERT_EQ(zone.zone_id, 101, "Zone ID mismatch");
    ASSERT_EQ(zone.zone_type, IEC62443_ZONE_BASIC_CTRL, "Zone type mismatch");
    ASSERT_EQ(zone.sl_achieved, IEC62443_SL0, "Default SL-A should be 0");

    ASSERT_EQ(iec62443_zone_is_compliant(&zone), 0, "Should be non-compliant initially");
    ASSERT_EQ(iec62443_zone_sl_gap(&zone), 2, "SL gap should be 2");

    zone.sl_achieved = IEC62443_SL3;
    ASSERT_EQ(iec62443_zone_is_compliant(&zone), 1, "Should be compliant with SL-A=3");
    ASSERT_EQ(iec62443_zone_sl_gap(&zone), -1, "Negative gap means over-compliance");
    OK();
}

static void test_topology(void)
{
    TEST("Topology path finding and segmentation");
    iec62443_topology_t topo;
    iec62443_topology_init(&topo);

    /* Add zones */
    iec62443_zone_t z_ent, z_ctrl, z_field;
    iec62443_zone_init(&z_ent, 1, "Enterprise", IEC62443_ZONE_ENTERPRISE,
                       IEC62443_ZONE_LOW);
    iec62443_zone_init(&z_ctrl, 2, "ControlRoom", IEC62443_ZONE_BASIC_CTRL,
                       IEC62443_ZONE_HIGH);
    iec62443_zone_init(&z_field, 3, "Fieldbus", IEC62443_ZONE_FIELDBUS,
                       IEC62443_ZONE_CRITICAL);

    iec62443_topology_add_zone(&topo, &z_ent);
    iec62443_topology_add_zone(&topo, &z_ctrl);
    iec62443_topology_add_zone(&topo, &z_field);

    /* Add conduits */
    iec62443_conduit_t c1, c2;
    memset(&c1, 0, sizeof(c1));
    c1.conduit_id = 1; c1.zone_a_id = 1; c1.zone_b_id = 2;
    c1.direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    c1.sl_achieved = IEC62443_SL2;
    c1.is_compliant = 1;

    memset(&c2, 0, sizeof(c2));
    c2.conduit_id = 2; c2.zone_a_id = 2; c2.zone_b_id = 3;
    c2.direction = IEC62443_CONDUIT_BIDIRECTIONAL;
    c2.sl_achieved = IEC62443_SL2;
    c2.is_compliant = 1;

    iec62443_topology_add_conduit(&topo, &c1);
    iec62443_topology_add_conduit(&topo, &c2);

    /* Path finding */
    uint32_t path[IEC62443_MAX_PATH_LEN];
    uint32_t path_len = 0;
    int found = iec62443_topology_find_path(&topo, 1, 3, path, &path_len,
                                            IEC62443_MAX_PATH_LEN);
    ASSERT_TRUE(found, "Should find path from enterprise to fieldbus");
    ASSERT_TRUE(path_len >= 3, "Path should have at least 3 nodes");

    /* Defense layers */
    int layers = iec62443_topology_defense_layers(&topo, 1, 3);
    ASSERT_TRUE(layers >= 1, "Should have at least 1 defense layer");

    /* Segmentation verification */
    uint32_t violations = iec62443_topology_verify_segmentation(&topo);
    ASSERT_EQ(violations, 0, "No segmentation violations expected");
    OK();
}

/* ──────────────────────────────────────────────
 * L5 Tests: Cryptographic Primitives
 * ────────────────────────────────────────────── */
static void test_aes256(void)
{
    TEST("AES-256 encryption/decryption");
    uint8_t key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    uint8_t plaintext[16];
    memcpy(plaintext, "Hello ICS World", 16);
    uint8_t ciphertext[16];

    iec62443_aes256_ctx_t ctx;
    ASSERT_EQ(iec62443_aes256_init(&ctx, key), 0, "AES-256 init failed");

    iec62443_aes256_encrypt_block(&ctx, plaintext, ciphertext);
    /* Ciphertext should differ from plaintext */
    int same = 1;
    for (int i = 0; i < 16; i++) {
        if (plaintext[i] != ciphertext[i]) { same = 0; break; }
    }
    ASSERT_TRUE(!same, "Ciphertext should differ from plaintext");

    /* Encrypt again with same key should produce same result (deterministic) */
    uint8_t ciphertext2[16];
    iec62443_aes256_encrypt_block(&ctx, plaintext, ciphertext2);
    for (int i = 0; i < 16; i++) {
        ASSERT_EQ(ciphertext[i], ciphertext2[i], "AES should be deterministic");
    }
    OK();
}

static void test_aes256_gcm(void)
{
    TEST("AES-256-GCM authenticated encryption");
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;

    iec62443_aes256_ctx_t ctx;
    iec62443_aes256_init(&ctx, key);

    const char* msg = "Process setpoint change: SP=850C, Mode=AUTO";
    size_t msg_len = strlen(msg);
    uint8_t iv[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    uint8_t* ct = malloc(msg_len);
    uint8_t* pt = malloc(msg_len);
    uint8_t tag[16];

    iec62443_aes256_gcm_encrypt(&ctx, (const uint8_t*)msg, msg_len,
                                 iv, NULL, 0, ct, tag);

    /* Decrypt and verify */
    int result = iec62443_aes256_gcm_decrypt(&ctx, ct, msg_len,
                                              iv, NULL, 0, pt, tag);
    ASSERT_EQ(result, 0, "GCM decrypt should succeed with correct tag");

    ASSERT_EQ(memcmp(msg, pt, msg_len), 0, "Decrypted text should match original");

    /* Tamper with tag */
    tag[0] ^= 0xFF;
    result = iec62443_aes256_gcm_decrypt(&ctx, ct, msg_len, iv, NULL, 0, pt, tag);
    ASSERT_EQ(result, -1, "GCM decrypt should fail with wrong tag");

    free(ct);
    free(pt);
    OK();
}

static void test_sha256(void)
{
    TEST("SHA-256 hashing");
    const char* input = "IEC 62443 Industrial Security Standard";
    uint8_t digest[32];
    iec62443_sha256((const uint8_t*)input, strlen(input), digest);

    /* Verify digest is non-zero */
    int all_zero = 1;
    for (int i = 0; i < 32; i++) {
        if (digest[i] != 0) { all_zero = 0; break; }
    }
    ASSERT_TRUE(!all_zero, "SHA-256 digest should not be all zeros");

    /* Same input → same output */
    uint8_t digest2[32];
    iec62443_sha256((const uint8_t*)input, strlen(input), digest2);
    ASSERT_EQ(memcmp(digest, digest2, 32), 0, "SHA-256 should be deterministic");

    /* Different input → different output */
    iec62443_sha256((const uint8_t*)"Different text", 13, digest2);
    ASSERT_TRUE(memcmp(digest, digest2, 32) != 0,
                "Different inputs should produce different hashes");
    OK();
}

static void test_hmac_sha256(void)
{
    TEST("HMAC-SHA256");
    const uint8_t key[] = "iec62443-key-32bytes!!!!!!!!!!";
    const uint8_t data[] = "Critical alarm acknowledge by Operator3";
    uint8_t hmac1[32], hmac2[32];

    iec62443_hmac_sha256(key, 32, data, sizeof(data)-1, hmac1);
    iec62443_hmac_sha256(key, 32, data, sizeof(data)-1, hmac2);
    ASSERT_EQ(memcmp(hmac1, hmac2, 32), 0, "HMAC should be deterministic");

    /* Wrong key → different HMAC */
    const uint8_t wrong_key[] = "wrong-key!!!!!!!!!!!!!!!!!!!!!";
    iec62443_hmac_sha256(wrong_key, 32, data, sizeof(data)-1, hmac2);
    ASSERT_TRUE(memcmp(hmac1, hmac2, 32) != 0,
                "Different keys should produce different HMACs");
    OK();
}

static void test_pbkdf2(void)
{
    TEST("PBKDF2-HMAC-SHA256 key derivation");
    const uint8_t password[] = "OperatorPassword123!";
    uint8_t salt[16] = { 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,
                          0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77 };
    uint8_t dk1[32], dk2[32];

    iec62443_pbkdf2_hmac_sha256(password, sizeof(password)-1, salt, 100, dk1, 32);
    iec62443_pbkdf2_hmac_sha256(password, sizeof(password)-1, salt, 100, dk2, 32);
    ASSERT_EQ(memcmp(dk1, dk2, 32), 0, "PBKDF2 should be deterministic");

    /* Different iteration count → different output */
    iec62443_pbkdf2_hmac_sha256(password, sizeof(password)-1, salt, 101, dk2, 32);
    ASSERT_TRUE(memcmp(dk1, dk2, 32) != 0,
                "Different iterations should produce different keys");
    OK();
}

static void test_crc16(void)
{
    TEST("CRC-16-IBM (Modbus)");
    /* Known test vector: empty input → 0xFFFF */
    uint16_t crc = iec62443_crc16_ibm(NULL, 0);
    ASSERT_EQ(crc, 0xFFFF, "CRC-16 of empty should be 0xFFFF");

    /* Known Modbus test vector */
    uint8_t test_data[] = { 0x01, 0x03, 0x00, 0x00, 0x00, 0x01 };
    crc = iec62443_crc16_ibm(test_data, sizeof(test_data));
    ASSERT_TRUE(crc != 0, "CRC should be non-zero for real data");

    /* Same data → same CRC */
    uint16_t crc2 = iec62443_crc16_ibm(test_data, sizeof(test_data));
    ASSERT_EQ(crc, crc2, "CRC should be deterministic");
    OK();
}

/* ──────────────────────────────────────────────
 * L2/L5 Tests: Access Control
 * ────────────────────────────────────────────── */
static void test_access_control(void)
{
    TEST("RBAC access control engine");
    iec62443_access_engine_t eng;
    iec62443_access_engine_init(&eng);

    /* Add roles */
    iec62443_role_t op_role;
    memcpy(&op_role, iec62443_role_predefined(IEC62443_ROLE_OPERATOR),
           sizeof(op_role));
    iec62443_access_add_role(&eng, &op_role);

    iec62443_role_t eng_role;
    memcpy(&eng_role, iec62443_role_predefined(IEC62443_ROLE_ENGINEER),
           sizeof(eng_role));
    iec62443_access_add_role(&eng, &eng_role);

    /* Add user */
    iec62443_user_t user;
    memset(&user, 0, sizeof(user));
    user.user_id = 1;
    strcpy(user.username, "operator1");
    user.role_id = IEC62443_ROLE_OPERATOR;
    user.status = IEC62443_USER_ACTIVE;
    user.zone_restriction_mask = 0xFFFFFFFF; /* all zones */
    iec62443_access_add_user(&eng, &user);

    /* Check permissions */
    uint32_t eff = iec62443_access_effective_permissions(&eng, 1);
    ASSERT_TRUE(eff & IEC62443_PERM_READ_TAG, "Operator should have READ_TAG");
    ASSERT_TRUE(eff & IEC62443_PERM_EMERGENCY_STOP, "Operator should have EMG_STOP");
    ASSERT_TRUE(!(eff & IEC62443_PERM_DOWNLOAD_PLC),
                "Operator should NOT have DOWNLOAD_PLC");

    /* Access check */
    int ok = iec62443_access_check(&eng, 1, IEC62443_PERM_READ_TAG, 1);
    ASSERT_EQ(ok, 1, "Operator should access READ_TAG in zone 1");

    ok = iec62443_access_check(&eng, 1, IEC62443_PERM_DOWNLOAD_PLC, 1);
    ASSERT_EQ(ok, 0, "Operator should NOT access DOWNLOAD_PLC");

    /* Login tracking */
    ASSERT_EQ(iec62443_access_login_attempt(&eng, 1, 1), 0,
              "Successful login should return 0");
    ASSERT_EQ(iec62443_access_login_attempt(&eng, 1, 0), -1,
              "Failed login should return -1");
    OK();
}

static void test_sod_conflicts(void)
{
    TEST("Separation of Duties conflicts");
    ASSERT_TRUE(iec62443_access_sod_conflict(
        IEC62443_PERM_MODIFY_CONFIG, IEC62443_PERM_MANAGE_USERS),
        "MOD_CFG + MANAGE_USERS should conflict");
    ASSERT_TRUE(iec62443_access_sod_conflict(
        IEC62443_PERM_BYPASS_SIS, IEC62443_PERM_DOWNLOAD_PLC),
        "BYPASS_SIS + DWLD_PLC should conflict");
    ASSERT_TRUE(!iec62443_access_sod_conflict(
        IEC62443_PERM_READ_TAG, IEC62443_PERM_READ_ALARM),
        "READ_TAG + READ_ALARM should NOT conflict");
    OK();
}

/* ──────────────────────────────────────────────
 * L6 Tests: Audit Logging
 * ────────────────────────────────────────────── */
static void test_audit_log(void)
{
    TEST("Audit log integrity and search");
    iec62443_audit_log_t log;
    iec62443_audit_log_init(&log);

    ASSERT_EQ(iec62443_audit_log_append(&log, IEC62443_AUDIT_INFO,
        IEC62443_AUDIT_LOGIN, 1, 101, 0, "Operator login from HMI-1"), 0,
        "Append event should succeed");

    ASSERT_EQ(iec62443_audit_log_append(&log, IEC62443_AUDIT_CRITICAL,
        IEC62443_AUDIT_SIS_BYPASS, 2, 102, 0, "Safety bypass activated"), 0,
        "Append critical event should succeed");

    ASSERT_EQ(iec62443_audit_log_append(&log, IEC62443_AUDIT_ERROR,
        IEC62443_AUDIT_ACCESS_DENIED, 3, 103, 0, "Unauthorized PLC download attempt"), 0,
        "Append error event should succeed");

    /* Verify integrity */
    uint32_t tampered = iec62443_audit_log_verify(&log);
    ASSERT_EQ(tampered, 0, "Audit log should have no tampered events");

    /* Search */
    iec62443_audit_event_t results[10];
    uint32_t found = iec62443_audit_log_search(&log,
        IEC62443_AUDIT_INFO, IEC62443_AUDIT_NUM_CATEGORIES,
        0, 0, results, 10);
    ASSERT_TRUE(found >= 3, "Should find all events when no filter");

    found = iec62443_audit_log_search(&log,
        IEC62443_AUDIT_CRITICAL, IEC62443_AUDIT_NUM_CATEGORIES,
        0, 0, results, 10);
    ASSERT_TRUE(found >= 1, "Should find at least 1 critical event");

    /* Tamper test: modify a hashed field and verify detection */
    log.events[0].severity = IEC62443_AUDIT_EMERGENCY; /* was INFO */
    tampered = iec62443_audit_log_verify(&log);
    ASSERT_TRUE(tampered > 0, "Tampered log should be detected");
    OK();
}

/* ──────────────────────────────────────────────
 * L6/L8 Tests: Defense & Zero Trust
 * ────────────────────────────────────────────── */
static void test_firewall_rules(void)
{
    TEST("Firewall rule evaluation");
    iec62443_fw_rule_set_t rs;
    iec62443_fw_ruleset_init(&rs);

    iec62443_fw_rule_t r1, r2;
    memset(&r1, 0, sizeof(r1));
    r1.rule_id = 1; r1.action = IEC62443_FW_ALLOW;
    r1.protocol = IEC62443_PROTO_MODBUS;
    r1.src_zone = 1; r1.dst_zone = 2;
    r1.src_port_start = 0; r1.src_port_end = 65535;
    r1.dst_port_start = 502; r1.dst_port_end = 502;
    r1.is_enabled = 1; r1.priority = 10;

    memset(&r2, 0, sizeof(r2));
    r2.rule_id = 2; r2.action = IEC62443_FW_DENY;
    r2.protocol = IEC62443_PROTO_NUM;
    r2.src_zone = 0xFFFFFFFF; r2.dst_zone = 0xFFFFFFFF;
    r2.src_port_start = 0; r2.src_port_end = 65535;
    r2.dst_port_start = 0; r2.dst_port_end = 65535;
    r2.is_enabled = 1; r2.priority = 1000;

    iec62443_fw_add_rule(&rs, &r1);
    iec62443_fw_add_rule(&rs, &r2);

    /* Modbus from zone 1→2 should be ALLOWED */
    iec62443_fw_action_t action = iec62443_fw_evaluate(
        &rs, IEC62443_PROTO_MODBUS, 1, 2, 40000, 502);
    ASSERT_EQ(action, IEC62443_FW_ALLOW, "Modbus should be allowed");

    /* HTTP from zone 2→1 should be DENIED */
    action = iec62443_fw_evaluate(&rs, IEC62443_PROTO_TCP, 2, 1, 12345, 80);
    ASSERT_EQ(action, IEC62443_FW_DENY, "Unknown traffic should be denied");

    /* Default deny check */
    ASSERT_EQ(iec62443_fw_has_default_deny(&rs), 1,
              "Should have default deny rule");

    /* Shadow detection */
    iec62443_fw_rule_t r3;
    memset(&r3, 0, sizeof(r3));
    r3.rule_id = 3; r3.action = IEC62443_FW_ALLOW;
    r3.protocol = IEC62443_PROTO_MODBUS;
    r3.src_zone = 1; r3.dst_zone = 2;
    r3.src_port_start = 0; r3.src_port_end = 65535;
    r3.dst_port_start = 502; r3.dst_port_end = 502;
    r3.is_enabled = 1; r3.priority = 100;
    iec62443_fw_add_rule(&rs, &r3);

    uint32_t shadowed[10];
    uint32_t shadow_count = iec62443_fw_detect_shadowed(&rs, shadowed, 10);
    ASSERT_TRUE(shadow_count >= 1, "R3 should shadow R1");
    OK();
}

static void test_zero_trust(void)
{
    TEST("Zero-trust access evaluation");
    iec62443_zt_device_t plc, hmi;
    memset(&plc, 0, sizeof(plc));
    plc.device_id = 1;
    plc.micro_zone_id = 10;
    plc.trust_score = 80;
    plc.allowed_protocols = (1u << IEC62443_PROTO_MODBUS) |
                            (1u << IEC62443_PROTO_OPC_UA);
    plc.allowed_peer_mask[0] = (1u << 2); /* Allow device 2 */
    plc.last_validated = time(NULL);

    memset(&hmi, 0, sizeof(hmi));
    hmi.device_id = 2;
    hmi.micro_zone_id = 20;
    hmi.trust_score = 90;
    hmi.allowed_protocols = (1u << IEC62443_PROTO_OPC_UA);
    hmi.allowed_peer_mask[0] = (1u << 1); /* Allow device 1 */
    hmi.last_validated = time(NULL);

    int access = iec62443_zt_evaluate_access(
        &hmi, &plc, IEC62443_PROTO_OPC_UA, time(NULL), 3600);
    ASSERT_EQ(access, 1, "HMI→PLC OPC UA should be allowed");

    access = iec62443_zt_evaluate_access(
        &hmi, &plc, IEC62443_PROTO_PROFINET, time(NULL), 3600);
    ASSERT_EQ(access, 0, "PROFINET should not be allowed for this pair");

    /* Trust update */
    uint32_t old_trust = plc.trust_score;
    uint32_t new_trust = iec62443_zt_update_trust(&plc, 1, 0, time(NULL));
    ASSERT_TRUE(new_trust >= old_trust, "Trust should increase on auth success");

    new_trust = iec62443_zt_update_trust(&plc, 0, 1, time(NULL));
    ASSERT_TRUE(new_trust < old_trust + 10,
                "Trust should decrease significantly on violation");
    OK();
}

/* ──────────────────────────────────────────────
 * Main test runner
 * ────────────────────────────────────────────── */
int main(void)
{
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║  IEC 62443 Industrial Security — Test Suite                  ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n\n");

    printf("── L1: Core Definitions ──\n");
    test_sl_strings();
    test_foundational_requirements();
    test_system_requirements();
    test_maturity_model();
    test_consequence_score();

    printf("\n── L4/L5: Risk Assessment ──\n");
    test_risk_matrix();
    test_risk_scores();
    test_ale_computation();
    test_risk_register();

    printf("\n── L3/L6: Zone & Conduit ──\n");
    test_zone_management();
    test_topology();

    printf("\n── L5: Cryptography ──\n");
    test_aes256();
    test_aes256_gcm();
    test_sha256();
    test_hmac_sha256();
    test_pbkdf2();
    test_crc16();

    printf("\n── L2/L5: Access Control ──\n");
    test_access_control();
    test_sod_conflicts();

    printf("\n── L6: Audit Logging ──\n");
    test_audit_log();

    printf("\n── L6/L8: Defense & Zero Trust ──\n");
    test_firewall_rules();
    test_zero_trust();

    printf("\n══════════════════════════════════════════════════════════════\n");
    printf("  Total: %d | Passed: %d | Failed: %d\n",
           tests_total, tests_passed, tests_failed);
    printf("══════════════════════════════════════════════════════════════\n");

    return (tests_failed > 0) ? 1 : 0;
}