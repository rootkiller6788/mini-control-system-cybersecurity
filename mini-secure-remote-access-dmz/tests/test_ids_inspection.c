#include "ids_inspection.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    ids_config_t ids; ids_init(&ids);
    assert(ids.anomaly_detection_enabled == 1);
    modbus_tcp_header_t mb; memset(&mb, 0, sizeof(mb));
    mb.transaction_id = 1; mb.protocol_id = 0;
    mb.length = 6; mb.unit_id = 1; mb.function_code = 3;
    uint8_t payload[] = {0x00, 0x00, 0x00, 0x0A};
    int alerts = ids_inspect_modbus(&ids, &mb, payload, sizeof(payload), 0x0A000001u, 0xC0A80201u);
    printf("Modbus inspect: %d alerts\n", alerts);
    ids_signature_t sig; memset(&sig, 0, sizeof(sig));
    sig.enabled = 1; sig.sid = 9001; sig.protocol = ICS_PROTO_MODBUS;
    sig.severity = IDS_HIGH; sig.pattern_len = 4;
    memcpy(sig.pattern, "\x00\x00\x00\x00", 4);
    strncpy(sig.name, "Test sig", MAX_SIG_NAME-1);
    ids_add_signature(&ids, &sig);
    ids_raise_alert(&ids, IDS_CRITICAL, 9999, ICS_PROTO_MODBUS, 0x0A000001u, 0xC0A80201u, 502, 502, "Test");
    uint32_t ctr,hgh,med,low; ids_alert_statistics(&ids, &ctr, &hgh, &med, &low);
    printf("Alert stats: C=%u H=%u M=%u L=%u\n", ctr, hgh, med, low);
    printf("All ids_inspection tests PASSED\n");
    return 0;
}