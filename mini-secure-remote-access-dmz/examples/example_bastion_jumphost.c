#include "bastion_session.h"
#include <stdio.h>
#include <time.h>
int main(void) {
    printf("=== Example 3: Bastion Host Jump Session ===\n\n");
    bastion_config_t cfg;
    bastion_init(&cfg, 0xAC100A05u, "bastion-01.dmz.local");
    cfg.require_approval = 0;
    uint32_t sid;
    int r = bastion_start_session(&cfg, "engineer1", SESSION_SSH,
                                   0xC0A80205u, 22, 0x0A000064u, &sid);
    if (r == 0) {
        printf("Session %u started for engineer1\n", sid);
        bastion_session_t info;
        if (bastion_find_session(&cfg, sid, &info) == 0) {
            printf("  State: %d, Target: %u.%u.%u.%u:%u\n",
                   info.state,
                   (info.target_ip >> 24) & 0xFF, (info.target_ip >> 16) & 0xFF,
                   (info.target_ip >> 8) & 0xFF, info.target_ip & 0xFF,
                   info.target_port);
        }
        bastion_record_keystroke(&cfg, sid, "ls -la /opt/plc/\n", 16);
        bastion_terminate_session(&cfg, sid, 1);
        printf("Session terminated.\n");
    }
    printf("Active sessions: %d\n", cfg.session_count);
    printf("\n=== Bastion Example Complete ===\n");
    return 0;
}