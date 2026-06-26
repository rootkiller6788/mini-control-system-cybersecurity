#include "vpn_tunnel.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    printf("=== Example 2: VPN Remote Access Tunnel ===\n\n");
    vpn_tunnel_t vpn;
    vpn_tunnel_init(&vpn, "Remote-Engineer-001", TUNNEL_IPSEC_ESP);
    tunnel_endpoint_t local, remote;
    memset(&local, 0, sizeof(local)); memset(&remote, 0, sizeof(remote));
    local.ip_address = 0xAC100A01u; local.port = 4500;
    remote.ip_address = 0x0A64C801u; remote.port = 4500;
    if (vpn_tunnel_connect(&vpn, &local, &remote) == 0) {
        printf("Tunnel ESTABLISHED: %s\n", vpn.name);
        printf("SPI: in=0x%llx out=0x%llx\n",
               (unsigned long long)vpn.sa.spi_in, (unsigned long long)vpn.sa.spi_out);
        uint8_t data[] = "SCADA setpoint change: SP=95.5";
        uint8_t encrypted[512], decrypted[512];
        int elen = vpn_tunnel_encapsulate(&vpn, data, sizeof(data), encrypted, sizeof(encrypted));
        printf("Encrypted packet: %d bytes\n", elen);
        int dlen = vpn_tunnel_decapsulate(&vpn, encrypted, elen, decrypted, sizeof(decrypted));
        printf("Decrypted: %d bytes -> '%.*s'\n", dlen, dlen, decrypted);
        vpn_tunnel_disconnect(&vpn);
        printf("Tunnel CLOSED.\n");
    }
    printf("\n=== VPN Example Complete ===\n");
    return 0;
}