#include "vpn_tunnel.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    vpn_tunnel_t tunnel; vpn_tunnel_init(&tunnel, "test", TUNNEL_IPSEC_ESP);
    assert(tunnel.state == TUNNEL_CLOSED);
    tunnel_endpoint_t local, remote; memset(&local, 0, sizeof(local)); memset(&remote, 0, sizeof(remote));
    local.ip_address = 0xC0100A01u; local.port = 4500;
    remote.ip_address = 0x0A000001u; remote.port = 4500;
    assert(vpn_tunnel_connect(&tunnel, &local, &remote) == 0);
    assert(tunnel.state == TUNNEL_ESTABLISHED);
    uint8_t pt[] = "Hello ICS"; uint8_t outer[256], inner[256];
    int el = vpn_tunnel_encapsulate(&tunnel, pt, sizeof(pt), outer, sizeof(outer));
    assert(el > 0);
    int dl = vpn_tunnel_decapsulate(&tunnel, outer, el, inner, sizeof(inner));
    assert(dl == (int)sizeof(pt));
    assert(memcmp(pt, inner, sizeof(pt)) == 0);
    vpn_tunnel_disconnect(&tunnel);
    assert(tunnel.state == TUNNEL_CLOSED);
    dh_params_t dh; vpn_dh_generate_keypair(&dh);
    uint8_t shared[DH_MODP2048_SIZE]; vpn_dh_compute_shared(&dh, dh.public_key, shared);
    uint8_t ek[32], ik[32], ni[16], nr[16];
    memset(ni, 1, 16); memset(nr, 2, 16);
    vpn_derive_keys(shared, ni, nr, ek, ik);
    uint8_t mac[32]; vpn_hmac_sha256(ik, (const uint8_t*)"test", 4, mac);
    printf("All vpn_tunnel tests PASSED\n");
    return 0;
}