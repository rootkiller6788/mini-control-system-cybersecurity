/**
 * vpn_tunnel.h — VPN Tunnel Engine for Industrial Remote Access
 *
 * Implements IPsec-like VPN tunnel with simplified IKEv2 handshake,
 * AES-256-GCM encryption, HMAC-SHA256 authentication, and
 * tunnel lifecycle management for OT environments.
 *
 * Reference: RFC 7296 (IKEv2), RFC 4106 (AES-GCM for IPsec ESP)
 * Course: CMU 24-677, Georgia Tech ECE 6550
 * Knowledge Level: L5 (Algorithms) + L2 (Core Concepts)
 */

#ifndef VPN_TUNNEL_H
#define VPN_TUNNEL_H

#include <stdint.h>
#include <stddef.h>

/* Cryptographic Constants */
#define AES256_KEY_SIZE    32
#define AES_BLOCK_SIZE     16
#define GCM_IV_SIZE        12
#define GCM_TAG_SIZE       16
#define HMAC_SHA256_SIZE   32
#define DH_MODP2048_SIZE  256

typedef enum {
    TUNNEL_IPSEC_ESP = 0,
    TUNNEL_WIREGUARD = 1,
    TUNNEL_OPENVPN    = 2,
    TUNNEL_L2TP       = 3,
    TUNNEL_TLS_VPN    = 4
} tunnel_protocol_t;

typedef enum {
    TUNNEL_CLOSED        = 0,
    TUNNEL_IKE_INIT      = 1,
    TUNNEL_IKE_AUTH      = 2,
    TUNNEL_ESTABLISHED   = 3,
    TUNNEL_REKEYING      = 4,
    TUNNEL_DYING         = 5,
    TUNNEL_ERROR         = 6
} tunnel_state_t;

typedef struct {
    uint8_t private_key[DH_MODP2048_SIZE];
    uint8_t public_key[DH_MODP2048_SIZE];
    uint8_t modulus[DH_MODP2048_SIZE];
    uint8_t generator;
} dh_params_t;

typedef struct {
    uint8_t  encryption_key[AES256_KEY_SIZE];
    uint8_t  integrity_key[HMAC_SHA256_SIZE];
    uint64_t spi_in;
    uint64_t spi_out;
    uint32_t seq_num_in;
    uint32_t seq_num_out;
    uint64_t lifetime_bytes;
    uint64_t lifetime_seconds;
    uint64_t bytes_processed;
    uint64_t established_at;
} security_association_t;

typedef struct {
    uint32_t ip_address;
    uint16_t port;
    char     identifier[64];
    uint8_t  certificate_hash[32];
} tunnel_endpoint_t;

#define MAX_TUNNEL_NAME 64

typedef struct {
    char                   name[MAX_TUNNEL_NAME];
    tunnel_protocol_t      protocol;
    tunnel_state_t         state;
    tunnel_endpoint_t      local;
    tunnel_endpoint_t      remote;
    security_association_t sa;
    dh_params_t            dh;
    uint64_t               tunnel_id;
    uint64_t               bytes_sent;
    uint64_t               bytes_recv;
    uint32_t               mtu;
    uint32_t               keepalive_interval_sec;
    uint8_t                pfs_enabled;
    uint8_t                compression_enabled;
    uint8_t                replay_protection;
} vpn_tunnel_t;

void vpn_dh_generate_keypair(dh_params_t *dh);
void vpn_dh_compute_shared(const dh_params_t *my_dh,
                           const uint8_t peer_public[DH_MODP2048_SIZE],
                           uint8_t shared_secret[DH_MODP2048_SIZE]);
void vpn_derive_keys(const uint8_t shared_secret[DH_MODP2048_SIZE],
                     const uint8_t nonce_i[16],
                     const uint8_t nonce_r[16],
                     uint8_t enc_key[AES256_KEY_SIZE],
                     uint8_t int_key[HMAC_SHA256_SIZE]);
void vpn_aes256_gcm_encrypt(const uint8_t key[AES256_KEY_SIZE],
                            const uint8_t iv[GCM_IV_SIZE],
                            const uint8_t *plaintext, size_t pt_len,
                            const uint8_t *aad, size_t aad_len,
                            uint8_t *ciphertext,
                            uint8_t tag[GCM_TAG_SIZE]);
int vpn_aes256_gcm_decrypt(const uint8_t key[AES256_KEY_SIZE],
                           const uint8_t iv[GCM_IV_SIZE],
                           const uint8_t *ciphertext, size_t ct_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t tag[GCM_TAG_SIZE],
                           uint8_t *plaintext);
void vpn_hmac_sha256(const uint8_t key[HMAC_SHA256_SIZE],
                     const uint8_t *message, size_t msg_len,
                     uint8_t mac[HMAC_SHA256_SIZE]);
void vpn_tunnel_init(vpn_tunnel_t *tunnel, const char *name,
                     tunnel_protocol_t protocol);
int vpn_tunnel_connect(vpn_tunnel_t *tunnel,
                       const tunnel_endpoint_t *local,
                       const tunnel_endpoint_t *remote);
void vpn_tunnel_disconnect(vpn_tunnel_t *tunnel);
int vpn_tunnel_rekey(vpn_tunnel_t *tunnel);
int vpn_tunnel_encapsulate(vpn_tunnel_t *tunnel,
                           const uint8_t *inner_packet, size_t inner_len,
                           uint8_t *outer_packet, size_t outer_capacity);
int vpn_tunnel_decapsulate(vpn_tunnel_t *tunnel,
                           const uint8_t *outer_packet, size_t outer_len,
                           uint8_t *inner_packet, size_t inner_capacity);
int vpn_tunnel_check_health(const vpn_tunnel_t *tunnel, uint64_t now_sec);
void vpn_tunnel_stats(const vpn_tunnel_t *tunnel,
                      uint64_t *bytes_sent, uint64_t *bytes_recv,
                      uint64_t *uptime_sec, uint32_t *packet_loss_pct);

#endif /* VPN_TUNNEL_H */