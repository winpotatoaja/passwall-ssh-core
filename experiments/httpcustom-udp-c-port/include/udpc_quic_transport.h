#ifndef UDPC_QUIC_TRANSPORT_H
#define UDPC_QUIC_TRANSPORT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
struct udpc_quic_handshake_config {
    const char *server_host;
    const char *port_spec;
    const char *server_name;
    int allow_insecure;
    unsigned int timeout_ms;
};
struct udpc_quic_handshake_result {
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t rx_quic_packets;
    unsigned int elapsed_ms;
};
int udpc_quic_handshake_run(const struct udpc_quic_handshake_config *config,
                            struct udpc_quic_handshake_result *result,
                            char *error, size_t error_cap);
#ifdef __cplusplus
}
#endif
#endif
