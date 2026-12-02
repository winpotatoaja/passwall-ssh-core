#include "udpc_quic_transport.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    struct udpc_quic_handshake_config config;
    struct udpc_quic_handshake_result result;
    char error[512];

    if (argc < 3 || argc > 5) {
        fprintf(stderr, "Usage: %s SERVER UDP_PORTS [SNI|-] [ALLOW_INSECURE(true|false)]\n", argv[0]);
        return 2;
    }

    memset(&config, 0, sizeof(config));
    config.server_host = argv[1];
    config.port_spec = argv[2];
    config.server_name = (argc >= 4 && strcmp(argv[3], "-") != 0) ? argv[3] : "";
    config.allow_insecure = (argc >= 5 && strcmp(argv[4], "true") == 0) ? 1 : 0;
    config.timeout_ms = 10000;

    if (udpc_quic_handshake_run(&config, &result, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        return 1;
    }

    printf("PASS: QUIC TLS handshake; server=%s tx=%llu rx=%llu quic_rx=%llu elapsed_ms=%u\n",
           config.server_host,
           (unsigned long long)result.tx_packets,
           (unsigned long long)result.rx_packets,
           (unsigned long long)result.rx_quic_packets,
           result.elapsed_ms);
    return 0;
}
