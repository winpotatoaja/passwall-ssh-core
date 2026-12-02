#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *env_or_default(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    return (value != NULL && value[0] != '\0') ? value : fallback;
}

static int read_u64_env(const char *name, uint64_t fallback, uint64_t *out)
{
    const char *value = getenv(name);
    char *end = NULL;
    unsigned long long parsed;
    if (out == NULL) return -1;
    if (value == NULL || value[0] == '\0') {
        *out = fallback;
        return 0;
    }
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0') return -1;
    *out = (uint64_t)parsed;
    return 0;
}

int main(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[512];

    memset(&config, 0, sizeof(config));
    config.transport.server_host = env_or_default("HC_UDP_SERVER", "");
    config.transport.port_spec = env_or_default("HC_UDP_PORTS", "1-65535");
    config.transport.server_name = env_or_default("HC_UDP_SNI", "");
    config.transport.allow_insecure =
        (strcmp(env_or_default("HC_UDP_ALLOW_INSECURE", "false"), "true") == 0);
    config.transport.timeout_ms = 10000;
    config.username = env_or_default("HC_UDP_USERNAME", "");
    config.password = env_or_default("HC_UDP_PASSWORD", "");

    if (read_u64_env("HC_UDP_SEND_BPS", 10000000u, &config.send_bps) != 0 ||
        read_u64_env("HC_UDP_RECV_BPS", 10000000u, &config.recv_bps) != 0) {
        fprintf(stderr, "FAIL: HC_UDP_SEND_BPS and HC_UDP_RECV_BPS must be unsigned integers\n");
        return 2;
    }

    if (udpc_hysteria_connect(&config, &client, &result,
                              error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        return 1;
    }

    printf("PASS: Hysteria ClientHello accepted and UDP association opened; "
           "session_id=%u server_send_bps=%llu server_recv_bps=%llu "
           "tx_packets=%llu rx_packets=%llu elapsed_ms=%u\n",
           result.session_id,
           (unsigned long long)result.server_send_bps,
           (unsigned long long)result.server_recv_bps,
           (unsigned long long)result.tx_packets,
           (unsigned long long)result.rx_packets,
           result.elapsed_ms);

    udpc_hysteria_close(client);
    return 0;
}
