#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *env_or_default(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    return value != NULL && value[0] != '\0' ? value : fallback;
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
    static const char request[] =
        "HEAD / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "User-Agent: udpc-c-port-stage6\r\n"
        "Connection: close\r\n\r\n";
    const char *host = env_or_default("HC_UDP_TCP_HOST", "example.com");
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_tcp_stream *stream = NULL;
    struct udpc_hysteria_result connect_result;
    uint8_t response[4096];
    size_t total = 0;
    char error[512];
    int eof = 0;
    char *line_end = NULL;
    int success = 0;

    memset(&config, 0, sizeof(config));
    config.transport.server_host = env_or_default("HC_UDP_SERVER", "");
    config.transport.port_spec = env_or_default("HC_UDP_PORTS", "1-65535");
    config.transport.server_name = env_or_default("HC_UDP_SNI", "");
    config.transport.allow_insecure =
        strcmp(env_or_default("HC_UDP_ALLOW_INSECURE", "false"), "true") == 0;
    config.transport.timeout_ms = 10000u;
    config.username = env_or_default("HC_UDP_USERNAME", "");
    config.password = env_or_default("HC_UDP_PASSWORD", "");

    if (read_u64_env("HC_UDP_SEND_BPS", 10000000u, &config.send_bps) != 0 ||
        read_u64_env("HC_UDP_RECV_BPS", 10000000u, &config.recv_bps) != 0) {
        fprintf(stderr, "FAIL: HC_UDP_SEND_BPS and HC_UDP_RECV_BPS must be unsigned integers\n");
        return 2;
    }
    if (config.transport.server_host[0] == '\0' ||
        config.username[0] == '\0' || config.password[0] == '\0') {
        fprintf(stderr, "FAIL: HC_UDP_SERVER, HC_UDP_USERNAME, and HC_UDP_PASSWORD are required\n");
        return 2;
    }
    if (host[0] == '\0') {
        fprintf(stderr, "FAIL: HC_UDP_TCP_HOST is empty\n");
        return 2;
    }

    if (udpc_hysteria_connect(&config, &client, &connect_result,
                              error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: Hysteria TCP probe connect: %s\n", error);
        goto done;
    }
    if (udpc_hysteria_tcp_open(client, host, 80u, &stream,
                               error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: open Hysteria TCP stream to %s:80: %s\n", host, error);
        goto done;
    }
    if (udpc_hysteria_tcp_write(stream, (const uint8_t *)request,
                                sizeof(request) - 1u, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: write HTTP request through Hysteria TCP stream: %s\n", error);
        goto done;
    }
    /*
     * Match the proven Go SOCKS5 TCP probe: Connection: close asks the origin
     * to finish its HTTP response, but do not send QUIC FIN before reading.
     * The UDP Custom TCP relay closes both directions when one direction ends.
     */
    while (line_end == NULL && !eof && total < sizeof(response) - 1u) {
        size_t received = 0;
        if (udpc_hysteria_tcp_read(stream, 10000u, response + total,
                sizeof(response) - 1u - total, &received, &eof,
                error, sizeof(error)) != 0) {
            fprintf(stderr, "FAIL: read HTTP response from Hysteria TCP stream: %s\n", error);
            goto done;
        }
        total += received;
        response[total] = '\0';
        line_end = strchr((char *)response, '\n');
    }
    response[total] = '\0';
    if (line_end == NULL || strncmp((const char *)response, "HTTP/1.", 7u) != 0) {
        fprintf(stderr, "FAIL: no valid HTTP status line through Hysteria TCP stream (bytes=%zu eof=%d)\n",
                total, eof);
        goto done;
    }

    printf("PASS: C Hysteria TCP stream; target=%s:80 status=%.*s response_bytes=%zu "
           "client_fin=not_sent (matches Go reference) session_id=%u\n",
           host, (int)(line_end - (char *)response), response,
           total, connect_result.session_id);
    success = 1;

done:
    udpc_hysteria_tcp_close(stream);
    udpc_hysteria_close(client);
    return success ? 0 : 1;
}
