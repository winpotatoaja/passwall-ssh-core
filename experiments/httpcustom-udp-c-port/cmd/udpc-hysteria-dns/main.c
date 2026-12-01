#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rand.h>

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

#define DNS_QUERY_SIZE 1177u

static void write_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

#define DNS_MEDIUM_QUERY_SIZE 529u


static int random_dns_id(uint16_t *id)
{
    uint8_t bytes[2];
    if (id == NULL || RAND_bytes(bytes, sizeof(bytes)) != 1)
        return -1;
    *id = (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
    return 0;
}

static void write_dns_query_sized(uint8_t *query, size_t query_size, uint16_t id)
{
    static const uint8_t base_query[29] = {
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    size_t padding_len = query_size - 44u;

    memset(query, 0, query_size);
    memcpy(query, base_query, sizeof(base_query));
    write_be16(query, id);

    query[29] = 0;
    query[30] = 0; query[31] = 41;
    query[32] = 0x10; query[33] = 0;
    memset(query + 34, 0, 4);
    write_be16(query + 38, (uint16_t)(4u + padding_len));
    query[40] = 0; query[41] = 12;
    write_be16(query + 42, (uint16_t)padding_len);
}

static int write_dns_query(uint8_t *query, size_t query_size)
{
    uint16_t id;
    if (random_dns_id(&id) != 0)
        return -1;
    write_dns_query_sized(query, query_size, id);
    return 0;
}
static int write_small_dns_query(uint8_t query[29])
{
    static const uint8_t packet[29] = {
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    uint16_t id;
    memcpy(query, packet, sizeof(packet));
    if (random_dns_id(&id) != 0) return -1;
    write_be16(query, id);
    return 0;
}

int main(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result connect_result;
    struct udpc_udp_datagram response;
    struct udpc_hysteria_transport_stats stats_before, stats_after;
    uint8_t query[DNS_QUERY_SIZE];
    uint8_t medium_query[DNS_MEDIUM_QUERY_SIZE];
    uint8_t small_query[29];
    size_t frames_queued = 0;
    char error[512];
    int success = 0;

    memset(&config, 0, sizeof(config));
    memset(&response, 0, sizeof(response));
    config.transport.server_host = env_or_default("HC_UDP_SERVER", "");
    config.transport.port_spec = env_or_default("HC_UDP_PORTS", "1-65535");
    config.transport.server_name = env_or_default("HC_UDP_SNI", "");
    config.transport.allow_insecure =
        strcmp(env_or_default("HC_UDP_ALLOW_INSECURE", "false"), "true") == 0;
    config.transport.timeout_ms = 10000;
    config.username = env_or_default("HC_UDP_USERNAME", "");
    config.password = env_or_default("HC_UDP_PASSWORD", "");

    if (read_u64_env("HC_UDP_SEND_BPS", 10000000u, &config.send_bps) != 0 ||
        read_u64_env("HC_UDP_RECV_BPS", 10000000u, &config.recv_bps) != 0) {
        fprintf(stderr, "FAIL: HC_UDP_SEND_BPS and HC_UDP_RECV_BPS must be unsigned integers\n");
        return 2;
    }
    if (udpc_hysteria_connect(&config, &client, &connect_result,
                              error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        return 1;
    }

    /* Establish a regular DNS flow first, as the proven Go probe does. */
    if (write_small_dns_query(small_query) != 0) {
        fprintf(stderr, "FAIL: generate small DNS transaction ID\n");
        goto done;
    }
    if (udpc_hysteria_send_udp(client, "8.8.8.8", 53, small_query, sizeof(small_query),
                               &frames_queued, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: small DNS warm-up send: %s\n", error);
        goto done;
    }
    if (udpc_hysteria_receive_udp(client, 8000, &response,
                                  error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: small DNS warm-up receive: %s\n", error);
        goto done;
    }
    if (response.host_len != sizeof("8.8.8.8") - 1u ||
        memcmp(response.host, "8.8.8.8", response.host_len) != 0 ||
        response.port != 53 || response.data_len < 12 ||
        response.data[0] != small_query[0] || response.data[1] != small_query[1] ||
        (response.data[2] & 0x80u) == 0 || (response.data[3] & 0x0fu) != 0) {
        fprintf(stderr, "FAIL: small DNS warm-up response validation failed\n");
        goto done;
    }
    printf("PASS: Hysteria UDP small DNS warm-up; response_bytes=%zu rcode=0\n",
           response.data_len);
    udpc_udp_datagram_free(&response);

    /*
     * 529 DNS bytes + 21-byte Hysteria header = exactly 550 bytes.
     * This stays inside one QUIC DATAGRAM, isolating large-frame transport
     * from the Hysteria fragmentation/reassembly path.
     */
    if (write_dns_query(medium_query, sizeof(medium_query)) != 0) {
        fprintf(stderr, "FAIL: generate medium DNS transaction ID\n");
        goto done;
    }
    frames_queued = 0;
    udpc_hysteria_get_transport_stats(client, &stats_before);
    if (udpc_hysteria_send_udp(client, "8.8.8.8", 53, medium_query, sizeof(medium_query),
                               &frames_queued, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: medium single-frame DNS send: %s\n", error);
        goto done;
    }
    udpc_hysteria_get_transport_stats(client, &stats_after);
    printf("INFO: medium DNS bytes=%zu frames=%zu tx_packet_delta=%llu "
           "quic_packet=%zu xplus_packet=%zu\n",
           sizeof(medium_query), frames_queued,
           (unsigned long long)(stats_after.tx_packets - stats_before.tx_packets),
           stats_after.last_quic_packet_len, stats_after.last_xplus_packet_len);
    if (frames_queued != 1u) {
        fprintf(stderr, "FAIL: medium DNS query expected exactly one Hysteria frame (frames=%zu)\n", frames_queued);
        goto done;
    }
    if (udpc_hysteria_receive_udp(client, 8000, &response,
                                  error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: medium single-frame DNS receive: %s\n", error);
        goto done;
    }
    if (response.host_len != sizeof("8.8.8.8") - 1u ||
        memcmp(response.host, "8.8.8.8", response.host_len) != 0 ||
        response.port != 53 || response.data_len < 12 ||
        response.data[0] != medium_query[0] || response.data[1] != medium_query[1] ||
        (response.data[2] & 0x80u) == 0 || (response.data[3] & 0x0fu) != 0) {
        fprintf(stderr, "FAIL: medium single-frame DNS response validation failed\n");
        goto done;
    }
    printf("PASS: Hysteria UDP single-frame 550-byte DATAGRAM; response_bytes=%zu rcode=0\n",
           response.data_len);
    udpc_udp_datagram_free(&response);

    frames_queued = 0;
    udpc_hysteria_get_transport_stats(client, &stats_before);
    if (write_dns_query(query, sizeof(query)) != 0) {
        fprintf(stderr, "FAIL: generate padded DNS transaction ID\n");
        goto done;
    }
    if (udpc_hysteria_send_udp(client, "8.8.8.8", 53, query, sizeof(query),
                               &frames_queued, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: fragmented DNS send: %s\n", error);
        goto done;
    }
    udpc_hysteria_get_transport_stats(client, &stats_after);
    printf("INFO: padded DNS query bytes=%zu frames=%zu accepted_delta=%llu "
           "tx_packet_delta=%llu last_wire=%zu last_quic=%zu last_xplus=%zu\n",
           sizeof(query), frames_queued,
           (unsigned long long)(stats_after.datagrams_accepted - stats_before.datagrams_accepted),
           (unsigned long long)(stats_after.tx_packets - stats_before.tx_packets),
           stats_after.last_datagram_wire_len, stats_after.last_quic_packet_len,
           stats_after.last_xplus_packet_len);
    if (frames_queued < 2u) {
        fprintf(stderr, "FAIL: 1177-byte DNS query did not fragment (frames=%zu)\n", frames_queued);
        goto done;
    }
    if (udpc_hysteria_receive_udp(client, 8000, &response,
                                  error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: Hysteria UDP receive: %s\n", error);
        goto done;
    }

    if (response.host_len != sizeof("8.8.8.8") - 1u ||
        memcmp(response.host, "8.8.8.8", response.host_len) != 0 ||
        response.port != 53 || response.data_len < 12 ||
        response.data[0] != query[0] || response.data[1] != query[1] ||
        (response.data[2] & 0x80u) == 0 || (response.data[3] & 0x0fu) != 0) {
        fprintf(stderr, "FAIL: DNS response did not match query ID/target/QR/RCODE checks\n");
        goto done;
    }

    printf("PASS: Hysteria fragmented UDP DATAGRAM DNS round-trip; session_id=%u "
           "target=8.8.8.8:53 query_bytes=%zu frames=%zu response_bytes=%zu rcode=0 "
           "connect_ms=%u\n",
           connect_result.session_id, sizeof(query), frames_queued, response.data_len,
           connect_result.elapsed_ms);
    success = 1;

done:
    udpc_udp_datagram_free(&response);
    udpc_hysteria_close(client);
    return success ? 0 : 1;
}
