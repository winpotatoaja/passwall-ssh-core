#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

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

static void write_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static int random_dns_id(uint16_t *id)
{
    uint8_t bytes[2];
    if (id == NULL || RAND_bytes(bytes, sizeof(bytes)) != 1)
        return -1;
    *id = (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
    return 0;
}

static int build_dns_txt_query(uint8_t *query, size_t capacity,
                              size_t *query_len, uint16_t *query_id)
{
    static const uint8_t qname[] = {
        6, 'g', 'o', 'o', 'g', 'l', 'e',
        3, 'c', 'o', 'm', 0
    };
    const size_t total_len = 12u + sizeof(qname) + 4u + 11u;
    uint16_t id = 0x4d5a; /* deterministic ID for C/Go live-query comparison */

    if (query == NULL || query_len == NULL || query_id == NULL ||
        capacity < total_len) return -1;

    memset(query, 0, total_len);
    write_be16(query, id);
    write_be16(query + 2, 0x0100);       /* standard query, recursion desired */
    write_be16(query + 4, 1);            /* one question */
    write_be16(query + 10, 1);           /* one EDNS OPT record */
    memcpy(query + 12, qname, sizeof(qname));

    /* TXT IN question */
    write_be16(query + 12u + sizeof(qname), 16);
    write_be16(query + 14u + sizeof(qname), 1);

    /* EDNS OPT: advertise a 4096-byte UDP response size. */
    query[16u + sizeof(qname)] = 0;
    write_be16(query + 17u + sizeof(qname), 41);
    write_be16(query + 19u + sizeof(qname), 4096);
    /* TTL and RDLEN are already zero. */

    *query_len = total_len;
    *query_id = id;
    return 0;
}

static int build_dns_padded_query(uint8_t *query, size_t capacity,
                                  size_t *query_len, uint16_t *query_id)
{
    static const uint8_t qname[] = {
        6, 'g', 'o', 'o', 'g', 'l', 'e',
        3, 'c', 'o', 'm', 0
    };
    const uint16_t id = 0x4d5b;
    const size_t padding_len = 1300u;
    const size_t opt_pos = 12u + sizeof(qname) + 4u;
    const size_t total_len = opt_pos + 11u + 4u + padding_len;

    if (query == NULL || query_len == NULL || query_id == NULL ||
        capacity < total_len || padding_len > UINT16_MAX - 4u)
        return -1;

    memset(query, 0, total_len);
    write_be16(query, id);
    write_be16(query + 2, 0x0100);
    write_be16(query + 4, 1);
    write_be16(query + 10, 1);
    memcpy(query + 12, qname, sizeof(qname));

    write_be16(query + 12u + sizeof(qname), 1); /* A */
    write_be16(query + 14u + sizeof(qname), 1); /* IN */

    query[opt_pos] = 0;
    write_be16(query + opt_pos + 1u, 41);
    write_be16(query + opt_pos + 3u, 4096);
    write_be16(query + opt_pos + 9u, (uint16_t)(4u + padding_len));
    write_be16(query + opt_pos + 11u, 12); /* EDNS Padding */
    write_be16(query + opt_pos + 13u, (uint16_t)padding_len);

    *query_len = total_len;
    *query_id = id;
    return 0;
}

static int validate_dns_response(const struct udpc_udp_datagram *response,
                                 uint16_t expected_id)
{
    uint16_t flags;
    if (response == NULL || response->data == NULL || response->data_len < 12u)
        return -1;
    if (response->data[0] != (uint8_t)(expected_id >> 8) ||
        response->data[1] != (uint8_t)expected_id)
        return -1;
    flags = (uint16_t)(((uint16_t)response->data[2] << 8) | response->data[3]);
    if ((flags & 0x8000u) == 0 || (flags & 0x7800u) != 0 ||
        (flags & 0x0200u) != 0)
        return -1;
    return (int)(flags & 0x000fu);
}

static int build_dns_a_query(uint8_t *query, size_t capacity,
                             size_t *query_len, uint16_t query_id,
                             int include_edns)
{
    static const uint8_t qname[] = {
        6, 'g', 'o', 'o', 'g', 'l', 'e',
        3, 'c', 'o', 'm', 0
    };
    const size_t question_end = 12u + sizeof(qname) + 4u;
    const size_t total_len = question_end + (include_edns ? 11u : 0u);

    if (query == NULL || query_len == NULL || capacity < total_len)
        return -1;

    memset(query, 0, total_len);
    write_be16(query, query_id);
    write_be16(query + 2, 0x0100);
    write_be16(query + 4, 1);
    memcpy(query + 12, qname, sizeof(qname));
    write_be16(query + 12u + sizeof(qname), 1); /* A */
    write_be16(query + 14u + sizeof(qname), 1); /* IN */

    if (include_edns) {
        size_t opt_pos = question_end;
        write_be16(query + 10, 1); /* one additional OPT record */
        query[opt_pos] = 0;
        write_be16(query + opt_pos + 1u, 41);
        write_be16(query + opt_pos + 3u, 4096);
        /* TTL and RDLEN remain zero: EDNS, deliberately without options. */
    }

    *query_len = total_len;
    return 0;
}

static int run_dns_a_probe(struct udpc_hysteria_client *client,
                           const char *probe_host, size_t probe_host_len,
                           const char *label, const uint8_t *query,
                           size_t query_len, uint16_t query_id,
                           char *error, size_t error_cap)
{
    struct udpc_udp_datagram response;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    char digest_hex[SHA256_DIGEST_LENGTH * 2u + 1u];
    size_t frames = 0, i;
    int rcode;

    memset(&response, 0, sizeof(response));
    SHA256(query, query_len, digest);
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++)
        (void)snprintf(digest_hex + i * 2u, 3u, "%02x", digest[i]);

    if (udpc_hysteria_send_udp(client, probe_host, 53, query, query_len,
                               &frames, error, error_cap) != 0) {
        printf("FAIL: %s DNS A send: %s\n", label, error);
        return -1;
    }
    printf("INFO: %s DNS A query id=0x%04x bytes=%zu fragments=%zu sha256=%s\n",
           label, query_id, query_len, frames, digest_hex);

    if (udpc_hysteria_receive_udp(client, 8000u, &response,
                                  error, error_cap) != 0) {
        printf("WARN: %s DNS A received no response: %s\n", label, error);
        udpc_udp_datagram_free(&response);
        return 0;
    }

    rcode = validate_dns_response(&response, query_id);
    if (response.host_len != probe_host_len ||
        memcmp(response.host, probe_host, response.host_len) != 0 ||
        response.port != 53 || rcode < 0) {
        printf("WARN: %s DNS A returned an invalid or unexpected response "
               "(bytes=%zu port=%u)\n",
               label, response.data_len, response.port);
        udpc_udp_datagram_free(&response);
        return 0;
    }

    printf("PASS: %s DNS A response; query_bytes=%zu response_bytes=%zu "
           "rcode=%d target=%s:53\n",
           label, query_len, response.data_len, rcode, probe_host);
    udpc_udp_datagram_free(&response);
    return 1;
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
    uint8_t small_query[29];
    uint8_t txt_query[128];
    size_t txt_query_len = 0;
    uint16_t txt_query_id = 0;
    uint8_t txt_query_hash[SHA256_DIGEST_LENGTH];
    char txt_hash_hex[SHA256_DIGEST_LENGTH * 2u + 1u];
    uint8_t plain_a_query[64], edns_a_query[64];
    size_t plain_a_query_len = 0, edns_a_query_len = 0;
    const uint16_t plain_a_query_id = 0x4d5c;
    const uint16_t edns_a_query_id = 0x4d5d;
    uint8_t padded_query[1400];
    size_t padded_query_len = 0;
    uint16_t padded_query_id = 0;
    uint8_t padded_query_hash[SHA256_DIGEST_LENGTH];
    char padded_hash_hex[SHA256_DIGEST_LENGTH * 2u + 1u];
    size_t i;
    int txt_rcode;
    const char *probe_host;
    size_t probe_host_len;
    size_t frames_queued = 0;
    char error[512];
    int success = 0;

    memset(&config, 0, sizeof(config));
    memset(&response, 0, sizeof(response));
    probe_host = env_or_default("HC_UDP_PROBE_HOST", "1.1.1.1");
    probe_host_len = strlen(probe_host);
    if (probe_host_len == 0 || probe_host_len > 255u) {
        fprintf(stderr, "FAIL: HC_UDP_PROBE_HOST is invalid\n");
        return 2;
    }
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
    if (udpc_hysteria_send_udp(client, probe_host, 53, small_query, sizeof(small_query),
                               &frames_queued, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: small DNS warm-up send: %s\n", error);
        goto done;
    }
    if (udpc_hysteria_receive_udp(client, 8000, &response,
                                  error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: small DNS warm-up receive: %s\n", error);
        goto done;
    }
    if (response.host_len != probe_host_len ||
        memcmp(response.host, probe_host, response.host_len) != 0 ||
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
     * Match the proven Go probe: a small DNS TXT request, followed by a large
     * response. The server must fragment the response into QUIC DATAGRAMs;
     * udpc_hysteria_receive_udp must reassemble the complete UDP payload.
     */
    if (build_dns_txt_query(txt_query, sizeof(txt_query),
                            &txt_query_len, &txt_query_id) != 0) {
        fprintf(stderr, "FAIL: build google.com TXT query\n");
        goto done;
    }
    frames_queued = 0;
    udpc_hysteria_get_transport_stats(client, &stats_before);
    SHA256(txt_query, txt_query_len, txt_query_hash);
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++)
        (void)snprintf(txt_hash_hex + i * 2u, 3u, "%02x", txt_query_hash[i]);
    if (udpc_hysteria_send_udp(client, probe_host, 53, txt_query, txt_query_len,
                               &frames_queued, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: large TXT DNS query send: %s\n", error);
        goto done;
    }
    udpc_hysteria_get_transport_stats(client, &stats_after);
    printf("INFO: TXT query id=0x%04x bytes=%zu frames=%zu sha256=%s "
           "tx_packet_delta=%llu datagrams_accepted_delta=%llu "
           "last_quic=%zu last_xplus=%zu\n",
           txt_query_id, txt_query_len, frames_queued, txt_hash_hex,
           (unsigned long long)(stats_after.tx_packets - stats_before.tx_packets),
           (unsigned long long)(stats_after.datagrams_accepted - stats_before.datagrams_accepted),
           stats_after.last_quic_packet_len, stats_after.last_xplus_packet_len);
    if (udpc_hysteria_receive_udp(client, 8000, &response,
                                  error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: large TXT DNS response receive/reassembly: %s\n", error);
        goto done;
    }
    txt_rcode = validate_dns_response(&response, txt_query_id);
    if (response.host_len != probe_host_len ||
        memcmp(response.host, probe_host, response.host_len) != 0 ||
        response.port != 53 || txt_rcode < 0) {
        fprintf(stderr, "FAIL: large TXT DNS response validation failed\n");
        goto done;
    }
    if (response.data_len <= 1176u) {
        fprintf(stderr,
            "FAIL: google.com TXT response too small to force reassembly (%zu bytes)\n",
            response.data_len);
        goto done;
    }

    printf("PASS: Hysteria inbound fragmented UDP response reassembled; "
           "session_id=%u target=%s:53 query_bytes=%zu response_bytes=%zu "
           "rcode=%d connect_ms=%u\n",
           connect_result.session_id, probe_host, txt_query_len, response.data_len,
           txt_rcode, connect_result.elapsed_ms);
    udpc_udp_datagram_free(&response);
    memset(&response, 0, sizeof(response));

    /*
     * Compare three google.com A query forms against the same resolver:
     * 1) no EDNS, 2) EDNS OPT with no options, 3) EDNS Padding (1300 bytes).
     * The first two must not require Hysteria fragmentation.
     */
    if (build_dns_a_query(plain_a_query, sizeof(plain_a_query),
                          &plain_a_query_len, plain_a_query_id, 0) != 0 ||
        build_dns_a_query(edns_a_query, sizeof(edns_a_query),
                          &edns_a_query_len, edns_a_query_id, 1) != 0) {
        fprintf(stderr, "FAIL: build unpadded google.com A queries\n");
        goto done;
    }
    if (run_dns_a_probe(client, probe_host, probe_host_len,
                        "plain/no-EDNS", plain_a_query, plain_a_query_len,
                        plain_a_query_id, error, sizeof(error)) < 0)
        goto done;
    if (run_dns_a_probe(client, probe_host, probe_host_len,
                        "EDNS/no-padding", edns_a_query, edns_a_query_len,
                        edns_a_query_id, error, sizeof(error)) < 0)
        goto done;

    if (build_dns_padded_query(padded_query, sizeof(padded_query),
                               &padded_query_len, &padded_query_id) != 0) {
        fprintf(stderr, "FAIL: build padded DNS A query\n");
        goto done;
    }
    SHA256(padded_query, padded_query_len, padded_query_hash);
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++)
        (void)snprintf(padded_hash_hex + i * 2u, 3u, "%02x", padded_query_hash[i]);
    frames_queued = 0;
    if (udpc_hysteria_send_udp(client, probe_host, 53, padded_query, padded_query_len,
                               &frames_queued, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: padded outbound DNS send: %s\n", error);
        goto done;
    }
    printf("INFO: padded DNS query id=0x%04x bytes=%zu fragments=%zu sha256=%s\n",
           padded_query_id, padded_query_len, frames_queued, padded_hash_hex);
    if (padded_query_len <= 1200u || frames_queued < 2u) {
        fprintf(stderr, "FAIL: padded DNS query did not force outbound fragmentation "
                        "(bytes=%zu fragments=%zu)\n",
                padded_query_len, frames_queued);
        goto done;
    }
    if (udpc_hysteria_receive_udp(client, 8000, &response,
                                  error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: padded outbound DNS response: %s\n", error);
        goto done;
    }
    txt_rcode = validate_dns_response(&response, padded_query_id);
    if (response.host_len != probe_host_len ||
        memcmp(response.host, probe_host, response.host_len) != 0 ||
        response.port != 53 || txt_rcode < 0) {
        fprintf(stderr, "FAIL: padded outbound DNS response validation failed\n");
        goto done;
    }
    printf("PASS: Hysteria outbound fragmented UDP request; target=%s:53 "
           "query_bytes=%zu fragments=%zu response_bytes=%zu rcode=%d\n",
           probe_host, padded_query_len, frames_queued, response.data_len, txt_rcode);
    success = 1;

done:
    udpc_udp_datagram_free(&response);
    udpc_hysteria_close(client);
    return success ? 0 : 1;
}
