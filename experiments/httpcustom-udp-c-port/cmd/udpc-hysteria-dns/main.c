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

#define DNS_MEDIUM_QUERY_SIZE 512u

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

/* Build a 512-byte EDNS-padded A query for the single-frame transport test. */
static int write_dns_query(uint8_t *query, size_t query_size)
{
    static const uint8_t base_query[29] = {
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    size_t padding_len;
    uint16_t id;
    if (query == NULL || query_size < 44u || query_size > UINT16_MAX ||
        random_dns_id(&id) != 0)
        return -1;

    padding_len = query_size - 44u;
    memset(query, 0, query_size);
    memcpy(query, base_query, sizeof(base_query));
    write_be16(query, id);
    query[29] = 0;
    write_be16(query + 30, 41);                  /* OPT */
    write_be16(query + 32, 4096);                /* EDNS UDP size */
    write_be16(query + 38, (uint16_t)(4u + padding_len));
    write_be16(query + 40, 12);                  /* EDNS Padding */
    write_be16(query + 42, (uint16_t)padding_len);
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
    uint8_t medium_query[DNS_MEDIUM_QUERY_SIZE];
    uint8_t small_query[29];
    uint8_t txt_query[128];
    size_t txt_query_len = 0;
    uint16_t txt_query_id = 0;
    uint8_t txt_query_hash[SHA256_DIGEST_LENGTH];
    char txt_hash_hex[SHA256_DIGEST_LENGTH * 2u + 1u];
    size_t i;
    int txt_rcode;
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
     * 512 DNS bytes + 21-byte Hysteria header = 533 bytes.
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
    if (udpc_hysteria_send_udp(client, "8.8.8.8", 53, txt_query, txt_query_len,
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
    if (response.host_len != sizeof("8.8.8.8") - 1u ||
        memcmp(response.host, "8.8.8.8", response.host_len) != 0 ||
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
           "session_id=%u target=8.8.8.8:53 query_bytes=%zu response_bytes=%zu "
           "rcode=%d connect_ms=%u\n",
           connect_result.session_id, txt_query_len, response.data_len,
           txt_rcode, connect_result.elapsed_ms);
    success = 1;

done:
    udpc_udp_datagram_free(&response);
    udpc_hysteria_close(client);
    return success ? 0 : 1;
}
