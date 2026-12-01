#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"
#include "udpc_protocol.h"
#include "udpc_quic_gnutls_tls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <gnutls/crypto.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#define UDPC_QUIC_MAX_PACKET 2048u
#define UDPC_QUIC_DEFAULT_TIMEOUT_MS 10000u
#define UDPC_QUIC_IDLE_TIMEOUT_MS 30000u
#define UDPC_QUIC_DATAGRAM_LIMIT 1200u
#define UDPC_QUIC_CONNECTION_ID_LEN 18u

struct quic_runtime {
    int fd;
    struct sockaddr_in server_addr;
    struct sockaddr_in local_addr;
    struct sockaddr_in logical_remote;
    ngtcp2_path path;
    ngtcp2_conn *conn;
    struct udpc_quic_tls tls;
    struct udpc_port_hopper hopper;
    int handshake_complete;
    char callback_error[256];
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t rx_quic_packets;
};

static void set_error(char *dst, size_t cap, const char *message)
{
    if (dst != NULL && cap > 0)
        (void)snprintf(dst, cap, "%s", message ? message : "unknown error");
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static unsigned int elapsed_ms(uint64_t start_ns)
{
    uint64_t now = monotonic_ns();
    if (now < start_ns) return 0;
    return (unsigned int)((now - start_ns) / NGTCP2_MILLISECONDS);
}

static int resolve_server_ipv4(const char *host, struct sockaddr_in *out,
                               char *error, size_t error_cap)
{
    struct addrinfo hints, *result = NULL, *it;
    int rv;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    rv = getaddrinfo(host, NULL, &hints, &result);
    if (rv != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "resolve server %s: %s", host, gai_strerror(rv));
        return -1;
    }
    for (it = result; it != NULL; it = it->ai_next) {
        if (it->ai_family == AF_INET && it->ai_addrlen >= sizeof(struct sockaddr_in)) {
            memset(out, 0, sizeof(*out));
            memcpy(out, it->ai_addr, sizeof(*out));
            freeaddrinfo(result);
            return 0;
        }
    }
    freeaddrinfo(result);
    set_error(error, error_cap, "server did not resolve to an IPv4 address");
    return -1;
}

static int create_udp_socket(struct quic_runtime *rt, char *error, size_t error_cap)
{
    socklen_t local_len = sizeof(rt->local_addr);
    rt->fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rt->fd < 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "create UDP socket: %s", strerror(errno));
        return -1;
    }
    memset(&rt->local_addr, 0, sizeof(rt->local_addr));
    rt->local_addr.sin_family = AF_INET;
    rt->local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    rt->local_addr.sin_port = 0;
    if (bind(rt->fd, (struct sockaddr *)&rt->local_addr, sizeof(rt->local_addr)) != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "bind UDP socket: %s", strerror(errno));
        return -1;
    }
    if (getsockname(rt->fd, (struct sockaddr *)&rt->local_addr, &local_len) != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "getsockname UDP socket: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static void quic_rand_cb(uint8_t *dest, size_t destlen,
                         const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    if (dest == NULL || destlen == 0) return;
    if (gnutls_rnd(GNUTLS_RND_NONCE, dest, destlen) < 0)
        memset(dest, 0, destlen);
}

static int quic_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                     uint8_t *token, size_t cidlen,
                                     void *user_data)
{
    (void)conn;
    (void)user_data;
    if (cid == NULL || token == NULL || cidlen == 0 ||
        cidlen > NGTCP2_MAX_CIDLEN) return NGTCP2_ERR_CALLBACK_FAILURE;
    if (gnutls_rnd(GNUTLS_RND_RANDOM, cid->data, cidlen) < 0 ||
        gnutls_rnd(GNUTLS_RND_RANDOM, token, NGTCP2_STATELESS_RESET_TOKENLEN) < 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    return 0;
}

static int quic_recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags,
                                 const uint8_t *data, size_t datalen,
                                 void *user_data)
{
    (void)conn; (void)flags; (void)data; (void)datalen; (void)user_data;
    return 0;
}

static int quic_handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    char error[256];
    (void)conn;
    if (udpc_quic_tls_check_negotiated(&rt->tls, error, sizeof(error)) != 0) {
        set_error(rt->callback_error, sizeof(rt->callback_error), error);
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    rt->handshake_complete = 1;
    return 0;
}

static int initialize_ngtcp2(struct quic_runtime *rt, const char *server_name,
                             int allow_insecure, char *error, size_t error_cap)
{
    ngtcp2_callbacks callbacks;
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid dcid, scid;
    int rv;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.handshake_completed = quic_handshake_completed_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.rand = quic_rand_cb;
    callbacks.get_new_connection_id = quic_new_connection_id_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.recv_datagram = quic_recv_datagram_cb;
    callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    memset(&dcid, 0, sizeof(dcid));
    memset(&scid, 0, sizeof(scid));
    dcid.datalen = UDPC_QUIC_CONNECTION_ID_LEN;
    scid.datalen = UDPC_QUIC_CONNECTION_ID_LEN;
    if (gnutls_rnd(GNUTLS_RND_RANDOM, dcid.data, dcid.datalen) < 0 ||
        gnutls_rnd(GNUTLS_RND_RANDOM, scid.data, scid.datalen) < 0) {
        set_error(error, error_cap, "generate QUIC connection IDs");
        return -1;
    }

    memset(&rt->path, 0, sizeof(rt->path));
    rt->path.local.addr = (struct sockaddr *)&rt->local_addr;
    rt->path.local.addrlen = sizeof(rt->local_addr);
    rt->path.remote.addr = (struct sockaddr *)&rt->logical_remote;
    rt->path.remote.addrlen = sizeof(rt->logical_remote);
    rt->path.user_data = rt;

    ngtcp2_settings_default(&settings);
    settings.initial_ts = monotonic_ns();
    settings.max_tx_udp_payload_size = UDPC_QUIC_DATAGRAM_LIMIT;
    settings.handshake_timeout = 10 * NGTCP2_SECONDS;
    settings.no_pmtud = 1;

    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 256u * 1024u;
    params.initial_max_stream_data_bidi_remote = 256u * 1024u;
    params.initial_max_stream_data_uni = 64u * 1024u;
    params.initial_max_data = 1024u * 1024u;
    params.initial_max_streams_bidi = 16;
    params.initial_max_streams_uni = 16;
    params.max_idle_timeout = UDPC_QUIC_IDLE_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    params.active_connection_id_limit = 7;
    params.max_datagram_frame_size = UDPC_QUIC_DATAGRAM_LIMIT;

    rv = ngtcp2_conn_client_new(&rt->conn, &dcid, &scid, &rt->path,
                                NGTCP2_PROTO_VER_V1, &callbacks, &settings,
                                &params, NULL, rt);
    if (rv != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "ngtcp2_conn_client_new: %s", ngtcp2_strerror(rv));
        return -1;
    }

    if (udpc_quic_tls_init(&rt->tls, server_name, allow_insecure,
                           error, error_cap) != 0) return -1;
    if (udpc_quic_tls_bind(&rt->tls, rt->conn, error, error_cap) != 0) return -1;
    return 0;
}

static int source_port_is_configured(const struct udpc_port_hopper *hopper, int port)
{
    size_t i;
    if (hopper == NULL || hopper->ports == NULL) return 0;
    for (i = 0; i < hopper->count; i++) {
        if ((int)hopper->ports[i] == port) return 1;
    }
    return 0;
}

static int send_quic_packet(struct quic_runtime *rt, const uint8_t *packet,
                            size_t packet_len, char *error, size_t error_cap)
{
    uint8_t *wrapped = NULL;
    size_t wrapped_len = 0;
    uint16_t port;
    struct sockaddr_in destination;
    ssize_t sent;

    if (udpc_port_hopper_next(&rt->hopper, &port) != 0) {
        set_error(error, error_cap, "get next UDP hop port");
        return -1;
    }
    if (udpc_xplus_seal(packet, packet_len, &wrapped, &wrapped_len) != 0) {
        set_error(error, error_cap, "XPlus wrap QUIC packet");
        return -1;
    }
    destination = rt->server_addr;
    destination.sin_port = htons(port);
    sent = sendto(rt->fd, wrapped, wrapped_len, 0,
                  (struct sockaddr *)&destination, sizeof(destination));
    free(wrapped);
    if (sent < 0 || (size_t)sent != wrapped_len) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "send QUIC UDP packet: %s",
                           sent < 0 ? strerror(errno) : "short UDP write");
        return -1;
    }
    rt->tx_packets++;
    return 0;
}

static int flush_quic_packets(struct quic_runtime *rt, char *error, size_t error_cap)
{
    unsigned int i;
    for (i = 0; i < 16; i++) {
        uint8_t packet[UDPC_QUIC_MAX_PACKET];
        ngtcp2_pkt_info pi;
        ngtcp2_ssize nwrite;
        uint64_t now = monotonic_ns();

        memset(&pi, 0, sizeof(pi));
        nwrite = ngtcp2_conn_write_pkt(rt->conn, &rt->path, &pi,
                                      packet, sizeof(packet), now);
        if (nwrite == 0) return 0;
        if (nwrite < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap, "ngtcp2_conn_write_pkt: %s",
                               ngtcp2_strerror((int)nwrite));
            return -1;
        }
        if (send_quic_packet(rt, packet, (size_t)nwrite, error, error_cap) != 0)
            return -1;
        ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
    }
    return 0;
}

static int receive_quic_packet(struct quic_runtime *rt, char *error, size_t error_cap)
{
    uint8_t wrapped[UDPC_QUIC_MAX_PACKET + UDPC_XPLUS_SALT_SIZE];
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    struct sockaddr_in source;
    socklen_t source_len = sizeof(source);
    ssize_t nread;
    ngtcp2_pkt_info pi;
    int rv;

    nread = recvfrom(rt->fd, wrapped, sizeof(wrapped), 0,
                     (struct sockaddr *)&source, &source_len);
    if (nread < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        if (error && error_cap)
            (void)snprintf(error, error_cap, "receive QUIC UDP packet: %s", strerror(errno));
        return -1;
    }
    if (source.sin_family != AF_INET ||
        source.sin_addr.s_addr != rt->server_addr.sin_addr.s_addr ||
        !source_port_is_configured(&rt->hopper, ntohs(source.sin_port))) return 0;

    rt->rx_packets++;
    if (udpc_xplus_open(wrapped, (size_t)nread, &plain, &plain_len) != 0)
        return 0;
    if (plain_len == 0) {
        free(plain);
        return 0;
    }

    memset(&pi, 0, sizeof(pi));
    pi.ecn = NGTCP2_ECN_NOT_ECT;
    rv = ngtcp2_conn_read_pkt(rt->conn, &rt->path, &pi,
                              plain, plain_len, monotonic_ns());
    free(plain);
    if (rv == NGTCP2_ERR_DISCARD_PKT) return 0;
    if (rv != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "ngtcp2_conn_read_pkt: %s",
                           ngtcp2_strerror(rv));
        if (rt->callback_error[0] != '\0')
            set_error(error, error_cap, rt->callback_error);
        return -1;
    }
    rt->rx_quic_packets++;
    return 0;
}

static int wait_for_quic_event(struct quic_runtime *rt, uint64_t deadline_ns)
{
    struct pollfd pfd;
    uint64_t now = monotonic_ns();
    int timeout_ms = 1000;
    int rv;

    if (deadline_ns != UINT64_MAX) {
        if (deadline_ns <= now) timeout_ms = 0;
        else {
            uint64_t delta_ms = (deadline_ns - now + NGTCP2_MILLISECONDS - 1) /
                                NGTCP2_MILLISECONDS;
            if (delta_ms < (uint64_t)timeout_ms) timeout_ms = (int)delta_ms;
        }
    }
    pfd.fd = rt->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        rv = poll(&pfd, 1, timeout_ms);
    } while (rv < 0 && errno == EINTR);
    if (rv < 0) return -1;
    return (rv > 0 && (pfd.revents & POLLIN)) ? 1 : 0;
}

static void cleanup_runtime(struct quic_runtime *rt)
{
    if (rt->conn != NULL) {
        ngtcp2_conn_del(rt->conn);
        rt->conn = NULL;
    }
    udpc_quic_tls_destroy(&rt->tls);
    if (rt->fd >= 0) close(rt->fd);
    rt->fd = -1;
    udpc_port_hopper_destroy(&rt->hopper);
}

int udpc_quic_handshake_run(const struct udpc_quic_handshake_config *config,
                            struct udpc_quic_handshake_result *result,
                            char *error, size_t error_cap)
{
    struct quic_runtime rt;
    uint16_t *ports = NULL;
    size_t port_count = 0;
    uint8_t random_start[4];
    size_t start_index;
    const char *server_name;
    uint64_t start_ns;
    unsigned int timeout_ms;
    int rv = -1;

    memset(&rt, 0, sizeof(rt));
    rt.fd = -1;
    if (result != NULL) memset(result, 0, sizeof(*result));
    if (config == NULL || config->server_host == NULL ||
        config->server_host[0] == '\0' || config->port_spec == NULL ||
        config->port_spec[0] == '\0') {
        set_error(error, error_cap, "server host and UDP port specification are required");
        return -1;
    }
    server_name = (config->server_name != NULL && config->server_name[0] != '\0')
                    ? config->server_name : config->server_host;
    timeout_ms = config->timeout_ms ? config->timeout_ms : UDPC_QUIC_DEFAULT_TIMEOUT_MS;
    start_ns = monotonic_ns();

    if (udpc_parse_port_spec(config->port_spec, &ports, &port_count) != 0) {
        set_error(error, error_cap, "invalid UDP port specification");
        goto done;
    }
    if (resolve_server_ipv4(config->server_host, &rt.server_addr, error, error_cap) != 0)
        goto done;
    if (gnutls_rnd(GNUTLS_RND_NONCE, random_start, sizeof(random_start)) < 0) {
        set_error(error, error_cap, "generate initial port hop index");
        goto done;
    }
    start_index = ((size_t)random_start[0] << 24) |
                  ((size_t)random_start[1] << 16) |
                  ((size_t)random_start[2] << 8) | random_start[3];
    start_index %= port_count;
    udpc_port_hopper_init(&rt.hopper, ports, port_count, start_index);
    ports = NULL;

    if (create_udp_socket(&rt, error, error_cap) != 0) goto done;
    rt.logical_remote = rt.server_addr;
    rt.logical_remote.sin_port = htons(rt.hopper.ports[0]);

    if (initialize_ngtcp2(&rt, server_name, config->allow_insecure,
                          error, error_cap) != 0) goto done;
    if (flush_quic_packets(&rt, error, error_cap) != 0) goto done;

    while (!rt.handshake_complete && elapsed_ms(start_ns) < timeout_ms) {
        uint64_t expiry = ngtcp2_conn_get_expiry(rt.conn);
        int ready = wait_for_quic_event(&rt, expiry);
        if (ready < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap, "poll UDP socket: %s", strerror(errno));
            goto done;
        }
        if (ready > 0 && receive_quic_packet(&rt, error, error_cap) != 0)
            goto done;

        if (expiry != UINT64_MAX && monotonic_ns() >= expiry) {
            int expiry_rv = ngtcp2_conn_handle_expiry(rt.conn, monotonic_ns());
            if (expiry_rv != 0) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap, "QUIC timer expiry: %s",
                                   ngtcp2_strerror(expiry_rv));
                goto done;
            }
        }
        if (flush_quic_packets(&rt, error, error_cap) != 0) goto done;
    }

    if (!rt.handshake_complete) {
        set_error(error, error_cap, "QUIC TLS handshake timed out");
        goto done;
    }

    if (result != NULL) {
        result->tx_packets = rt.tx_packets;
        result->rx_packets = rt.rx_packets;
        result->rx_quic_packets = rt.rx_quic_packets;
        result->elapsed_ms = elapsed_ms(start_ns);
    }
    if (error != NULL && error_cap > 0) error[0] = '\0';
    rv = 0;

done:
    free(ports);
    cleanup_runtime(&rt);
    return rv;
}
