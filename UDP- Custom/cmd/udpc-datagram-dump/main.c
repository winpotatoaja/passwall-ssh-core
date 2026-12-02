#include "udpc_protocol.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PROBE_QUERY_SIZE 1177u
#define PROBE_FRAGMENT_BUDGET 1000u
#define PROBE_HOST "1.1.1.1"

static void write_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void write_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void build_probe_query(uint8_t query[PROBE_QUERY_SIZE])
{
    static const uint8_t header_and_question[29] = {
        0x6c, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    const size_t padding_len = PROBE_QUERY_SIZE - 44u;

    memset(query, 0, PROBE_QUERY_SIZE);
    memcpy(query, header_and_question, sizeof(header_and_question));

    query[29] = 0;                         /* root owner */
    write_be16(query + 30, 41);             /* OPT */
    write_be16(query + 32, 4096);           /* EDNS UDP buffer */
    write_be32(query + 34, 0);              /* EDNS extended fields */
    write_be16(query + 38, (uint16_t)(4u + padding_len));
    write_be16(query + 40, 12);             /* EDNS Padding option */
    write_be16(query + 42, (uint16_t)padding_len);
}

static int write_frame(const uint8_t *frame, size_t frame_len)
{
    uint8_t length_prefix[2];
    if (frame_len > UINT16_MAX) return -1;
    write_be16(length_prefix, (uint16_t)frame_len);
    if (fwrite(length_prefix, 1, sizeof(length_prefix), stdout) != sizeof(length_prefix))
        return -1;
    if (fwrite(frame, 1, frame_len, stdout) != frame_len)
        return -1;
    return 0;
}

int main(void)
{
    static const uint8_t host[] = PROBE_HOST;
    uint8_t query[PROBE_QUERY_SIZE];
    uint8_t wire[1200];
    struct udpc_udp_datagram input;
    struct udpc_udp_datagram fragments[8];
    size_t fragment_count = 0, i;

    build_probe_query(query);
    memset(&input, 0, sizeof(input));
    input.session_id = 0;
    input.host = host;
    input.host_len = sizeof(host) - 1u;
    input.port = 53;
    input.message_id = 0x6c22;
    input.fragment = 0;
    input.fragments = 1;
    input.data = query;
    input.data_len = sizeof(query);

    if (udpc_fragment_udp_datagram(&input, PROBE_FRAGMENT_BUDGET,
            fragments, sizeof(fragments) / sizeof(fragments[0]),
            &fragment_count) != 0) {
        fprintf(stderr, "fragment C UDP probe: failed\n");
        return 1;
    }
    if (fragment_count != 2u) {
        fprintf(stderr, "C UDP probe produced %zu fragments, expected 2\n", fragment_count);
        return 1;
    }

    for (i = 0; i < fragment_count; i++) {
        size_t wire_len = 0;
        if (udpc_encode_udp_datagram(&fragments[i], wire, sizeof(wire), &wire_len) != 0 ||
            write_frame(wire, wire_len) != 0) {
            fprintf(stderr, "encode or write C UDP fragment %zu\n", i);
            return 1;
        }
    }
    return fflush(stdout) == 0 ? 0 : 1;
}
