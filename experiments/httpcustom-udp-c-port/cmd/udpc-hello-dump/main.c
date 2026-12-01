#define _POSIX_C_SOURCE 200809L
#include "udpc_protocol.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *env_required(const char *name)
{
    const char *value = getenv(name);
    return (value != NULL && value[0] != '\0') ? value : NULL;
}

static int parse_u64(const char *name, uint64_t fallback, uint64_t *out)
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
    const char *username = env_required("HC_UDP_USERNAME");
    const char *password = env_required("HC_UDP_PASSWORD");
    struct udpc_client_hello hello;
    uint8_t *buffer;
    size_t capacity, length = 0;

    if (username == NULL || password == NULL) return 2;
    if (parse_u64("HC_UDP_SEND_BPS", 10000000u, &hello.send_bps) != 0 ||
        parse_u64("HC_UDP_RECV_BPS", 10000000u, &hello.recv_bps) != 0)
        return 2;

    hello.user = (const uint8_t *)username;
    hello.user_len = strlen(username);
    hello.auth = (const uint8_t *)password;
    hello.auth_len = strlen(password);
    if (hello.user_len > SIZE_MAX - hello.auth_len - 21u) return 2;
    capacity = 21u + hello.user_len + hello.auth_len;
    buffer = (uint8_t *)malloc(capacity);
    if (buffer == NULL) return 2;

    if (udpc_encode_client_hello(&hello, buffer, capacity, &length) != 0) {
        free(buffer);
        return 2;
    }
    if (fwrite(buffer, 1, length, stdout) != length) {
        memset(buffer, 0, length);
        free(buffer);
        return 2;
    }
    memset(buffer, 0, length);
    free(buffer);
    return 0;
}
