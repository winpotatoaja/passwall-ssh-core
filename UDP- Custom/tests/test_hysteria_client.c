#include "udpc_quic_transport.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_required_config(void)
{
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[256];
    assert(udpc_hysteria_connect(NULL, &client, &result, error, sizeof(error)) == -1);
    assert(client == NULL);
    assert(strstr(error, "server") != NULL);
}

static void test_null_output_rejected(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_result result;
    char error[256];
    memset(&config, 0, sizeof(config));
    assert(udpc_hysteria_connect(&config, NULL, &result, error, sizeof(error)) == -1);
}

int main(void)
{
    test_required_config();
    test_null_output_rejected();
    puts("PASS: Hysteria C client rejects missing configuration safely");
    return 0;
}
