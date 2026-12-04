CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror
QUIC_PREFIX ?= .build/quic-deps/install
QUIC_PKG_CONFIG_PATH := $(QUIC_PREFIX)/lib/pkgconfig
QUIC_CFLAGS := $(shell PKG_CONFIG_PATH=$(QUIC_PKG_CONFIG_PATH) $(PKG_CONFIG) --cflags gnutls libngtcp2 libngtcp2_crypto_gnutls)
QUIC_LIBS := $(shell PKG_CONFIG_PATH=$(QUIC_PKG_CONFIG_PATH) $(PKG_CONFIG) --libs libngtcp2_crypto_gnutls libngtcp2 gnutls)
QUIC_RPATH := -Wl,-rpath,'$$ORIGIN/quic-deps/install/lib'
PROTOCOL_SOURCES := src/wire.c src/udp_frag.c src/xplus_ports.c
QUIC_SOURCES := src/quic_gnutls_tls.c src/quic_transport.c src/socks5.c

.PHONY: test-quic-transport build-quic-handshake build-hysteria-connect build-hello-dump test-hysteria-client build-hysteria-dns build-hysteria-udp-echo build-raw-udp-echo-server build-hysteria-tcp-echo build-hysteria-socks5 build-hysteria-socks5-check test-socks5 build-datagram-dump test-hysteria-datagram
build-quic-handshake:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-quic-handshake/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-quic-handshake

test-quic-transport:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_quic_transport.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_quic_transport
	.build/test_quic_transport

build-hello-dump:
	mkdir -p .build
	$(CC) -Iinclude $(CFLAGS) src/wire.c cmd/udpc-hello-dump/main.c -lcrypto -o .build/udpc-hello-dump

build-hysteria-connect:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-connect/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-connect

test-hysteria-client:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_hysteria_client.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_hysteria_client
	.build/test_hysteria_client

build-datagram-dump:
	mkdir -p .build
	$(CC) -Iinclude $(CFLAGS) src/wire.c src/udp_frag.c cmd/udpc-datagram-dump/main.c -lcrypto -o .build/udpc-datagram-dump

build-hysteria-dns:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-dns/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-dns

test-hysteria-datagram:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_hysteria_datagram.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_hysteria_datagram
	.build/test_hysteria_datagram


build-hysteria-udp-echo:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-udp-echo/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-udp-echo

build-raw-udp-echo-server:
	mkdir -p .build
	$(CC) $(CFLAGS) cmd/udpc-raw-udp-echo-server/main.c -o .build/udpc-raw-udp-echo-server

build-hysteria-tcp-echo:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-tcp-echo/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-tcp-echo

build-hysteria-socks5:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-socks5/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-socks5

build-hysteria-socks5-check:
	mkdir -p .build
	$(CC) $(CFLAGS) cmd/udpc-socks5-check/main.c -o .build/udpc-socks5-check

test-socks5:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_socks5.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_socks5
	.build/test_socks5
