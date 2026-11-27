include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh-core
PKG_VERSION:=1.0.1
PKG_RELEASE:=3

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

CORE_ARCH_CPPFLAGS:=
CORE_ARCH_LDLIBS:=
ifneq ($(filter mipsel_24kc,$(ARCH_PACKAGES) $(CONFIG_ARCH) $(ARCH)),)
  CORE_ARCH_CPPFLAGS+=-DSSH_CORE_MIPSEL_24KC=1
  CORE_ARCH_LDLIBS+=-latomic
endif

define Package/passwall-ssh-core
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Single-session non-blocking libssh2 SOCKS5 relay core
  DEPENDS:=+libssh2 +libopenssl
endef

define Package/passwall-ssh-core/description
 A non-blocking libssh2 SSH relay that multiplexes local SOCKS5 clients
 over a single SSH session, with a dedicated TLS engine and bounded I/O workers.
endef

define Build/Prepare
	test -s ./ssh-core.c
	test -s ./tls_engine.c
	test -s ./tls_engine.h
	test -s ./libssh2_diag.h
	test -s ./chacha_runtime_config.h
	test -s ./client_event_token.h
	test -s ./client_lifetime.c
	test -s ./client_lifetime.h
	test -s ./io_worker_completion_tracker.c
	test -s ./io_worker_completion_tracker.h
	test -s ./spsc_rb.h
	test -s ./io_worker_pool.c
	test -s ./io_worker_pool.h
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./ssh-core.c ./tls_engine.c ./tls_engine.h ./libssh2_diag.h ./chacha_runtime_config.h $(PKG_BUILD_DIR)/
	$(CP) ./client_event_token.h ./client_lifetime.c ./client_lifetime.h $(PKG_BUILD_DIR)/
	$(CP) ./io_worker_completion_tracker.c ./io_worker_completion_tracker.h ./spsc_rb.h $(PKG_BUILD_DIR)/
	$(CP) ./io_worker_pool.c ./io_worker_pool.h $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(CORE_ARCH_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu11 -pthread \
		-Wall -Wextra \
		-o $(PKG_BUILD_DIR)/passwall-ssh-core \
		$(PKG_BUILD_DIR)/ssh-core.c $(PKG_BUILD_DIR)/tls_engine.c \
		$(PKG_BUILD_DIR)/io_worker_pool.c $(PKG_BUILD_DIR)/client_lifetime.c \
		$(PKG_BUILD_DIR)/io_worker_completion_tracker.c \
		-L$(STAGING_DIR)/usr/lib $(TARGET_LDFLAGS) \
		-Wl,-rpath-link,$(STAGING_DIR)/usr/lib \
		-Wl,-rpath,/usr/lib/passwall-ssh \
		-pthread -Wl,--as-needed -lssh2 -lssl -lcrypto $(CORE_ARCH_LDLIBS)
	test -x $(PKG_BUILD_DIR)/passwall-ssh-core
endef

define Package/passwall-ssh-core/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/passwall-ssh-core $(1)/usr/bin/passwall-ssh-core
endef

$(eval $(call BuildPackage,passwall-ssh-core))
