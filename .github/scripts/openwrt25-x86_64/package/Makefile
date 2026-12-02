include $(TOPDIR)/rules.mk

PKG_NAME:=udpc-hysteria-socks5
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/package.mk

define Package/udpc-hysteria-socks5
  SECTION:=net
  CATEGORY:=Network
  TITLE:=HTTP Custom UDP Custom native C SOCKS5 client
  DEPENDS:=+libgnutls +libopenssl
endef

define Package/udpc-hysteria-socks5/description
Experimental native C Hysteria UDP Custom client with a local SOCKS5 TCP
CONNECT and UDP ASSOCIATE frontend. The ngtcp2 GnuTLS runtime libraries are
bundled in this package; GnuTLS and OpenSSL are provided by OpenWrt packages.
endef

define Package/udpc-hysteria-socks5/conffiles
/etc/udpc-hysteria-socks5.conf
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/udpc-hysteria-socks5/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib $(1)/etc
	$(INSTALL_CONF) $(CURDIR)/files/udpc-hysteria-socks5.conf $(1)/etc/udpc-hysteria-socks5.conf
	$(INSTALL_BIN) $(CURDIR)/files/udpc-hysteria-socks5 $(1)/usr/bin/udpc-hysteria-socks5
	$(CP) $(CURDIR)/files/libngtcp2.so* $(1)/usr/lib/
	$(CP) $(CURDIR)/files/libngtcp2_crypto_gnutls.so* $(1)/usr/lib/
endef

$(eval $(call BuildPackage,udpc-hysteria-socks5))
