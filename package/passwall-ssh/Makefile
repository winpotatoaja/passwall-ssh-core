include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh
PKG_VERSION:=7.0.1
PKG_MAINTAINER:=avidemx
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/passwall-ssh
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Passwall-SSH LuCI application with bundled SSH core and SlowDNS
  DEPENDS:=+libopenssl +zlib +ca-bundle +curl +resolveip +kmod-tun +dnsproxy +ip-full +luci-compat +(mips||mipsel):libatomic
endef

define Package/passwall-ssh/description
 LuCI application with regular SSH and SlowDNS transport modes. This single package
 bundles passwall-ssh-core and the libssh2 runtime library. OpenSSL and zlib
 remain normal OpenWrt runtime dependencies. SlowDNS uses the bundled DNSTT
 client; BadVPN tun2socks and DNSProxy provide router routing.
endef

define Package/passwall-ssh/conffiles
/etc/config/passwall-ssh
/etc/config/passwall-ssh-slowdns
endef

define Build/Compile
endef

define Package/passwall-ssh/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/model/cbi/passwall-ssh
	$(INSTALL_DIR) $(1)/usr/share/passwall-ssh
	$(CP) ./files/* $(1)/
	[ ! -d $(1)/usr/bin ] || chmod 0755 $(1)/usr/bin/*
	chmod 0755 $(1)/etc/init.d/passwall-ssh
	chmod 0755 $(1)/usr/share/passwall-ssh/*.sh
endef

$(eval $(call BuildPackage,passwall-ssh))
