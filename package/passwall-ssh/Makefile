include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh
PKG_VERSION:=5.3.0
PKG_RELEASE:=1
PKG_MAINTAINER:=avidemx
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/passwall-ssh
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Passwall-SSH LuCI application powered by passwall-ssh-core
  DEPENDS:=+passwall-ssh-core +curl +resolveip +kmod-tun +dnsproxy +ip-full +luci-compat
endef

define Package/passwall-ssh/description
 LuCI managed SSH tunnel application. passwall-ssh-core owns TCP/TLS,
 HTTP payload, SSH authentication and the local SOCKS5 relay. BadVPN
 tun2socks and DNSProxy remain for full-device TUN routing.
endef

define Package/passwall-ssh/conffiles
/etc/config/passwall-ssh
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
	chmod 0755 $(1)/etc/init.d/passwall-ssh
	chmod 0755 $(1)/usr/share/passwall-ssh/*.sh
	[ ! -f $(1)/usr/bin/badvpn-tun2socks ] || chmod 0755 $(1)/usr/bin/badvpn-tun2socks
endef

$(eval $(call BuildPackage,passwall-ssh))
