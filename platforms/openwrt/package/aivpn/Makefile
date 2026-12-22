include $(TOPDIR)/rules.mk

PKG_NAME:=aivpn
PKG_VERSION:=1.3.5
PKG_RELEASE:=1

# Архив тега содержит этот рецепт и не может хранить собственный хеш.
# Источник закреплен на коммите выпуска, сделанном до изменения рецепта.
PKG_SOURCE_URL:=https://codeload.github.com/infosave2007/aivpn/tar.gz
PKG_SOURCE_URL_FILE:=13a2dadae8204790be58d76c0f81775eec3a6e33
PKG_SOURCE:=$(PKG_NAME)-$(PKG_SOURCE_URL_FILE).tar.gz
PKG_HASH:=3445b9aa9c311a030a94c48ef2fd1662c35008702cb138eefe1adfeb0aecada3
# Архив коммита распаковывается в каталог aivpn-<коммит>.
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_SOURCE_URL_FILE)

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
# Средства сборки Cargo предоставляются пакетом Rust из OpenWrt packages feed.
# В buildroot или SDK должен быть установлен feeds/packages/lang/rust.
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/aivpn
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AIVPN censorship-resistant VPN client
  URL:=https://github.com/infosave2007/aivpn
  DEPENDS:=+kmod-tun +kmod-nft-nat +ip-full +nftables-json
endef

define Package/aivpn/description
  Censorship-resistant VPN client with DPI evasion via traffic mimicry.
  Provides CLI client for OpenWrt routers.
endef

define Package/aivpn/conffiles
/etc/config/aivpn
endef

define Build/Compile
	$(call Build/Compile/Cargo,crates/aivpn-client)
endef

define Package/aivpn/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/aivpn-client \
		$(1)/usr/bin/aivpn-client
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/aivpn.config $(1)/etc/config/aivpn
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/aivpn.init $(1)/etc/init.d/aivpn
endef

$(eval $(call BuildPackage,aivpn))
