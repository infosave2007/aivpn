include $(TOPDIR)/rules.mk

PKG_NAME:=aivpn
PKG_VERSION:=1.3.1
PKG_RELEASE:=2

# Архив тега содержит этот рецепт и не может хранить собственный хеш.
# Источник закреплен на коммите выпуска, сделанном до изменения рецепта.
PKG_SOURCE_URL:=https://codeload.github.com/infosave2007/aivpn/tar.gz
PKG_SOURCE_URL_FILE:=bf0c7b735bd3d2e6508ea182386f339a11e59638
PKG_SOURCE:=$(PKG_NAME)-$(PKG_SOURCE_URL_FILE).tar.gz
PKG_HASH:=fc1d0f9112f0b667cbe5ce63bb0371dcb1a4130ea968321415c74db3db5e00fb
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
  DEPENDS:=+kmod-tun +ip-full +nftables-json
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
