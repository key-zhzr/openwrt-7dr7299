# SPDX-License-Identifier: GPL-2.0-only
# Source tree is prepared and verified before feeds are scanned.
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=dsa-rtl837x
PKG_VERSION:=2026.12.27~d9cb66e9
PKG_RELEASE:=2
PKG_LICENSE:=GPL-2.0-or-later
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define KernelPackage/dsa-rtl837x
  SUBMENU:=Network Devices
  TITLE:=Realtek RTL8372N DSA with bridge learning for TL-7DR7299 v1
  KCONFIG:=CONFIG_NET_DSA_TAG_RTL8_4=y
  FILES:=$(PKG_BUILD_DIR)/rtl8372n_dsa.ko
  DEPENDS:=@TARGET_mediatek_filogic
  AUTOLOAD:=$(call AutoLoad,42,rtl8372n_dsa,1)
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	+$(KERNEL_MAKE) $(PKG_JOBS) \
		M="$(PKG_BUILD_DIR)" \
		CONFIG_RTL8372N_DSA=m \
		CONFIG_RTL8372N_DSA_DEBUG=n \
		modules
endef

$(eval $(call KernelPackage,dsa-rtl837x))
