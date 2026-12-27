// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Compatibility glue for the RTL8372N rev 2 on the TL-7DR7299.
 * The 2026-07-30 driver used these C45 field operations during PHY setup.
 * Keep the new driver's bus accessors and its locking.
 */
#include <linux/iopoll.h>
#include <linux/of.h>
#include "rtl837x.h"
#include "rtl837x_serdes.h"

static int rtl837x_phy_bits_read_c45(struct realtek_priv *priv, int phy,
		int devad, int reg, u16 mask, u16 *value)
{
	u16 data;
	int ret;

	ret = rtl837x_phy_read_c45(priv, phy, devad, reg, &data);
	if (!ret)
		*value = (data & mask) >> __ffs(mask);
	return ret;
}

static int rtl837x_phy_bits_write_c45(struct realtek_priv *priv, int phy,
		int devad, int reg, u16 mask, u16 value)
{
	u16 data;
	int ret;

	ret = rtl837x_phy_read_c45(priv, phy, devad, reg, &data);
	if (ret)
		return ret;
	data = (data & ~mask) | ((value << __ffs(mask)) & mask);
	return rtl837x_phy_write_c45(priv, phy, devad, reg, data);
}

/* Pinned separately, including the original copyright and data. */
#include "rtl837x_v008.inc"

int rtl837x_7299_init_phys(struct realtek_priv *priv)
{
	u16 rev;
	int ret;

	if (!of_machine_is_compatible("tplink,tl-7dr7299-v1"))
		return 0;

	ret = rtl837x_get_chip_ver(priv, &rev);
	if (ret || rev != 2)
		return ret;

	/* DW8051 ready, then the same two phases on the four internal PHYs
	 * as the working v1 image. Do this before registering the PHY bus.
	 */
	ret = rtl837x_reg_bits_write(priv, 0x6040, BIT(0), 1);
	if (ret)
		return ret;
	ret = patch_phys_v008(priv, GENMASK(7, 4));
	if (ret)
		return ret;
	return patch_phys_v008_rls_lockmain(priv, GENMASK(7, 4));
}
