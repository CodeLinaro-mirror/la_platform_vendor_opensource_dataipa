// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2017-2021, The Linux Foundation. All rights reserved.
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <linux/debugfs.h>
#include <linux/kernel.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/seq_file.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>
#include "ipa_i.h"
#include "ipahal.h"
#include "ipahal_hw_stats.h"
#define IPA_MAX_MSG_LEN 4096
#define IPA_INIT_DROP_STATS_MAX_CMD_NUM (IPA_EP_ARR_SIZE + 3)
#define IPA_INIT_TETH_STATS_MAX_CMD_NUM (IPA_EP_ARR_SIZE + 5)
#define IPA_INIT_QUOTA_STATS_MAX_CMD_NUM (IPA_EP_ARR_SIZE + 3)
#define IPA_INIT_NAT_CT_STATS_MAX_CMD_NUM 15
#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
#define IPA_TETH_STATS_WA_REG_IDX 2
#define IPA_TETH_STATS_WA_DUMMY_SRC_MASK 0xFFFFFFFF
#define IPA_TETH_STATS_WA_MAX_DST_PAIRS 33
#endif
#define IPV6_MAX_COUNTERS_BMSK (0xffff0000)
#define IPV6_MAX_COUNTERS_SHFT (0x10)
#define IPV4_MAX_COUNTERS_BMSK (0xffff)
#define IPV4_MAX_COUNTERS_SHFT (0x0)

static char dbg_buff[IPA_MAX_MSG_LEN];

extern struct work_struct update_drop_stats_work;
static inline u32 ipa_hw_stats_get_ep_bit_n_idx(enum ipa_client_type client,
	u32 *reg_idx)
{
	int ep = ipa_get_ep_mapping(client);

	if (ep == IPA_EP_NOT_ALLOCATED)
		return 0;

	*reg_idx = ipahal_get_ep_reg_idx(ep);
	return ipahal_get_ep_bit(ep);
}

/* Register all ETH CONS pipes (BE + QoS DL) across emac0/emac1/emac2 as destinations for WLAN -> ETH (LAN2LAN) tethering stats. */
static void ipa_hw_stats_add_eth_cons(
	struct ipa_teth_stats_endpoints *teth_stats_init, int ep_index)
{
	static const enum ipa_client_type eth_cons[] = {
		IPA_CLIENT_ETHERNET_CONS,
		IPA_CLIENT_ETHERNET2_CONS,
		IPA_CLIENT_ETHERNET3_CONS,
		IPA_CLIENT_ETHERNET_QOS_CONS,
		IPA_CLIENT_ETHERNET_QOS2_CONS,
		IPA_CLIENT_ETHERNET2_QOS_CONS,
		IPA_CLIENT_ETHERNET2_QOS2_CONS,
		IPA_CLIENT_ETHERNET3_QOS_CONS,
		IPA_CLIENT_ETHERNET3_QOS2_CONS,
	};
	u32 reg_idx, mask;
	int i;

	for (i = 0; i < ARRAY_SIZE(eth_cons); i++) {
		mask = ipa_hw_stats_get_ep_bit_n_idx(eth_cons[i], &reg_idx);
		if (mask)
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
	}
}

/* Register the WLAN CONS pipes as destinations for ETH -> WLAN (LAN2LAN) tethering stats. */
static void ipa_hw_stats_add_wlan_cons(
	struct ipa_teth_stats_endpoints *teth_stats_init, int ep_index)
{
	static const enum ipa_client_type wlan_cons[] = {
		IPA_CLIENT_WLAN1_CONS,
		IPA_CLIENT_WLAN2_CONS,
	};
	u32 reg_idx, mask;
	int i;

	for (i = 0; i < ARRAY_SIZE(wlan_cons); i++) {
		mask = ipa_hw_stats_get_ep_bit_n_idx(wlan_cons[i], &reg_idx);
		if (mask)
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
	}
}

/* Register the other EMACs' CONS pipes (BE + QoS DL) as destinations for
 * ETH -> ETH (ETH WAN) tethering stats. @inst is the producer's EMAC.
 * v7.0+ only: older targets have one EMAC and a much smaller SRAM partition.
 */
static void ipa_hw_stats_add_eth_peer_cons(
	struct ipa_teth_stats_endpoints *teth_stats_init, int ep_index, int inst)
{
	static const enum ipa_client_type eth_cons[][3] = {
		{ IPA_CLIENT_ETHERNET_CONS, IPA_CLIENT_ETHERNET_QOS_CONS,
		  IPA_CLIENT_ETHERNET_QOS2_CONS },
		{ IPA_CLIENT_ETHERNET2_CONS, IPA_CLIENT_ETHERNET2_QOS_CONS,
		  IPA_CLIENT_ETHERNET2_QOS2_CONS },
		{ IPA_CLIENT_ETHERNET3_CONS, IPA_CLIENT_ETHERNET3_QOS_CONS,
		  IPA_CLIENT_ETHERNET3_QOS2_CONS },
	};
	u32 reg_idx, mask;
	int i, j;

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v7_0)
		return;

	for (i = 0; i < ARRAY_SIZE(eth_cons); i++) {
		if (i == inst)
			continue;
		for (j = 0; j < ARRAY_SIZE(eth_cons[i]); j++) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(eth_cons[i][j],
				&reg_idx);
			if (mask)
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
		}
	}
}

/* ETH-header-byte is meaningful only on pipes that carry L2 frames
 * (Ethernet/WLAN).
 */
static bool ipa_hw_stats_ep_is_l2(int ep)
{
	enum ipa_client_type client;

	if (IPA_CLIENT_IS_ETH_PROD(ep) || IPA_CLIENT_IS_ETH_CONS_PIPE(ep) ||
		IPA_CLIENT_IS_WLAN_PROD(ep))
		return true;

	/*
	 * WLAN CONS (incl. QoS DL) has no ep-indexed macro; translate the ep
	 * index to a client enum for these checks only.
	 */
	client = ipa3_get_client_by_pipe(ep);
	if (IPA_CLIENT_IS_WLAN_CONS(client) || IPA_CLIENT_IS_WLAN_QOS_CONS(client))
		return true;

	return false;
}

static bool ipa_hw_stats_add_lan_cons(
	struct ipa_teth_stats_endpoints *teth_stats_init, int ep_index)
{
	static const enum ipa_client_type lan_cons[] = {
		IPA_CLIENT_USB_CONS,
		IPA_CLIENT_USB2_CONS,
		IPA_CLIENT_WLAN1_CONS,
		IPA_CLIENT_WLAN2_CONS,
		IPA_CLIENT_WLAN3_CONS,
		IPA_CLIENT_WLAN4_CONS,
		IPA_CLIENT_WLAN1_QOS_CONS,
		IPA_CLIENT_WLAN2_QOS_CONS,
		IPA_CLIENT_WLAN3_QOS_CONS,
		IPA_CLIENT_WLAN4_QOS_CONS,
		IPA_CLIENT_ETHERNET_CONS,
		IPA_CLIENT_ETHERNET2_CONS,
		IPA_CLIENT_ETHERNET3_CONS,
		IPA_CLIENT_ETHERNET_QOS_CONS,
		IPA_CLIENT_ETHERNET_QOS2_CONS,
		IPA_CLIENT_ETHERNET2_QOS_CONS,
		IPA_CLIENT_ETHERNET2_QOS2_CONS,
		IPA_CLIENT_ETHERNET3_QOS_CONS,
		IPA_CLIENT_ETHERNET3_QOS2_CONS,
	};
	bool has_cons = false;
	u32 reg_idx;
	int ep;
	int i;

	for (i = 0; i < ARRAY_SIZE(lan_cons); i++) {
		ep = ipa_get_ep_mapping(lan_cons[i]);
		if (ep == IPA_EP_NOT_ALLOCATED)
			continue;

		reg_idx = ipahal_get_ep_reg_idx(ep);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] |=
			ipahal_get_ep_bit(ep);
		has_cons = true;
	}

	return has_cons;
}

int ipa_hw_stats_init(void)
{
	int ret = 0, ep_index;
	struct ipa_teth_stats_endpoints *teth_stats_init;
	u32 reg_idx;
	u32 mask = 0;

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v4_0)
		return 0;

	/*
	 * The tethering caches grew with the IPA7 Non-IP accounting fields.
	 * Avoid requiring a large physically-contiguous allocation at boot.
	 */
	ipa3_ctx->hw_stats = kvzalloc(sizeof(*ipa3_ctx->hw_stats),
		GFP_KERNEL);
	if (!ipa3_ctx->hw_stats) {
		IPAERR("mem allocated failed!\n");
		return -ENOMEM;
	}

	/* initialize stats here */
	ipa3_ctx->hw_stats->enabled = true;

	/* for IPA_HW_v5_0, reserved teth_stats sram for flt-tbls */
	if (ipa3_ctx->ipa_hw_type == IPA_HW_v5_0)
		return 0;

	teth_stats_init = kzalloc(sizeof(*teth_stats_init), GFP_KERNEL);
	if (!teth_stats_init) {
		IPAERR("mem allocated failed!\n");
		kvfree(ipa3_ctx->hw_stats);
		ipa3_ctx->hw_stats = NULL;
		return -ENOMEM;
	}
	/* enable prod mask */
	if (ipa3_ctx->platform_type == IPA_PLAT_TYPE_APQ) {
		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_MHI_PRIME_TETH_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] = mask;

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_USB_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] |= mask;

		if (ipa3_ctx->ipa_wdi3_over_gsi) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WLAN2_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		} else {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WLAN1_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_WIGIG_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] |= mask;

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_MHI_PRIME_TETH_PROD,
			&reg_idx)) {
			ep_index = ipa_get_ep_mapping(
				IPA_CLIENT_MHI_PRIME_TETH_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG1_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG3_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG4_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}
	} else if (ipa3_ctx->ipa_hw_type >= IPA_HW_v6_0) {
		mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_Q6_WAN_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] = mask;

		mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_USB_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] |= mask;

		if (ipa3_ctx->ipa_wdi3_over_gsi) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WLAN2_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		} else {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WLAN1_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_DL_NLO_DATA_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_1) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_DL_NLO_LL_DATA_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] |= mask;

		if (ipa3_ctx->ipa_config_is_auto) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET_PROD1,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET_PROD2,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET_PROD3,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		} else {
			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET2_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET_PROD1,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;

			/* QoS UL producers were never added here, so their
			 * teth-stats bit was never set and UL stats stayed at 0.
			 */
			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET_QOS_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET2_QOS_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_ETHERNET3_QOS_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		ep_index = ipa_get_ep_mapping(IPA_CLIENT_APPS_LAN_PROD);
		if (ep_index != IPA_EP_NOT_ALLOCATED &&
			ipa_hw_stats_add_lan_cons(teth_stats_init, ep_index)) {
			reg_idx = ipahal_get_ep_reg_idx(ep_index);
			teth_stats_init->prod_mask[reg_idx] |=
				ipahal_get_ep_bit(ep_index);
		}

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_PROD,
			&reg_idx)) {
			ep_index = ipa_get_ep_mapping(IPA_CLIENT_Q6_WAN_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			/* QoS (DL) pipes on EMAC0, mirroring the ETHERNET_CONS
			 * BE pipe above. */
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_QOS_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_QOS2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;

			if (ipa3_ctx->ipa_config_is_auto) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS1,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS2,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS3,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS4,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_LOW_LAT_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				/* QoS (DL) pipes so DL QoS teth stats are counted,
				 * mirroring the ETHERNET2_CONS BE pipe above. */
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_QOS_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_QOS2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			}
		}

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_DL_NLO_DATA_PROD,
			&reg_idx) && (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5)) {
			ep_index = ipa_get_ep_mapping(
				IPA_CLIENT_Q6_DL_NLO_DATA_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			/* QoS (DL) pipes on EMAC0, mirroring the ETHERNET_CONS
			 * BE pipe above. */
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_QOS_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_QOS2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;

			if (ipa3_ctx->ipa_config_is_auto) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS1,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS2,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS3,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS4,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_LOW_LAT_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				/* QoS (DL) pipes so DL QoS teth stats are counted,
				 * mirroring the ETHERNET2_CONS BE pipe above. */
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_QOS_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_QOS2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			}
		}

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_DL_NLO_LL_DATA_PROD,
			&reg_idx) && (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0)) {
			ep_index = ipa_get_ep_mapping(
					IPA_CLIENT_Q6_DL_NLO_LL_DATA_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			/* QoS (DL) pipes on EMAC0, mirroring the ETHERNET_CONS
			 * BE pipe above. */
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_QOS_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_QOS2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;

			if (ipa3_ctx->ipa_config_is_auto) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS1,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS2,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS3,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_CONS4,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET_LOW_LAT_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				/* QoS (DL) pipes so DL QoS teth stats are counted,
				 * mirroring the ETHERNET2_CONS BE pipe above. */
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_QOS_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_ETHERNET2_QOS2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			}
		}
	} else {
		mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_Q6_WAN_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] = mask;

		mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_USB_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] |= mask;

		if (ipa3_ctx->ipa_wdi3_over_gsi) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WLAN2_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		} else {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WLAN1_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(IPA_CLIENT_WIGIG_PROD,
			&reg_idx);
		teth_stats_init->prod_mask[reg_idx] |= mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_DL_NLO_DATA_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_1) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_DL_NLO_LL_DATA_PROD,
				&reg_idx);
			teth_stats_init->prod_mask[reg_idx] |= mask;
		}

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_PROD,
			&reg_idx)) {
			ep_index = ipa_get_ep_mapping(IPA_CLIENT_Q6_WAN_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG1_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG3_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG4_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_DL_NLO_DATA_PROD,
			&reg_idx) && (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5)) {
			ep_index = ipa_get_ep_mapping(
				IPA_CLIENT_Q6_DL_NLO_DATA_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG1_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG3_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG4_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		if (ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_DL_NLO_LL_DATA_PROD,
			&reg_idx) && (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0)) {
			ep_index = ipa_get_ep_mapping(
					IPA_CLIENT_Q6_DL_NLO_LL_DATA_PROD);
			if (ep_index == IPA_EP_NOT_ALLOCATED) {
				IPAERR("Invalid client.\n");
				ret = -EINVAL;
				goto fail_free_stats_ctx;
			}
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

			if (ipa3_ctx->ipa_wdi3_over_gsi) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN2_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			} else {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_WLAN1_CONS,
					&reg_idx);
				teth_stats_init->dst_ep_mask[ep_index][reg_idx]
					|= mask;
			}

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG1_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG2_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG3_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_WIGIG4_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_USB_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_USB_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		/* enable additional pipe monitoring for pcie modem */
		if (ipa3_ctx->platform_type == IPA_PLAT_TYPE_APQ) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_MHI_PRIME_TETH_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		} else if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_WLAN1_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_WLAN1_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		/* enable additional pipe monitoring for pcie modem*/
		if (ipa3_ctx->platform_type == IPA_PLAT_TYPE_APQ) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_MHI_PRIME_TETH_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		} else if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable WLAN -> emac0/emac1/emac2 (LAN2LAN) tethering stats. */
		ipa_hw_stats_add_eth_cons(teth_stats_init, ep_index);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_WLAN2_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_WLAN2_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		/* enable additional pipe monitoring for pcie modem*/
		if (ipa3_ctx->platform_type == IPA_PLAT_TYPE_APQ) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_MHI_PRIME_TETH_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		} else if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable WLAN -> emac0/emac1/emac2 (LAN2LAN) tethering stats. */
		ipa_hw_stats_add_eth_cons(teth_stats_init, ep_index);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_WIGIG_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_WIGIG_PROD);
		if (ep_index == -1) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		/* enable additional pipe monitoring for pcie modem */
		if (ipa3_ctx->platform_type == IPA_PLAT_TYPE_APQ) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_MHI_PRIME_TETH_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		} else if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable ETH -> WLAN (LAN2LAN) tethering stats */
		ipa_hw_stats_add_wlan_cons(teth_stats_init, ep_index);

		/* ETH -> ETH (ETH WAN) tethering stats */
		ipa_hw_stats_add_eth_peer_cons(teth_stats_init, ep_index, 0);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET2_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET2_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable ETH -> WLAN (LAN2LAN) tethering stats */
		ipa_hw_stats_add_wlan_cons(teth_stats_init, ep_index);

		/* ETH -> ETH (ETH WAN) tethering stats */
		ipa_hw_stats_add_eth_peer_cons(teth_stats_init, ep_index, 1);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET_QOS_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET_QOS_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* ETH -> ETH (ETH WAN) tethering stats */
		ipa_hw_stats_add_eth_peer_cons(teth_stats_init, ep_index, 0);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET2_QOS_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET2_QOS_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* ETH -> ETH (ETH WAN) tethering stats */
		ipa_hw_stats_add_eth_peer_cons(teth_stats_init, ep_index, 1);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET3_QOS_PROD,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET3_QOS_PROD);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* ETH -> ETH (ETH WAN) tethering stats */
		ipa_hw_stats_add_eth_peer_cons(teth_stats_init, ep_index, 2);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET_PROD1,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET_PROD1);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable ETH -> WLAN (LAN2LAN) tethering stats */
		ipa_hw_stats_add_wlan_cons(teth_stats_init, ep_index);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET_PROD2,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET_PROD2);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable ETH -> WLAN (LAN2LAN) tethering stats */
		ipa_hw_stats_add_wlan_cons(teth_stats_init, ep_index);
	}

	if (ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_ETHERNET_PROD3,
		&reg_idx)) {
		ep_index = ipa_get_ep_mapping(IPA_CLIENT_ETHERNET_PROD3);
		if (ep_index == IPA_EP_NOT_ALLOCATED) {
			IPAERR("Invalid client.\n");
			ret = -EINVAL;
			goto fail_free_stats_ctx;
		}

		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_Q6_WAN_CONS,
			&reg_idx);
		teth_stats_init->dst_ep_mask[ep_index][reg_idx] = mask;

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_Q6_UL_NLO_DATA_CONS,
				&reg_idx);
			teth_stats_init->dst_ep_mask[ep_index][reg_idx] |= mask;
		}

		/* enable ETH -> WLAN (LAN2LAN) tethering stats */
		ipa_hw_stats_add_wlan_cons(teth_stats_init, ep_index);
	}

	ret = ipa_init_teth_stats(teth_stats_init);
	if (ret != 0) {
		IPAERR("init teth stats fails\n");
		goto fail_free_stats_ctx;
	}

	ipa3_ctx->hw_stats->teth_stats_enabled = true;
	kfree(teth_stats_init);
	return ret;

fail_free_stats_ctx:
	kfree(teth_stats_init);
	kvfree(ipa3_ctx->hw_stats);
	ipa3_ctx->hw_stats = NULL;
	return ret;
}

static void ipa_close_coal_frame(struct ipahal_imm_cmd_pyld **coal_cmd_pyld)
{
	int i;
	struct ipahal_reg_valmask valmask;
	struct ipahal_imm_cmd_register_write reg_write_coal_close;
	u32 offset = 0;

	i = ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS);
	reg_write_coal_close.skip_pipeline_clear = false;
	reg_write_coal_close.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	if (ipa3_ctx->ipa_hw_type < IPA_HW_v5_0)
		offset = ipahal_get_reg_ofst(
			IPA_AGGR_FORCE_CLOSE);
	else
		offset = ipahal_get_ep_reg_offset(
			IPA_AGGR_FORCE_CLOSE_n, i);
	reg_write_coal_close.offset = offset;
	ipahal_get_aggr_force_close_valmask(i, &valmask);
	reg_write_coal_close.value = valmask.val;
	reg_write_coal_close.value_mask = valmask.mask;
	*coal_cmd_pyld = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write_coal_close, false);
}

static bool ipa_validate_quota_stats_sram_size(u32 needed_len)
{
	u32 sram_size;

	/* Starting IPA4.5 Quota stats is split between Q6 and AP */

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v4_5) {
		IPAERR("Not supported ipa_ver=%d\n", ipa3_ctx->ipa_hw_type);
		return false;
	}

	sram_size = IPA_MEM_PART(stats_quota_ap_size);
	if (needed_len > sram_size) {
		IPAERR("SRAM partition too small: %u needed %u\n",
			sram_size, needed_len);
		return false;
	}

	return true;
}

int ipa_init_quota_stats(u32 *pipe_bitmask)
{
	struct ipahal_stats_init_pyld *pyld;
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld;
	struct ipahal_imm_cmd_register_write quota_base = {0};
	struct ipahal_imm_cmd_pyld *quota_base_pyld;
	struct ipahal_imm_cmd_register_write quota_mask = {0};
	struct ipahal_imm_cmd_pyld *quota_mask_pyld[IPA_EP_ARR_SIZE] = {0};
	struct ipahal_imm_cmd_pyld *coal_cmd_pyld = NULL;
	struct ipa3_desc desc[IPA_INIT_QUOTA_STATS_MAX_CMD_NUM] = { {0} };
	dma_addr_t dma_address;
	int ret;
	int num_cmd = 0;
	int ipa_ep_idx = IPA_EP_NOT_ALLOCATED;
	int i;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	if (!pipe_bitmask)
		return -EPERM;

	/* reset driver's cache */
	memset(&ipa3_ctx->hw_stats->quota, 0, sizeof(ipa3_ctx->hw_stats->quota));
	for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
		ipa3_ctx->hw_stats->quota.init.enabled_bitmask[i] =
			pipe_bitmask[i];
		IPADBG_LOW("pipe_bitmask[%d]=0x%x\n", i, pipe_bitmask[i]);
	}

	pyld = ipahal_stats_generate_init_pyld(IPAHAL_HW_STATS_QUOTA,
		&ipa3_ctx->hw_stats->quota.init, false);
	if (!pyld) {
		IPAERR("failed to generate pyld\n");
		return -EPERM;
	}

	if (!ipa_validate_quota_stats_sram_size(pyld->len)) {
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	dma_address = dma_map_single(ipa3_ctx->pdev,
		pyld->data,
		pyld->len,
		DMA_TO_DEVICE);
	if (dma_mapping_error(ipa3_ctx->pdev, dma_address)) {
		IPAERR("failed to DMA map\n");
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	ipa_ep_idx = ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS);
	if (ipa_ep_idx != IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&coal_cmd_pyld);
		if (!coal_cmd_pyld) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto unmap;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], coal_cmd_pyld);
		++num_cmd;
	}

	/* setting the registers and init the stats pyld are done atomically */
	quota_mask.skip_pipeline_clear = false;
	quota_mask.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	if (ipa3_ctx->ipa_hw_type < IPA_HW_v5_0) {
		quota_mask.offset = ipahal_get_reg_n_ofst(IPA_STAT_QUOTA_MASK_n,
			ipa3_ctx->ee);
		quota_mask.value = pipe_bitmask[0];
		quota_mask.value_mask = ~0;
		quota_mask_pyld[0] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_REGISTER_WRITE,
			&quota_mask, false);
		if (!quota_mask_pyld[0]) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_coal_cmd;
		}
		desc[num_cmd].opcode = quota_mask_pyld[0]->opcode;
		desc[num_cmd].pyld = quota_mask_pyld[0]->data;
		desc[num_cmd].len = quota_mask_pyld[0]->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		num_cmd++;
	} else {
		for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
			quota_mask.value = pipe_bitmask[i];
			quota_mask.value_mask = ~0;
			quota_mask.offset = ipahal_get_reg_nk_offset(
				IPA_STAT_QUOTA_MASK_EE_n_REG_k,
				ipa3_ctx->ee, i);
			quota_mask_pyld[i] = ipahal_construct_imm_cmd(
				IPA_IMM_CMD_REGISTER_WRITE,
				&quota_mask, false);
			if (!quota_mask_pyld[i]) {
				int j;

				IPAERR(
					"failed to construct register_write imm cmd\n"
				);
				for (j = i - 1; j >= 0; j--)
					ipahal_destroy_imm_cmd(
						quota_mask_pyld[j]);
				ret = -ENOMEM;
				goto destroy_coal_cmd;
			}
			desc[num_cmd].opcode = quota_mask_pyld[i]->opcode;
			desc[num_cmd].pyld = quota_mask_pyld[i]->data;
			desc[num_cmd].len = quota_mask_pyld[i]->len;
			desc[num_cmd].type = IPA_IMM_CMD_DESC;
			num_cmd++;
		}
	}

	quota_base.skip_pipeline_clear = false;
	quota_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	quota_base.offset = ipahal_get_reg_n_ofst(IPA_STAT_QUOTA_BASE_n,
		ipa3_ctx->ee);
	quota_base.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(stats_quota_ap_ofst);
	quota_base.value_mask = ~0;
	quota_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&quota_base, false);
	if (!quota_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_quota_mask;
	}
	desc[num_cmd].opcode = quota_base_pyld->opcode;
	desc[num_cmd].pyld = quota_base_pyld->data;
	desc[num_cmd].len = quota_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	cmd.size = pyld->len;
	cmd.system_addr = dma_address;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(stats_quota_ap_ofst);
	cmd_pyld = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_quota_base;
	}
	desc[num_cmd].opcode = cmd_pyld->opcode;
	desc[num_cmd].pyld = cmd_pyld->data;
	desc[num_cmd].len = cmd_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ret = 0;

destroy_imm:
	ipahal_destroy_imm_cmd(cmd_pyld);
destroy_quota_base:
	ipahal_destroy_imm_cmd(quota_base_pyld);
destroy_quota_mask:
	for (i = 0; i < IPA_EP_ARR_SIZE; i++)
		if (quota_mask_pyld[i])
			ipahal_destroy_imm_cmd(quota_mask_pyld[i]);
destroy_coal_cmd:
	ipahal_destroy_imm_cmd(coal_cmd_pyld);
unmap:
	dma_unmap_single(ipa3_ctx->pdev, dma_address, pyld->len, DMA_TO_DEVICE);
destroy_init_pyld:
	ipahal_destroy_stats_init_pyld(pyld);
	return ret;
}

int ipa_get_quota_stats(struct ipa_quota_stats_all *out)
{
	int i;
	int ret;
	struct ipahal_stats_get_offset_quota get_offset = { { 0 } };
	struct ipahal_stats_offset offset = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld[2];
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc[2];
	struct ipahal_stats_quota_all *stats;
	int num_cmd = 0;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	memset(desc, 0, sizeof(desc));
	memset(cmd_pyld, 0, sizeof(cmd_pyld));

	get_offset.init = ipa3_ctx->hw_stats->quota.init;
	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_QUOTA, &get_offset,
		&offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		return ret;
	}

	IPADBG_LOW("offset = %d size = %d\n", offset.offset, offset.size);

	if (offset.size == 0)
		return 0;

	mem.size = offset.size;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev,
		mem.size,
		&mem.phys_base,
		GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory");
		return ret;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&cmd_pyld[num_cmd]);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto free_dma_mem;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	cmd.is_read = true;
	cmd.clear_after_read = true;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(stats_quota_ap_ofst) + offset.offset;
	cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld[num_cmd]) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto free_dma_mem;
	}
	ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
	++num_cmd;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	stats = kzalloc(sizeof(*stats), GFP_KERNEL);
	if (!stats) {
		ret = -ENOMEM;
		goto destroy_imm;
	}

	ret = ipahal_parse_stats(IPAHAL_HW_STATS_QUOTA,
		&ipa3_ctx->hw_stats->quota.init, mem.base, stats);
	if (ret) {
		IPAERR("failed to parse stats (error %d)\n", ret);
		goto free_stats;
	}

	/*
	 * update driver cache.
	 * the stats were read from hardware with clear_after_read meaning
	 * hardware stats are 0 now
	 */
	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx;

		ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == IPA_EP_NOT_ALLOCATED || ep_idx >= ipa3_get_max_num_pipes())
			continue;

		if (ipa3_ctx->ep[ep_idx].client != i)
			continue;

		ipa3_ctx->hw_stats->quota.stats.client[ep_idx].num_ipv4_bytes +=
			stats->stats[ep_idx].num_ipv4_bytes;
		ipa3_ctx->hw_stats->quota.stats.client[ep_idx].num_ipv4_pkts +=
			stats->stats[ep_idx].num_ipv4_pkts;
		ipa3_ctx->hw_stats->quota.stats.client[ep_idx].num_ipv6_bytes +=
			stats->stats[ep_idx].num_ipv6_bytes;
		ipa3_ctx->hw_stats->quota.stats.client[ep_idx].num_ipv6_pkts +=
			stats->stats[ep_idx].num_ipv6_pkts;
	}

	/* copy results to out parameter */
	if (out)
		*out = ipa3_ctx->hw_stats->quota.stats;
	ret = 0;
free_stats:
	kfree(stats);
destroy_imm:
	for (i = 0; i < num_cmd; i++)
		ipahal_destroy_imm_cmd(cmd_pyld[i]);
free_dma_mem:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
	return ret;

}

int ipa_reset_quota_stats(enum ipa_client_type client)
{
	int ret;
	struct ipa_quota_stats *stats;
	int ep_idx;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	if (client >= IPA_CLIENT_MAX) {
		IPAERR("invalid client %d\n", client);
		return -EINVAL;
	}

	/* reading stats will reset them in hardware */
	ret = ipa_get_quota_stats(NULL);
	if (ret) {
		IPAERR("ipa_get_quota_stats failed %d\n", ret);
		return ret;
	}

	ep_idx = ipa_get_ep_mapping(client);
	if(ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to reset quota stats\n");
		return -EFAULT;
	}
	/* reset driver's cache */
	stats = &ipa3_ctx->hw_stats->quota.stats.client[ep_idx];
	memset(stats, 0, sizeof(*stats));
	return 0;
}

int ipa_reset_all_quota_stats(void)
{
	int ret;
	struct ipa_quota_stats_all *stats;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	/* reading stats will reset them in hardware */
	ret = ipa_get_quota_stats(NULL);
	if (ret) {
		IPAERR("ipa_get_quota_stats failed %d\n", ret);
		return ret;
	}

	/* reset driver's cache */
	stats = &ipa3_ctx->hw_stats->quota.stats;
	memset(stats, 0, sizeof(*stats));
	return 0;
}

int ipa_init_teth_stats(struct ipa_teth_stats_endpoints *in)
{
	struct ipahal_stats_init_pyld *pyld;
	struct ipahal_stats_init_pyld *cfg_pyld = NULL;
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cfg_cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld;
	struct ipahal_imm_cmd_pyld *cfg_cmd_pyld = NULL;
	struct ipahal_imm_cmd_register_write teth_base = {0};
	struct ipahal_imm_cmd_register_write teth_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *teth_base_pyld;
	struct ipahal_imm_cmd_pyld *teth_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write teth_mask = { 0 };
	struct ipahal_imm_cmd_pyld *teth_mask_pyld[IPA_EP_ARR_SIZE] = {0};
	struct ipahal_imm_cmd_pyld *coal_cmd_pyld = NULL;
	struct ipa3_desc *desc;
	dma_addr_t dma_address;
	dma_addr_t cfg_dma_address = 0;
	int ret;
	int i, j;
	int reg_idx;
	int num_cmd = 0;
#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
	bool teth_stats_wa = ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0;
#endif

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	//can use IPA_INIT_TETH_STATS_MAX_CMD_NUM or just count num_cmd++
	desc = kcalloc(IPA_INIT_TETH_STATS_MAX_CMD_NUM, sizeof(struct ipa3_desc), GFP_KERNEL);
	if (!desc)
		return -ENOMEM;

	if (!in || (!in->prod_mask[0] && !in->prod_mask[1])) {
		IPAERR("invalid params\n");
		kfree(desc);
		return -EINVAL;
	}

#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
	if (teth_stats_wa &&
		(!in->prod_mask[0] || in->prod_mask[1] || in->prod_mask[2])) {
		IPAERR("invalid producer masks for QCTDD12730570 WA\n");
		kfree(desc);
		return -EINVAL;
	}
#endif

	reg_idx = 0;
	for (i = 0; i < IPA7_PIPES_NUM; i++) {
		if (i > 0 && !(i % IPA_STATS_MAX_PIPE_BIT)) {
			reg_idx++;
		}
		if (in->prod_mask[reg_idx] & ipahal_get_ep_bit(i)) {
			bool has_cons = false;
#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
			u32 destination_count = 0;

			if (teth_stats_wa && (in->dst_ep_mask[i][0] ||
				(in->dst_ep_mask[i][IPA_TETH_STATS_WA_REG_IDX] &
				 GENMASK(31, IPA7_PIPES_NUM %
					 IPA_STATS_MAX_PIPE_BIT)))) {
				IPAERR("prod %d has invalid cons range for QCTDD12730570 WA\n",
					i);
				kfree(desc);
				return -EINVAL;
			}
#endif

			for (j = 0; j < IPA_EP_ARR_SIZE; j++) {
				if (in->dst_ep_mask[i][j]) {
					has_cons = true;
#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
					if (teth_stats_wa)
						destination_count +=
							hweight32(in->dst_ep_mask[i][j]);
#endif
				}
			}
			if (!has_cons) {
				IPAERR("prod %d doesn't have cons\n", i);
				kfree(desc);
				return -EINVAL;
			}
#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
			/*
			 * The HW WA for QCTDD12730570 guarantees the validated CFG
			 * read depth for up to 33 destination pairs. Reject larger
			 * topologies to avoid incorrect counter addressing.
			 */
			if (teth_stats_wa &&
				destination_count > IPA_TETH_STATS_WA_MAX_DST_PAIRS) {
				IPAERR("prod %d has %u cons, max is %u\n", i,
					destination_count,
					IPA_TETH_STATS_WA_MAX_DST_PAIRS);
				kfree(desc);
				return -EINVAL;
			}
#endif
		}
	}

	IPADBG("logical producer masks: [0x%x][0x%x][0x%x]\n",
		in->prod_mask[0], in->prod_mask[1], in->prod_mask[2]);

	/* reset driver's cache */
	memset(&ipa3_ctx->hw_stats->teth.init, 0,
		sizeof(ipa3_ctx->hw_stats->teth.init));
	for (i = 0; i < ipa3_get_max_num_pipes(); i++) {
		memset(&ipa3_ctx->hw_stats->teth.prod_stats_sum[i], 0,
			sizeof(ipa3_ctx->hw_stats->teth.prod_stats_sum[i]));
		memset(&ipa3_ctx->hw_stats->teth.prod_stats[i], 0,
			sizeof(ipa3_ctx->hw_stats->teth.prod_stats[i]));
	}
	for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
		ipa3_ctx->hw_stats->teth.init.prod_bitmask[i] = in->prod_mask[i];
	}

	memcpy(ipa3_ctx->hw_stats->teth.init.cons_bitmask, in->dst_ep_mask,
		sizeof(ipa3_ctx->hw_stats->teth.init.cons_bitmask));

	/*
	 * IPA 7.0+: enable ETH-header-byte counting for every enabled L2 pipe.
	 * The product allocation retains the established IP-only policy, so leave
	 * every Non-IP bit clear and keep all counter entries at the 24B stride.
	 * The HAL still supports mixed stride when a future allocation enables it.
	 */
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
		for (i = 0; i < IPA7_PIPES_NUM; i++) {
			u32 ep_reg_idx = ipahal_get_ep_reg_idx(i);
			u32 ep_bit = ipahal_get_ep_bit(i);
			bool is_prod = in->prod_mask[ep_reg_idx] & ep_bit;
			bool is_cons = false;

			if (!is_prod) {
				for (j = 0; j < IPA7_PIPES_NUM; j++) {
					if (in->dst_ep_mask[j][ep_reg_idx] &
						ep_bit) {
						is_cons = true;
						break;
					}
				}
			}
			if ((is_prod || is_cons) && ipa_hw_stats_ep_is_l2(i)) {
				ipa3_ctx->hw_stats->teth.init.eth_bitmask[
					ep_reg_idx] |= ep_bit;
			}
		}
	}

	pyld = ipahal_stats_generate_init_pyld(IPAHAL_HW_STATS_TETHERING,
		&ipa3_ctx->hw_stats->teth.init, false);
	if (!pyld) {
		IPAERR("failed to generate pyld\n");
		kfree(desc);
		return -EPERM;
	}

	if (pyld->len > IPA_MEM_PART(stats_tethering_size)) {
		IPAERR("SRAM partition too small: %d needed %d\n",
			IPA_MEM_PART(stats_tethering_size), pyld->len);
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	dma_address = dma_map_single(ipa3_ctx->pdev,
		pyld->data,
		pyld->len,
		DMA_TO_DEVICE);
	if (dma_mapping_error(ipa3_ctx->pdev, dma_address)) {
		IPAERR("failed to DMA map\n");
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	/*
	 * IPA 7.0+: the ETH-header-byte / Non-IP config bits live in a separate
	 * SRAM region (stats_tethering_cfg), so they need their own payload and
	 * DMA mapping, written alongside the counter programming below.
	 */
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
		cfg_pyld = ipahal_stats_generate_teth_cfg_pyld(
			&ipa3_ctx->hw_stats->teth.init, false);
		if (!cfg_pyld) {
			IPAERR("failed to generate teth cfg pyld\n");
			ret = -EPERM;
			goto unmap;
		}

		if (cfg_pyld->len > IPA_MEM_PART(stats_tethering_cfg_size)) {
			IPAERR("CFG SRAM partition too small: %d needed %d\n",
				IPA_MEM_PART(stats_tethering_cfg_size),
				cfg_pyld->len);
			ret = -EPERM;
			goto destroy_cfg_pyld;
		}

		cfg_dma_address = dma_map_single(ipa3_ctx->pdev,
			cfg_pyld->data,
			cfg_pyld->len,
			DMA_TO_DEVICE);
		if (dma_mapping_error(ipa3_ctx->pdev, cfg_dma_address)) {
			IPAERR("failed to DMA map teth cfg pyld\n");
			ret = -EPERM;
			goto destroy_cfg_pyld;
		}
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&coal_cmd_pyld);
		if (!coal_cmd_pyld) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto unmap_cfg;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], coal_cmd_pyld);
		++num_cmd;
	}

	/* setting the registers and init the stats pyld are done atomically */
	teth_mask.skip_pipeline_clear = false;
	teth_mask.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	teth_mask.value_mask = ~0;
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0) {
		for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
			teth_mask.offset = ipahal_get_reg_nk_offset(
				IPA_STAT_TETHERING_MASK_EE_n_REG_k,
				ipa3_ctx->ee, i);
			teth_mask.value = in->prod_mask[i];
#ifdef CONFIG_IPA_TETH_STATS_WA_QCTDD12730570
			/*
			 * HW WA for QCTDD12730570: program dummy sources in the
			 * hardware register only. Keep them out of the logical masks
			 * and SRAM payload used for query and reset processing.
			 */
			if (teth_stats_wa && i == IPA_TETH_STATS_WA_REG_IDX) {
				teth_mask.value = IPA_TETH_STATS_WA_DUMMY_SRC_MASK;
				IPADBG("programmed mask[%d]: 0x%x (HW WA for QCTDD12730570)\n",
					i,
					teth_mask.value);
			}
#endif
			teth_mask_pyld[i] = ipahal_construct_imm_cmd(
				IPA_IMM_CMD_REGISTER_WRITE,
				&teth_mask, false);
			if (!teth_mask_pyld[i]) {
				IPAERR(
				"failed to construct register_write imm cmd\n");
				for (j = i - 1; j >= 0; j--) {
					ipahal_destroy_imm_cmd(
						teth_mask_pyld[j]);
					teth_mask_pyld[j] = NULL;
				}
				ret = -ENOMEM;
				goto destroy_coal_cmd;
			}
			desc[num_cmd].opcode = teth_mask_pyld[i]->opcode;
			desc[num_cmd].pyld = teth_mask_pyld[i]->data;
			desc[num_cmd].len = teth_mask_pyld[i]->len;
			desc[num_cmd].type = IPA_IMM_CMD_DESC;
			++num_cmd;
		}

	} else {
		teth_mask.offset = ipahal_get_reg_n_ofst(
			IPA_STAT_TETHERING_MASK_n,
			ipa3_ctx->ee);
		teth_mask.value = in->prod_mask[0];
		teth_mask_pyld[0] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_REGISTER_WRITE,
			&teth_mask, false);
		if (!teth_mask_pyld[0]) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_coal_cmd;
		}
		desc[num_cmd].opcode = teth_mask_pyld[0]->opcode;
		desc[num_cmd].pyld = teth_mask_pyld[0]->data;
		desc[num_cmd].len = teth_mask_pyld[0]->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
	}

	teth_base.skip_pipeline_clear = false;
	teth_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	teth_base.offset = ipahal_get_reg_n_ofst(IPA_STAT_TETHERING_BASE_n,
		ipa3_ctx->ee);
	teth_base.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(stats_tethering_ofst);
	teth_base.value_mask = ~0;
	teth_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&teth_base, false);
	if (!teth_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_teth_mask;
	}
	desc[num_cmd].opcode = teth_base_pyld->opcode;
	desc[num_cmd].pyld = teth_base_pyld->data;
	desc[num_cmd].len = teth_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
		teth_cfg_base.skip_pipeline_clear = false;
		teth_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		teth_cfg_base.offset = ipahal_get_reg_n_ofst(IPA_STAT_TETHERING_CFG_BASE_n,
			ipa3_ctx->ee);
		teth_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(stats_tethering_cfg_ofst);
		teth_cfg_base.value_mask = ~0;
		teth_cfg_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&teth_cfg_base, false);
		if (!teth_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_teth_base;
		}
		desc[num_cmd].opcode = teth_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = teth_cfg_base_pyld->data;
		desc[num_cmd].len = teth_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
	}

	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	cmd.size = pyld->len;
	cmd.system_addr = dma_address;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(stats_tethering_ofst);
	cmd_pyld = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_teth_cfg_base;
	}
	desc[num_cmd].opcode = cmd_pyld->opcode;
	desc[num_cmd].pyld = cmd_pyld->data;
	desc[num_cmd].len = cmd_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
		cfg_cmd.is_read = false;
		cfg_cmd.skip_pipeline_clear = false;
		cfg_cmd.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		cfg_cmd.size = cfg_pyld->len;
		cfg_cmd.system_addr = cfg_dma_address;
		cfg_cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
				IPA_MEM_PART(stats_tethering_cfg_ofst);
		cfg_cmd_pyld = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_DMA_SHARED_MEM, &cfg_cmd, false);
		if (!cfg_cmd_pyld) {
			IPAERR("failed to construct cfg dma_shared_mem imm cmd\n");
			ret = -ENOMEM;
			goto destroy_imm;
		}
		desc[num_cmd].opcode = cfg_cmd_pyld->opcode;
		desc[num_cmd].pyld = cfg_cmd_pyld->data;
		desc[num_cmd].len = cfg_cmd_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
	}

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_cfg_imm;
	}

	ret = 0;

destroy_cfg_imm:
	ipahal_destroy_imm_cmd(cfg_cmd_pyld);
destroy_imm:
	ipahal_destroy_imm_cmd(cmd_pyld);
destroy_teth_cfg_base:
		ipahal_destroy_imm_cmd(teth_cfg_base_pyld);
destroy_teth_base:
		ipahal_destroy_imm_cmd(teth_base_pyld);
destroy_teth_mask:
	for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
		if (teth_mask_pyld[i])
			ipahal_destroy_imm_cmd(teth_mask_pyld[i]);
	}
destroy_coal_cmd:
	if (coal_cmd_pyld)
		ipahal_destroy_imm_cmd(coal_cmd_pyld);
unmap_cfg:
	if (cfg_pyld)
		dma_unmap_single(ipa3_ctx->pdev, cfg_dma_address, cfg_pyld->len,
			DMA_TO_DEVICE);
destroy_cfg_pyld:
	ipahal_destroy_stats_init_pyld(cfg_pyld);
unmap:
	dma_unmap_single(ipa3_ctx->pdev, dma_address, pyld->len, DMA_TO_DEVICE);
destroy_init_pyld:
	ipahal_destroy_stats_init_pyld(pyld);
	kfree(desc);
	return ret;
}

int ipa_get_teth_stats(void)
{
	int i, j;
	int prod_reg, cons_reg;
	int ret;
	struct ipahal_stats_get_offset_tethering get_offset;
	struct ipahal_stats_offset offset = {0};
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld[2];
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc[2];
	struct ipahal_stats_tethering_all *stats_all;
	struct ipa_hw_stats_teth *sw_stats;
	struct ipahal_stats_tethering *stats;
	struct ipa_quota_stats *quota_stats;
	struct ipahal_stats_init_tethering *init;
	int num_cmd = 0;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	sw_stats = &ipa3_ctx->hw_stats->teth;
	init = (struct ipahal_stats_init_tethering *)
			&ipa3_ctx->hw_stats->teth.init;

	memset(desc, 0, sizeof(desc));
	memset(cmd_pyld, 0, sizeof(cmd_pyld));
	memset(&get_offset, 0, sizeof(get_offset));

	get_offset.init = ipa3_ctx->hw_stats->teth.init;
	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_TETHERING, &get_offset,
		&offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		return ret;
	}

	IPADBG_LOW("offset = %d size = %d\n", offset.offset, offset.size);

	if (offset.size == 0)
		return 0;

	mem.size = offset.size;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev,
		mem.size,
		&mem.phys_base,
		GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory\n");
		return ret;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&cmd_pyld[num_cmd]);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto free_dma_mem;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	cmd.is_read = true;
	cmd.clear_after_read = true;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(stats_tethering_ofst) + offset.offset;
	cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld[num_cmd]) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
	++num_cmd;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	/*
	 * IPA 7.0 Non-IP counters can double stats_all's size (up to ~270KB);
	 * kvzalloc() avoids needing an order-7 contiguous allocation.
	 */
	stats_all = kvzalloc(sizeof(*stats_all), GFP_KERNEL);
	if (!stats_all) {
		IPADBG("failed to alloc memory\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}

	ret = ipahal_parse_stats(IPAHAL_HW_STATS_TETHERING,
		&ipa3_ctx->hw_stats->teth.init, mem.base, stats_all);
	if (ret) {
		IPAERR("failed to parse stats_all (error %d)\n", ret);
		goto free_stats;
	}

	/* reset prod_stats cache */
	for (i = 0; i < ipa3_get_max_num_pipes(); i++) {
		memset(&ipa3_ctx->hw_stats->teth.prod_stats[i], 0,
			sizeof(ipa3_ctx->hw_stats->teth.prod_stats[i]));
	}

	/*
	 * update driver cache.
	 * the stats were read from hardware with clear_after_read meaning
	 * hardware stats are 0 now
	 */
	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int prod_idx;

		prod_idx = ipa_get_ep_mapping(i);
		if (prod_idx == IPA_EP_NOT_ALLOCATED ||
			prod_idx >= ipa3_get_max_num_pipes())
			continue;

		for (j = 0; j < IPA_CLIENT_MAX; j++) {
			int cons_idx;

			cons_idx = ipa_get_ep_mapping(j);

			if (cons_idx == IPA_EP_NOT_ALLOCATED ||
				cons_idx >= ipa3_get_max_num_pipes())
				continue;

			prod_reg = ipahal_get_ep_reg_idx(prod_idx);
			cons_reg = ipahal_get_ep_reg_idx(cons_idx);

			/* save hw-query result */
			if ((init->prod_bitmask[prod_reg] &
				ipahal_get_ep_bit(prod_idx)) &&
				(init->cons_bitmask[prod_idx][cons_reg]
					& ipahal_get_ep_bit(cons_idx))) {
				IPADBG_LOW("prod %d cons %d\n",
					prod_idx, cons_idx);
				stats = &stats_all->stats[prod_idx][cons_idx];
				IPADBG_LOW("num_ipv4_bytes %lld\n",
					stats->num_ipv4_bytes);
				IPADBG_LOW("num_ipv4_pkts %lld\n",
					stats->num_ipv4_pkts);
				IPADBG_LOW("num_ipv6_pkts %lld\n",
					stats->num_ipv6_pkts);
				IPADBG_LOW("num_ipv6_bytes %lld\n",
					stats->num_ipv6_bytes);
				IPADBG_LOW("num_nonip_pkts %lld\n",
					stats->num_nonip_pkts);
				IPADBG_LOW("num_nonip_bytes %lld\n",
					stats->num_nonip_bytes);

				/* update stats*/
				quota_stats =
					&sw_stats->prod_stats[prod_idx].client[cons_idx];
				quota_stats->num_ipv4_bytes =
					stats->num_ipv4_bytes;
				quota_stats->num_ipv4_pkts =
					stats->num_ipv4_pkts;
				quota_stats->num_ipv6_bytes =
					stats->num_ipv6_bytes;
				quota_stats->num_ipv6_pkts =
					stats->num_ipv6_pkts;
				quota_stats->num_nonip_bytes =
					stats->num_nonip_bytes;
				quota_stats->num_nonip_pkts =
					stats->num_nonip_pkts;

				/* Accumulated stats */
				quota_stats =
					&sw_stats->prod_stats_sum[prod_idx].client[cons_idx];
				quota_stats->num_ipv4_bytes +=
					stats->num_ipv4_bytes;
				quota_stats->num_ipv4_pkts +=
					stats->num_ipv4_pkts;
				quota_stats->num_ipv6_bytes +=
					stats->num_ipv6_bytes;
				quota_stats->num_ipv6_pkts +=
					stats->num_ipv6_pkts;
				quota_stats->num_nonip_bytes +=
					stats->num_nonip_bytes;
				quota_stats->num_nonip_pkts +=
					stats->num_nonip_pkts;
			}
		}
	}

	ret = 0;
free_stats:
	kvfree(stats_all);
	stats = NULL;
destroy_imm:
	for (i = 0; i < num_cmd; i++)
		ipahal_destroy_imm_cmd(cmd_pyld[i]);
free_dma_mem:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
	return ret;

}

int ipa_query_teth_stats(enum ipa_client_type prod,
	struct ipa_quota_stats_all *out, bool reset)
{
	int ipa_ep_idx;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	if (!IPA_CLIENT_IS_PROD(prod) || ipa_get_ep_mapping(prod) == -1) {
		IPAERR("invalid prod %d\n", prod);
		return -EINVAL;
	}

	ipa_ep_idx = ipa_get_ep_mapping(prod);
	if(ipa_ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to reset prod stats\n");
		return -EFAULT;
	}
	/* copy results to out parameter */
	if (reset)
		*out = ipa3_ctx->hw_stats->teth.prod_stats[ipa_ep_idx];
	else
		*out = ipa3_ctx->hw_stats->teth.prod_stats_sum[ipa_ep_idx];
	return 0;
}

int ipa_query_cumm_teth_prod_stats(enum ipa_client_type prod,
	struct ipa_quota_stats *out)
{
	int ipa_ep_idx, i = 0;
	struct ipa_quota_stats *stats;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	if (!IPA_CLIENT_IS_PROD(prod) || ipa_get_ep_mapping(prod) == -1) {
		IPAERR("invalid prod %d\n", prod);
		return -EINVAL;
	}

	ipa_ep_idx = ipa_get_ep_mapping(prod);
	if(ipa_ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to get prod stats\n");
		return -EFAULT;
	}

	for (i = 0; i < ipa3_get_max_num_pipes(); i++) {
		stats = &ipa3_ctx->hw_stats->teth.prod_stats_sum[ipa_ep_idx].client[i];
		out->num_ipv4_bytes += stats->num_ipv4_bytes;
		out->num_ipv6_bytes += stats->num_ipv6_bytes;
		out->num_ipv4_pkts += stats->num_ipv4_pkts;
		out->num_ipv6_pkts += stats->num_ipv6_pkts;
		out->num_nonip_bytes += stats->num_nonip_bytes;
		out->num_nonip_pkts += stats->num_nonip_pkts;
	}

	return 0;
}

int ipa_query_cumm_teth_cons_stats(enum ipa_client_type cons,
	struct ipa_quota_stats *out)
{
	int ipa_ep_idx, i = 0;
	struct ipa_quota_stats *stats;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	if (!IPA_CLIENT_IS_CONS(cons) || ipa_get_ep_mapping(cons) == -1) {
		IPAERR("invalid cons %d\n", cons);
		return -EINVAL;
	}

	ipa_ep_idx = ipa_get_ep_mapping(cons);
	if(ipa_ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to get cons stats\n");
		return -EFAULT;
	}

	for (i = 0; i < ipa3_get_max_num_pipes(); i++) {
		stats = &ipa3_ctx->hw_stats->teth.prod_stats_sum[i].client[ipa_ep_idx];
		out->num_ipv4_bytes += stats->num_ipv4_bytes;
		out->num_ipv6_bytes += stats->num_ipv6_bytes;
		out->num_ipv4_pkts += stats->num_ipv4_pkts;
		out->num_ipv6_pkts += stats->num_ipv6_pkts;
		out->num_nonip_bytes += stats->num_nonip_bytes;
		out->num_nonip_pkts += stats->num_nonip_pkts;
	}

	return 0;
}

int ipa_reset_teth_stats(enum ipa_client_type prod, enum ipa_client_type cons)
{
	int ret;
	struct ipa_quota_stats *stats;
	int prod_ep_idx, cons_ep_idx;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	if (!IPA_CLIENT_IS_PROD(prod) || !IPA_CLIENT_IS_CONS(cons)) {
		IPAERR("invalid prod %d or cons %d\n", prod, cons);
		return -EINVAL;
	}

	prod_ep_idx = ipa_get_ep_mapping(prod);
	if(prod_ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to reset prod stats sum\n");
		return -EFAULT;
	}
	cons_ep_idx = ipa_get_ep_mapping(cons);
	if(cons_ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to reset prod stats sum\n");
		return -EFAULT;
	}
	/* reading stats will reset them in hardware */
	ret = ipa_get_teth_stats();
	if (ret) {
		IPAERR("ipa_get_teth_stats failed %d\n", ret);
		return ret;
	}

	/* reset driver's cache */
	stats = &ipa3_ctx->hw_stats->teth.prod_stats_sum[prod_ep_idx].client[cons_ep_idx];
	memset(stats, 0, sizeof(*stats));
	return 0;
}

int ipa_reset_all_cons_teth_stats(enum ipa_client_type prod)
{
	int ret;
	int i;
	struct ipa_quota_stats *stats;
	int ipa_ep_idx;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	if (!IPA_CLIENT_IS_PROD(prod)) {
		IPAERR("invalid prod %d\n", prod);
		return -EINVAL;
	}

	ipa_ep_idx = ipa_get_ep_mapping(prod);
	if(ipa_ep_idx == IPA_EP_NOT_ALLOCATED){
		IPAERR_RL("failed to reset prod stats sum\n");
		return -EFAULT;
	}
	/* reading stats will reset them in hardware */
	ret = ipa_get_teth_stats();
	if (ret) {
		IPAERR("ipa_get_teth_stats failed %d\n", ret);
		return ret;
	}

	/* reset driver's cache */
	for (i = 0; i < ipa3_get_max_num_pipes(); i++) {
		stats = &ipa3_ctx->hw_stats->teth.prod_stats_sum[ipa_ep_idx].client[i];
		memset(stats, 0, sizeof(*stats));
	}

	return 0;
}

int ipa_reset_all_teth_stats(void)
{
	int i;
	int ret;
	struct ipa_quota_stats_all *stats;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	/* reading stats will reset them in hardware */
	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		if (IPA_CLIENT_IS_PROD(i) && ipa_get_ep_mapping(i) != -1) {
			ret = ipa_get_teth_stats();
			if (ret) {
				IPAERR("ipa_get_teth_stats failed %d\n", ret);
				return ret;
			}
			/* a single iteration will reset all hardware stats */
			break;
		}
	}

	/* reset driver's cache */
	for (i = 0; i < ipa3_get_max_num_pipes(); i++) {
		stats = &ipa3_ctx->hw_stats->teth.prod_stats_sum[i];
		memset(stats, 0, sizeof(*stats));
	}

	return 0;
}

int ipa_init_flt_rt_stats(void)
{
	struct ipahal_stats_init_pyld *pyld;
	int smem_ofst, smem_size, flt_nonip_smem_ofst, flt_nonip_smem_size,
		rt_nonip_smem_ofst, rt_nonip_smem_size, smem_cfg_ofst, smem_cfg_size,
		flt_nonip_smem_cfg_ofst, flt_nonip_smem_cfg_size,
		rt_nonip_smem_cfg_ofst, rt_nonip_smem_cfg_size;
	int stats_base_flt_v4, stats_base_flt_v6, stats_base_flt_nonip;
	int stats_base_rt_v4, stats_base_rt_v6, stats_base_rt_nonip;
	int stats_cfg_base_flt_v4, stats_cfg_base_flt_v6, stats_cfg_base_flt_nonip;
	int stats_cfg_base_rt_v4, stats_cfg_base_rt_v6, stats_cfg_base_rt_nonip;
	int stats_max_v4_fltrt_cntrs, stats_max_v6_fltrt_cntrs,
		stats_max_nonip_fltrt_cntrs;
	int drop_stats_max_v4_fltrt_cntrs, drop_stats_max_v6_fltrt_cntrs,
		drop_stats_max_nonip_fltrt_cntrs;
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld = NULL;
	struct ipahal_imm_cmd_register_write flt_v4_base = {0};
	struct ipahal_imm_cmd_pyld *flt_v4_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write flt_v6_base = {0};
	struct ipahal_imm_cmd_pyld *flt_v6_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write flt_nonip_base = {0};
	struct ipahal_imm_cmd_pyld *flt_nonip_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write rt_v4_base = {0};
	struct ipahal_imm_cmd_pyld *rt_v4_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write rt_v6_base = {0};
	struct ipahal_imm_cmd_pyld *rt_v6_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write rt_nonip_base = {0};
	struct ipahal_imm_cmd_pyld *rt_nonip_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write flt_v4_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *flt_v4_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write flt_v6_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *flt_v6_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write flt_nonip_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *flt_nonip_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write rt_v4_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *rt_v4_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write rt_v6_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *rt_v6_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write rt_nonip_cfg_base = {0};
	struct ipahal_imm_cmd_pyld *rt_nonip_cfg_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write nonip_max_cnt_base = {0};
	struct ipahal_imm_cmd_pyld *nonip_max_cnt_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write drop_nonip_max_fltrt_cnt_base = {0};
	struct ipahal_imm_cmd_pyld *drop_nonip_max_fltrt_cnt_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write drop_ipv4_max_fltrt_cnt_base = {0};
	struct ipahal_imm_cmd_pyld *drop_ipv4_max_fltrt_cnt_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write drop_ipv6_max_fltrt_cnt_base = {0};
	struct ipahal_imm_cmd_pyld *drop_ipv6_max_fltrt_cnt_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write ipv4_max_cnt_base = {0};
	struct ipahal_imm_cmd_pyld *ipv4_max_cnt_base_pyld = NULL;
	struct ipahal_imm_cmd_register_write ipv6_max_cnt_base = {0};
	struct ipahal_imm_cmd_pyld *ipv6_max_cnt_base_pyld = NULL;
	u32 max_v4v6, max_flt_nonip, max_rt_nonip;
	struct ipahal_imm_cmd_pyld *coal_cmd_pyld = NULL;
	struct ipa3_desc *desc;
	dma_addr_t dma_address;
	int ret;
	int num_cmd = 0;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	// count num_cmd++ to get the number
	desc = kcalloc(20, sizeof(struct ipa3_desc), GFP_KERNEL);
	if (!desc)
		return -ENOMEM;

	smem_ofst = IPA_MEM_PART(stats_fnr_ofst);
	smem_size = IPA_MEM_PART(stats_fnr_size);
	smem_cfg_ofst = IPA_MEM_PART(stats_fnr_cfg_ofst);
	smem_cfg_size = IPA_MEM_PART(stats_fnr_cfg_size);
	flt_nonip_smem_ofst = IPA_MEM_PART(stats_flt_nonip_ofst);
	flt_nonip_smem_size = IPA_MEM_PART(stats_flt_nonip_size);
	rt_nonip_smem_ofst = IPA_MEM_PART(stats_rt_nonip_ofst);
	rt_nonip_smem_size = IPA_MEM_PART(stats_rt_nonip_size);
	flt_nonip_smem_cfg_ofst = IPA_MEM_PART(stats_flt_nonip_cfg_ofst);
	flt_nonip_smem_cfg_size = IPA_MEM_PART(stats_flt_nonip_cfg_size);
	rt_nonip_smem_cfg_ofst = IPA_MEM_PART(stats_rt_nonip_cfg_ofst);
	rt_nonip_smem_cfg_size = IPA_MEM_PART(stats_rt_nonip_cfg_size);

	pyld = ipahal_stats_generate_init_pyld(IPAHAL_HW_STATS_FNR,
		(void *)(uintptr_t)(ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0 ?
			IPA_MAX_FLT_RT_CNT_INDEX_V7 : IPA_MAX_FLT_RT_CNT_INDEX),
		false);
	if (!pyld) {
		IPAERR("failed to generate pyld\n");
		kfree(desc);
		return -EPERM;
	}

	if (pyld->len > smem_size) {
		IPAERR("SRAM partition too small: %d needed %d\n",
			smem_size, pyld->len);
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	dma_address = dma_map_single(ipa3_ctx->pdev,
		pyld->data,
		pyld->len,
		DMA_TO_DEVICE);
	if (dma_mapping_error(ipa3_ctx->pdev, dma_address)) {
		IPAERR("failed to DMA map\n");
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&coal_cmd_pyld);
		if (!coal_cmd_pyld) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto unmap;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], coal_cmd_pyld);
		++num_cmd;
	}

	stats_base_flt_v4 = ipahal_get_reg_ofst(IPA_STAT_FILTER_IPV4_BASE);
	stats_base_flt_v6 = ipahal_get_reg_ofst(IPA_STAT_FILTER_IPV6_BASE);
	stats_base_flt_nonip = ipahal_get_reg_ofst(IPA_STAT_FILTER_NONIP_BASE);
	stats_base_rt_v4 = ipahal_get_reg_ofst(IPA_STAT_ROUTER_IPV4_BASE);
	stats_base_rt_v6 = ipahal_get_reg_ofst(IPA_STAT_ROUTER_IPV6_BASE);
	stats_base_rt_nonip = ipahal_get_reg_ofst(IPA_STAT_ROUTER_NONIP_BASE);
	stats_cfg_base_flt_v4 = ipahal_get_reg_ofst(IPA_STAT_FILTER_IPV4_CFG_BASE);
	stats_cfg_base_flt_v6 = ipahal_get_reg_ofst(IPA_STAT_FILTER_IPV6_CFG_BASE);
	stats_cfg_base_flt_nonip =
		ipahal_get_reg_ofst(IPA_STAT_FILTER_NONIP_CFG_BASE);
	stats_cfg_base_rt_v4 = ipahal_get_reg_ofst(IPA_STAT_ROUTER_IPV4_CFG_BASE);
	stats_cfg_base_rt_v6 = ipahal_get_reg_ofst(IPA_STAT_ROUTER_IPV6_CFG_BASE);
	stats_cfg_base_rt_nonip =
		ipahal_get_reg_ofst(IPA_STAT_ROUTER_NONIP_CFG_BASE);
	stats_max_v4_fltrt_cntrs =
		ipahal_get_reg_ofst(IPA_STAT_IPV4_FILTER_ROUTER_MAX_COUNTERS);
	stats_max_v6_fltrt_cntrs =
		ipahal_get_reg_ofst(IPA_STAT_IPV6_FILTER_ROUTER_MAX_COUNTERS);
	stats_max_nonip_fltrt_cntrs =
		ipahal_get_reg_ofst(IPA_STAT_NONIP_FILTER_ROUTER_MAX_COUNTERS);
	drop_stats_max_v4_fltrt_cntrs =
		ipahal_get_reg_ofst(IPA_DROP_STAT_IPV4_FILTER_ROUTER_MAX_COUNTERS);
	drop_stats_max_v6_fltrt_cntrs =
		ipahal_get_reg_ofst(IPA_DROP_STAT_IPV6_FILTER_ROUTER_MAX_COUNTERS);
	drop_stats_max_nonip_fltrt_cntrs =
		ipahal_get_reg_ofst(IPA_DROP_STAT_NONIP_FILTER_ROUTER_MAX_COUNTERS);
	/* setting the registers and init the stats pyld are done atomically */
	/* set IPA_STAT_FILTER_IPV4_BASE */
	flt_v4_base.skip_pipeline_clear = false;
	flt_v4_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	flt_v4_base.offset = stats_base_flt_v4;
	flt_v4_base.value = ipa3_ctx->smem_restricted_bytes +
		smem_ofst;
	flt_v4_base.value_mask = ~0;
	flt_v4_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&flt_v4_base, false);
	if (!flt_v4_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_coal_cmd;
	}
	desc[num_cmd].opcode = flt_v4_base_pyld->opcode;
	desc[num_cmd].pyld = flt_v4_base_pyld->data;
	desc[num_cmd].len = flt_v4_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	/* set IPA_STAT_FILTER_IPV6_BASE */
	flt_v6_base.skip_pipeline_clear = false;
	flt_v6_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	flt_v6_base.offset = stats_base_flt_v6;
	flt_v6_base.value = ipa3_ctx->smem_restricted_bytes +
		smem_ofst;
	flt_v6_base.value_mask = ~0;
	flt_v6_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&flt_v6_base, false);
	if (!flt_v6_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_flt_v4_base;
	}
	desc[num_cmd].opcode = flt_v6_base_pyld->opcode;
	desc[num_cmd].pyld = flt_v6_base_pyld->data;
	desc[num_cmd].len = flt_v6_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	/* set IPA_STAT_FILTER_NONIP_BASE */
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
		flt_nonip_base.skip_pipeline_clear = false;
		flt_nonip_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		flt_nonip_base.offset = stats_base_flt_nonip;
		flt_nonip_base.value = ipa3_ctx->smem_restricted_bytes +
			flt_nonip_smem_ofst;
		flt_nonip_base.value_mask = ~0;
		flt_nonip_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&flt_nonip_base, false);
		if (!flt_nonip_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_flt_v6_base;
		}
		desc[num_cmd].opcode = flt_nonip_base_pyld->opcode;
		desc[num_cmd].pyld = flt_nonip_base_pyld->data;
		desc[num_cmd].len = flt_nonip_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
	}

	/* set IPA_STAT_ROUTER_IPV4_BASE */
	rt_v4_base.skip_pipeline_clear = false;
	rt_v4_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	rt_v4_base.offset = stats_base_rt_v4;
	rt_v4_base.value = ipa3_ctx->smem_restricted_bytes +
		smem_ofst;
	rt_v4_base.value_mask = ~0;
	rt_v4_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&rt_v4_base, false);
	if (!rt_v4_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_flt_nonip_base;
	}
	desc[num_cmd].opcode = rt_v4_base_pyld->opcode;
	desc[num_cmd].pyld = rt_v4_base_pyld->data;
	desc[num_cmd].len = rt_v4_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	/* set IPA_STAT_ROUTER_IPV6_BASE */
	rt_v6_base.skip_pipeline_clear = false;
	rt_v6_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	rt_v6_base.offset = stats_base_rt_v6;
	rt_v6_base.value = ipa3_ctx->smem_restricted_bytes +
		smem_ofst;
	rt_v6_base.value_mask = ~0;
	rt_v6_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&rt_v6_base, false);
	if (!rt_v6_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_rt_v4_base;
	}
	desc[num_cmd].opcode = rt_v6_base_pyld->opcode;
	desc[num_cmd].pyld = rt_v6_base_pyld->data;
	desc[num_cmd].len = rt_v6_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
		/*
		 * Compute the max valid counter index for each FnR stats table
		 * from its SRAM partition size. HW silently ignores any stats
		 * update whose counter index exceeds these values, so leaving
		 * them at 0 disables the corresponding stats. Each value is
		 * clamped to what its 16-bit register field can represent so an
		 * oversized partition cannot silently truncate into a wrong
		 * (smaller) index.
		 *
		 * The v4/v6 filter and router counters live in one shared
		 * partition (all four base registers above are programmed from
		 * smem_ofst), so a single max_v4v6 covers both halves. The
		 * non-IP filter and router counters live in *separate*
		 * partitions, so each half gets its own value.
		 */
		max_v4v6 = min_t(u32,
			IPA_MEM_PART(stats_fnr_size) /
				ipahal_stats_get_hw_entry_size(IPAHAL_HW_STATS_FNR),
			IPA_MAX_FLT_RT_CNT_INDEX_V7);
		max_flt_nonip = min_t(u32,
			IPA_MEM_PART(stats_flt_nonip_size) /
				ipahal_stats_get_hw_entry_size(IPAHAL_HW_STATS_FNR),
			IPAHAL_STAT_MAX_COUNTERS_LIMIT);
		max_rt_nonip = min_t(u32,
			IPA_MEM_PART(stats_rt_nonip_size) /
				ipahal_stats_get_hw_entry_size(IPAHAL_HW_STATS_FNR),
			IPAHAL_STAT_MAX_COUNTERS_LIMIT);
		/* set IPA_STAT_ROUTER_NONIP_BASE */
		rt_nonip_base.skip_pipeline_clear = false;
		rt_nonip_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		rt_nonip_base.offset = stats_base_rt_nonip;
		rt_nonip_base.value = ipa3_ctx->smem_restricted_bytes +
			rt_nonip_smem_ofst;
		rt_nonip_base.value_mask = ~0;
		rt_nonip_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&rt_nonip_base, false);
		if (!rt_nonip_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_rt_v6_base;
		}
		desc[num_cmd].opcode = rt_nonip_base_pyld->opcode;
		desc[num_cmd].pyld = rt_nonip_base_pyld->data;
		desc[num_cmd].len = rt_nonip_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_FILTER_IPV4_CFG_BASE */
		flt_v4_cfg_base.skip_pipeline_clear = false;
		flt_v4_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		flt_v4_cfg_base.offset = stats_cfg_base_flt_v4;
		flt_v4_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			smem_cfg_ofst;
		flt_v4_cfg_base.value_mask = ~0;
		flt_v4_cfg_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&flt_v4_cfg_base, false);
		if (!flt_v4_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_rt_nonip_base;
		}
		desc[num_cmd].opcode = flt_v4_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = flt_v4_cfg_base_pyld->data;
		desc[num_cmd].len = flt_v4_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
		
		/* set IPA_STAT_FILTER_IPV6_CFG_BASE */
		flt_v6_cfg_base.skip_pipeline_clear = false;
		flt_v6_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		flt_v6_cfg_base.offset = stats_cfg_base_flt_v6;
		flt_v6_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			smem_cfg_ofst;
		flt_v6_cfg_base.value_mask = ~0;
		flt_v6_cfg_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&flt_v6_cfg_base, false);
		if (!flt_v6_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_flt_v4_cfg_base;
		}
		desc[num_cmd].opcode = flt_v6_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = flt_v6_cfg_base_pyld->data;
		desc[num_cmd].len = flt_v6_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_FILTER_NONIP_CFG_BASE */
		flt_nonip_cfg_base.skip_pipeline_clear = false;
		flt_nonip_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		flt_nonip_cfg_base.offset = stats_cfg_base_flt_nonip;
		flt_nonip_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			flt_nonip_smem_cfg_ofst;
		flt_nonip_cfg_base.value_mask = ~0;
		flt_nonip_cfg_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&flt_nonip_cfg_base, false);
		if (!flt_nonip_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_flt_v6_cfg_base;
		}
		desc[num_cmd].opcode = flt_nonip_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = flt_nonip_cfg_base_pyld->data;
		desc[num_cmd].len = flt_nonip_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_ROUTER_IPV4_CFG_BASE */
		rt_v4_cfg_base.skip_pipeline_clear = false;
		rt_v4_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		rt_v4_cfg_base.offset = stats_cfg_base_rt_v4;
		rt_v4_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			smem_cfg_ofst;
		rt_v4_cfg_base.value_mask = ~0;
		rt_v4_cfg_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&rt_v4_cfg_base, false);
		if (!rt_v4_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_flt_nonip_base;
		}
		desc[num_cmd].opcode = rt_v4_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = rt_v4_cfg_base_pyld->data;
		desc[num_cmd].len = rt_v4_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
		
		/* set IPA_STAT_ROUTER_IPV6_CFG_BASE */
		rt_v6_cfg_base.skip_pipeline_clear = false;
		rt_v6_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		rt_v6_cfg_base.offset = stats_cfg_base_rt_v6;
		rt_v6_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			smem_cfg_ofst;
		rt_v6_cfg_base.value_mask = ~0;
		rt_v6_cfg_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&rt_v6_cfg_base, false);
		if (!rt_v6_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_rt_v4_cfg_base;
		}
		desc[num_cmd].opcode = rt_v6_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = rt_v6_cfg_base_pyld->data;
		desc[num_cmd].len = rt_v6_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_ROUTER_NONIP_CFG_BASE */
		rt_nonip_cfg_base.skip_pipeline_clear = false;
		rt_nonip_cfg_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		rt_nonip_cfg_base.offset = stats_cfg_base_rt_nonip;
		rt_nonip_cfg_base.value = ipa3_ctx->smem_restricted_bytes +
			rt_nonip_smem_cfg_ofst;
		rt_nonip_cfg_base.value_mask = ~0;
		rt_nonip_cfg_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&rt_nonip_cfg_base, false);
		if (!rt_nonip_cfg_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_rt_v6_cfg_base;
		}
		desc[num_cmd].opcode = rt_nonip_cfg_base_pyld->opcode;
		desc[num_cmd].pyld = rt_nonip_cfg_base_pyld->data;
		desc[num_cmd].len = rt_nonip_cfg_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_IPV4_FILTER_ROUTER_MAX_COUNTERS */
		ipv4_max_cnt_base.skip_pipeline_clear = false;
		ipv4_max_cnt_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		ipv4_max_cnt_base.offset = stats_max_v4_fltrt_cntrs;
		ipv4_max_cnt_base.value =
			((max_v4v6 << IPAHAL_STAT_FNR_FILTER_MAX_COUNTERS_SHFT) &
				IPAHAL_STAT_FNR_FILTER_MAX_COUNTERS_BMSK) |
			((max_v4v6 << IPAHAL_STAT_FNR_ROUTER_MAX_COUNTERS_SHFT) &
				IPAHAL_STAT_FNR_ROUTER_MAX_COUNTERS_BMSK);
		ipv4_max_cnt_base.value_mask = ~0;
		ipv4_max_cnt_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&ipv4_max_cnt_base, false);
		if (!ipv4_max_cnt_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_rt_nonip_cfg_base;
		}
		desc[num_cmd].opcode = ipv4_max_cnt_base_pyld->opcode;
		desc[num_cmd].pyld = ipv4_max_cnt_base_pyld->data;
		desc[num_cmd].len = ipv4_max_cnt_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_IPV6_FILTER_ROUTER_MAX_COUNTERS */
		ipv6_max_cnt_base.skip_pipeline_clear = false;
		ipv6_max_cnt_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		ipv6_max_cnt_base.offset = stats_max_v6_fltrt_cntrs;
		/* filter and router share the same table as IPv4 */
		ipv6_max_cnt_base.value = ipv4_max_cnt_base.value;
		ipv6_max_cnt_base.value_mask = ~0;
		ipv6_max_cnt_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&ipv6_max_cnt_base, false);
		if (!ipv6_max_cnt_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_ipv4_max_cnt_base;
		}
		desc[num_cmd].opcode = ipv6_max_cnt_base_pyld->opcode;
		desc[num_cmd].pyld = ipv6_max_cnt_base_pyld->data;
		desc[num_cmd].len = ipv6_max_cnt_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_STAT_NONIP_FILTER_ROUTER_MAX_COUNTERS */
		nonip_max_cnt_base.skip_pipeline_clear = false;
		nonip_max_cnt_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
		nonip_max_cnt_base.offset = stats_max_nonip_fltrt_cntrs;
		nonip_max_cnt_base.value =
			((max_flt_nonip << IPAHAL_STAT_FNR_FILTER_MAX_COUNTERS_SHFT) &
				IPAHAL_STAT_FNR_FILTER_MAX_COUNTERS_BMSK) |
			((max_rt_nonip << IPAHAL_STAT_FNR_ROUTER_MAX_COUNTERS_SHFT) &
				IPAHAL_STAT_FNR_ROUTER_MAX_COUNTERS_BMSK);
		nonip_max_cnt_base.value_mask = ~0;
		nonip_max_cnt_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&nonip_max_cnt_base, false);
		if (!nonip_max_cnt_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_ipv6_max_cnt_base;
		}
		desc[num_cmd].opcode = nonip_max_cnt_base_pyld->opcode;
		desc[num_cmd].pyld = nonip_max_cnt_base_pyld->data;
		desc[num_cmd].len = nonip_max_cnt_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_DROP_STAT_IPV4_FILTER_ROUTER_MAX_COUNTERS */
		drop_ipv4_max_fltrt_cnt_base.skip_pipeline_clear = false;
		drop_ipv4_max_fltrt_cnt_base.pipeline_clear_options =
			IPAHAL_FULL_PIPELINE_CLEAR;
		drop_ipv4_max_fltrt_cnt_base.offset = drop_stats_max_v4_fltrt_cntrs;
		drop_ipv4_max_fltrt_cnt_base.value = ipv4_max_cnt_base.value;
		drop_ipv4_max_fltrt_cnt_base.value_mask = ~0;
		drop_ipv4_max_fltrt_cnt_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&drop_ipv4_max_fltrt_cnt_base, false);
		if (!drop_ipv4_max_fltrt_cnt_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_nonip_max_cnt_base;
		}
		desc[num_cmd].opcode = drop_ipv4_max_fltrt_cnt_base_pyld->opcode;
		desc[num_cmd].pyld = drop_ipv4_max_fltrt_cnt_base_pyld->data;
		desc[num_cmd].len = drop_ipv4_max_fltrt_cnt_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_DROP_STAT_IPV6_FILTER_ROUTER_MAX_COUNTERS */
		drop_ipv6_max_fltrt_cnt_base.skip_pipeline_clear = false;
		drop_ipv6_max_fltrt_cnt_base.pipeline_clear_options =
			IPAHAL_FULL_PIPELINE_CLEAR;
		drop_ipv6_max_fltrt_cnt_base.offset = drop_stats_max_v6_fltrt_cntrs;
		drop_ipv6_max_fltrt_cnt_base.value = ipv4_max_cnt_base.value;
		drop_ipv6_max_fltrt_cnt_base.value_mask = ~0;
		drop_ipv6_max_fltrt_cnt_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&drop_ipv6_max_fltrt_cnt_base, false);
		if (!drop_ipv6_max_fltrt_cnt_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_drop_ipv4_max_cnt_base;
		}
		desc[num_cmd].opcode = drop_ipv6_max_fltrt_cnt_base_pyld->opcode;
		desc[num_cmd].pyld = drop_ipv6_max_fltrt_cnt_base_pyld->data;
		desc[num_cmd].len = drop_ipv6_max_fltrt_cnt_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;

		/* set IPA_DROP_STAT_NONIP_FILTER_ROUTER_MAX_COUNTERS */
		drop_nonip_max_fltrt_cnt_base.skip_pipeline_clear = false;
		drop_nonip_max_fltrt_cnt_base.pipeline_clear_options =
			IPAHAL_FULL_PIPELINE_CLEAR;
		drop_nonip_max_fltrt_cnt_base.offset = drop_stats_max_nonip_fltrt_cntrs;
		drop_nonip_max_fltrt_cnt_base.value = nonip_max_cnt_base.value;
		drop_nonip_max_fltrt_cnt_base.value_mask = ~0;
		drop_nonip_max_fltrt_cnt_base_pyld =
			ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
			&drop_nonip_max_fltrt_cnt_base, false);
		if (!drop_nonip_max_fltrt_cnt_base_pyld) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_drop_ipv6_max_cnt_base;
		}
		desc[num_cmd].opcode = drop_nonip_max_fltrt_cnt_base_pyld->opcode;
		desc[num_cmd].pyld = drop_nonip_max_fltrt_cnt_base_pyld->data;
		desc[num_cmd].len = drop_nonip_max_fltrt_cnt_base_pyld->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
	}

	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	cmd.size = pyld->len;
	cmd.system_addr = dma_address;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
			smem_ofst;
	cmd_pyld = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = cmd_pyld->opcode;
	desc[num_cmd].pyld = cmd_pyld->data;
	desc[num_cmd].len = cmd_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ret = 0;

destroy_imm:
	ipahal_destroy_imm_cmd(cmd_pyld);
	if (drop_nonip_max_fltrt_cnt_base_pyld)
		ipahal_destroy_imm_cmd(drop_nonip_max_fltrt_cnt_base_pyld);
destroy_drop_ipv6_max_cnt_base:
	if (drop_ipv6_max_fltrt_cnt_base_pyld)
		ipahal_destroy_imm_cmd(drop_ipv6_max_fltrt_cnt_base_pyld);
destroy_drop_ipv4_max_cnt_base:
	if (drop_ipv4_max_fltrt_cnt_base_pyld)
		ipahal_destroy_imm_cmd(drop_ipv4_max_fltrt_cnt_base_pyld);
destroy_nonip_max_cnt_base:
	if (nonip_max_cnt_base_pyld)
		ipahal_destroy_imm_cmd(nonip_max_cnt_base_pyld);
destroy_ipv6_max_cnt_base:
	if (ipv6_max_cnt_base_pyld)
		ipahal_destroy_imm_cmd(ipv6_max_cnt_base_pyld);
destroy_ipv4_max_cnt_base:
	if (ipv4_max_cnt_base_pyld)
		ipahal_destroy_imm_cmd(ipv4_max_cnt_base_pyld);
destroy_rt_nonip_cfg_base:
	if (rt_nonip_cfg_base_pyld)
		ipahal_destroy_imm_cmd(rt_nonip_cfg_base_pyld);
destroy_rt_v6_cfg_base:
	if (rt_v6_cfg_base_pyld)
		ipahal_destroy_imm_cmd(rt_v6_cfg_base_pyld);
destroy_rt_v4_cfg_base:
	if (rt_v4_cfg_base_pyld)
		ipahal_destroy_imm_cmd(rt_v4_cfg_base_pyld);
	if (flt_nonip_cfg_base_pyld)
		ipahal_destroy_imm_cmd(flt_nonip_cfg_base_pyld);
destroy_flt_v6_cfg_base:
	if (flt_v6_cfg_base_pyld)
		ipahal_destroy_imm_cmd(flt_v6_cfg_base_pyld);
destroy_flt_v4_cfg_base:
	if (flt_v4_cfg_base_pyld)
		ipahal_destroy_imm_cmd(flt_v4_cfg_base_pyld);
destroy_rt_nonip_base:
	if (rt_nonip_base_pyld)
		ipahal_destroy_imm_cmd(rt_nonip_base_pyld);
destroy_rt_v6_base:
	ipahal_destroy_imm_cmd(rt_v6_base_pyld);
destroy_rt_v4_base:
	ipahal_destroy_imm_cmd(rt_v4_base_pyld);
destroy_flt_nonip_base:
	if (flt_nonip_base_pyld)
		ipahal_destroy_imm_cmd(flt_nonip_base_pyld);
destroy_flt_v6_base:
	ipahal_destroy_imm_cmd(flt_v6_base_pyld);
destroy_flt_v4_base:
	ipahal_destroy_imm_cmd(flt_v4_base_pyld);
destroy_coal_cmd:
	if (coal_cmd_pyld)
		ipahal_destroy_imm_cmd(coal_cmd_pyld);
unmap:
	dma_unmap_single(ipa3_ctx->pdev, dma_address, pyld->len, DMA_TO_DEVICE);
destroy_init_pyld:
	ipahal_destroy_stats_init_pyld(pyld);
	kfree(desc);
	return ret;
}

static int __ipa_get_flt_rt_stats(struct ipa_ioc_flt_rt_query *query)
{
	int ret;
	int smem_ofst;
	bool clear = query->reset;
	struct ipahal_stats_get_offset_flt_rt_v4_5 *get_offset;
	struct ipahal_stats_offset offset = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld[2];
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc[2];
	int num_cmd = 0;
	int i;

	memset(desc, 0, sizeof(desc));
	memset(cmd_pyld, 0, sizeof(cmd_pyld));

	get_offset = kzalloc(sizeof(*get_offset), GFP_KERNEL);
	if (!get_offset) {
		IPADBG("no mem\n");
		return -ENOMEM;
	}

	smem_ofst = IPA_MEM_PART(stats_fnr_ofst);

	get_offset->start_id = query->start_id;
	get_offset->end_id = query->end_id;

	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_FNR, get_offset,
		&offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		goto free_offset;
	}

	IPADBG("offset = %d size = %d\n", offset.offset, offset.size);

	if (offset.size == 0) {
		ret = 0;
		goto free_offset;
	}

	mem.size = offset.size;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev,
		mem.size,
		&mem.phys_base,
		GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory\n");
		goto free_offset;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&cmd_pyld[num_cmd]);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto free_dma_mem;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	cmd.is_read = true;
	cmd.clear_after_read = clear;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
		smem_ofst + offset.offset;
	cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld[num_cmd]) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
	++num_cmd;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ret = ipahal_parse_stats(IPAHAL_HW_STATS_FNR,
		NULL, mem.base, query);
	if (ret) {
		IPAERR("failed to parse stats (error %d)\n", ret);
		goto destroy_imm;
	}
	ret = 0;

destroy_imm:
	for (i = 0; i < num_cmd; i++)
		ipahal_destroy_imm_cmd(cmd_pyld[i]);
free_dma_mem:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
free_offset:
	kfree(get_offset);
	return ret;
}

int ipa_get_flt_rt_stats(struct ipa_ioc_flt_rt_query *query)
{
	int max_cnt_id;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled)) {
		IPAERR("hw_stats is not enabled\n");
		return 0;
	}

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v4_5) {
		IPAERR("FnR stats not supported in %d hw_type\n",
			ipa3_ctx->ipa_hw_type);
		return 0;
	}

	if (query->start_id == 0 || query->end_id == 0) {
		IPAERR("Invalid start_id/end_id, must be not 0\n");
		IPAERR("start_id %d, end_id %d\n",
			query->start_id, query->end_id);
		return -EINVAL;
	}

	max_cnt_id = (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) ?
		IPA_MAX_FLT_RT_CNT_INDEX_V7 : IPA_MAX_FLT_RT_CNT_INDEX;

	if (query->start_id > max_cnt_id) {
		IPAERR("start_cnt_id %d out of range\n", query->start_id);
		return -EINVAL;
	}

	if (query->end_id > max_cnt_id) {
		IPAERR("end_cnt_id %d out of range\n", query->end_id);
		return -EINVAL;
	}

	if (query->end_id < query->start_id) {
		IPAERR("end_id %d < start_id %d\n",
			query->end_id, query->start_id);
		return -EINVAL;
	}

	if (query->stats_size > sizeof(struct ipa_flt_rt_stats)) {
		IPAERR("stats_size %d > ipa_flt_rt_stats %lu\n",
			query->stats_size, sizeof(struct ipa_flt_rt_stats));
		return -EINVAL;
	}

	return __ipa_get_flt_rt_stats(query);
}


static int __ipa_set_flt_rt_stats(int index, struct ipa_flt_rt_stats stats)
{
	int ret;
	int smem_ofst;
	struct ipahal_stats_get_offset_flt_rt_v4_5 *get_offset;
	struct ipahal_stats_offset offset = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld;
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc = { 0 };

	get_offset = kzalloc(sizeof(*get_offset), GFP_KERNEL);
	if (!get_offset) {
		IPADBG("no mem\n");
		return -ENOMEM;
	}

	smem_ofst = IPA_MEM_PART(stats_fnr_ofst);

	get_offset->start_id = index;
	get_offset->end_id = index;

	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_FNR, get_offset,
		&offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		goto free_offset;
	}

	IPADBG("offset = %d size = %d\n", offset.offset, offset.size);

	if (offset.size == 0) {
		ret = 0;
		goto free_offset;
	}

	mem.size = offset.size;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev,
		mem.size,
		&mem.phys_base,
		GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory\n");
		goto free_offset;
	}
	ipahal_set_flt_rt_sw_stats(mem.base, stats);

	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
		smem_ofst + offset.offset;
	cmd_pyld = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto free_dma_mem;
	}
	desc.opcode = cmd_pyld->opcode;
	desc.pyld = cmd_pyld->data;
	desc.len = cmd_pyld->len;
	desc.type = IPA_IMM_CMD_DESC;

	ret = ipa3_send_cmd(1, &desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ret = 0;

destroy_imm:
	ipahal_destroy_imm_cmd(cmd_pyld);
free_dma_mem:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
free_offset:
	kfree(get_offset);
	return ret;
}

int ipa_set_flt_rt_stats(int index, struct ipa_flt_rt_stats stats)
{
	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled)) {
		IPAERR("hw_stats is not enabled\n");
		return 0;
	}

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v4_5) {
		IPAERR("FnR stats not supported in %d hw_type\n",
			ipa3_ctx->ipa_hw_type);
		return 0;
	}

	if (index > IPA_MAX_FLT_RT_CNT_INDEX) {
		IPAERR("index %d out of range\n", index);
		return -EINVAL;
	}

	if (index <= IPA_FLT_RT_HW_COUNTER) {
		IPAERR("index %d invalid, only support sw counter set\n",
			index);
		return -EINVAL;
	}

	return __ipa_set_flt_rt_stats(index, stats);
}

static void update_drop_stats_worker(struct work_struct *work){
	int ret = ipa_get_drop_stats(NULL);
	if (ret) {
		IPAERR("ipa_get_drop_stats failed %d\n", ret);
	}
}

int ipa_drop_stats_init(void)
{
	u32 reg_idx;
	u32 mask, pipe_bitmask[IPA_EP_ARR_SIZE] = {0};
	int client_type;

	mask = ipa_hw_stats_get_ep_bit_n_idx(
		IPA_CLIENT_USB_CONS,
		&reg_idx);
	pipe_bitmask[reg_idx] |= mask;

	if (ipa3_ctx->ipa_wdi3_5g_holb_timeout || ipa3_ctx->uc_ctx.ipa_use_uc_holb_monitor) {
		mask = ipa_hw_stats_get_ep_bit_n_idx(
			IPA_CLIENT_WLAN2_CONS,
			&reg_idx);
		pipe_bitmask[reg_idx] |= mask;
	}

	if (ipa3_ctx->platform_type == IPA_PLAT_TYPE_MDM) {
		if (ipa3_ctx->ipa_wdi3_2g_holb_timeout) {
			client_type = ipa3_ctx->is_dual_pine_config ?
					IPA_CLIENT_WLAN4_CONS :
					IPA_CLIENT_WLAN2_CONS1;
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				client_type,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;
		}

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v6_0) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET2_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_APPS_LAN_CONS,
				 &reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_APPS_LAN_COAL_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_APPS_WAN_CONS,
				 &reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_APPS_WAN_COAL_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;
		}
	} else {
		/* ADPL pipe hw stats is now taken care by IPA Q6 */
		if (ipa3_ctx->ipa_hw_type < IPA_HW_v5_0) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_USB_DPL_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ODL_DPL_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;
		}

		/* Add drop stats for WAN & WAN_COAL if IPA_HW >=5.5 */
		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_5) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_APPS_WAN_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			if (!ipa3_ctx->ipa_config_is_auto) {
				mask = ipa_hw_stats_get_ep_bit_n_idx(
					IPA_CLIENT_APPS_WAN_COAL_CONS,
					&reg_idx);
				pipe_bitmask[reg_idx] |= mask;
			}
		}
	}

	/* QOS Scenario. */
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v6_0) {
		/* Auto Config. */
		if (ipa3_ctx->ipa_config_is_auto) {
			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS1,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS2,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS3,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;

			mask = ipa_hw_stats_get_ep_bit_n_idx(
				IPA_CLIENT_ETHERNET_CONS4,
				&reg_idx);
			pipe_bitmask[reg_idx] |= mask;
		}
	}

	INIT_WORK(&update_drop_stats_work,
			update_drop_stats_worker);

	/* Currently we have option to enable drop stats using debugfs.
	 * To enable drop stats for a different pipe, first user needs
	 * to query drop stats to get the current stats and enable.
	 * TODO: to support dynamically caching drop stats.
	 */

	return ipa_init_drop_stats(pipe_bitmask);
}


int ipa_init_drop_stats(u32 *pipe_bitmask)
{
	struct ipahal_stats_init_pyld *pyld;
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld;
	struct ipahal_imm_cmd_register_write drop_base = {0};
	struct ipahal_imm_cmd_pyld *drop_base_pyld;
	struct ipahal_imm_cmd_register_write drop_mask = {0};
	struct ipahal_imm_cmd_pyld *drop_mask_pyld[IPA_EP_ARR_SIZE] =
		{0};
	struct ipahal_imm_cmd_pyld *coal_cmd_pyld = NULL;
	struct ipa3_desc *desc = NULL;
	struct ipa_hw_stats_drop *tmp_drop = NULL;
	dma_addr_t dma_address;
	int ret, i;
	int num_cmd = 0;
	u32 drop_size = 0;


	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	if (!pipe_bitmask)
		return -EPERM;

	desc = kzalloc(sizeof(*desc) * IPA_INIT_DROP_STATS_MAX_CMD_NUM, GFP_KERNEL);
	if (!desc) {
		IPAERR("failed to allocate memory\n");
		return -ENOMEM;
	}

	tmp_drop = kzalloc(sizeof(*tmp_drop), GFP_KERNEL);
	if (!tmp_drop) {
		IPAERR("failed to allocate memory\n");
		ret = -ENOMEM;
		goto fail_free_desc;
	}

	/* check if IPA has enough space for # of pipes drop stats enabled*/
	memset(tmp_drop, 0, sizeof(*tmp_drop));
	for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
		tmp_drop->init.enabled_bitmask[i] = pipe_bitmask[i];
		IPADBG_LOW("pipe_bitmask[%d]=0x%x\n", i, pipe_bitmask[i]);
	}

	pyld = ipahal_stats_generate_init_pyld(IPAHAL_HW_STATS_DROP,
		&tmp_drop->init, false);
	if (!pyld) {
		IPAERR("failed to generate pyld\n");
		ret = -EPERM;
		goto fail_free_tmp_drop;
	}

	drop_size = IPA_MEM_PART(ap_stats_drop_size);

	if (pyld->len > drop_size) {
		IPAERR("SRAM partition too small: %d bytes (%d pipes)."
			"Tried to add %d bytes (%d pipes)."
			"Please disable some stats before adding new ones.\n",
			drop_size, drop_size/8,
			pyld->len, pyld->len/8);
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	/* reset driver's cache and copy the bitmask of new drop enabled pipes */
	memset(&ipa3_ctx->hw_stats->drop, 0, sizeof(ipa3_ctx->hw_stats->drop));
	ipa3_ctx->hw_stats->drop = *tmp_drop;

	dma_address = dma_map_single(ipa3_ctx->pdev,
		pyld->data,
		pyld->len,
		DMA_TO_DEVICE);
	if (dma_mapping_error(ipa3_ctx->pdev, dma_address)) {
		IPAERR("failed to DMA map\n");
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&coal_cmd_pyld);
		if (!coal_cmd_pyld) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto unmap;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], coal_cmd_pyld);
		++num_cmd;
	}

	/* setting the registers and init the stats pyld are done atomically */
	drop_mask.skip_pipeline_clear = false;
	drop_mask.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	drop_mask.value_mask = ~0;
	if (ipa3_ctx->ipa_hw_type < IPA_HW_v5_0) {
		drop_mask.offset = ipahal_get_reg_n_ofst(
			IPA_STAT_DROP_CNT_MASK_n,
			ipa3_ctx->ee);
		drop_mask.value = pipe_bitmask[0];
		drop_mask_pyld[0] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_REGISTER_WRITE,
			&drop_mask, false);
		if (!drop_mask_pyld[0]) {
			IPAERR("failed to construct register_write imm cmd\n");
			ret = -ENOMEM;
			goto destroy_coal_cmd;
		}
		desc[num_cmd].opcode = drop_mask_pyld[0]->opcode;
		desc[num_cmd].pyld = drop_mask_pyld[0]->data;
		desc[num_cmd].len = drop_mask_pyld[0]->len;
		desc[num_cmd].type = IPA_IMM_CMD_DESC;
		++num_cmd;
	} else {
		for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
			drop_mask.offset = ipahal_get_reg_nk_offset(
				IPA_STAT_DROP_CNT_MASK_EE_n_REG_k,
				ipa3_ctx->ee, i);
			drop_mask.value = pipe_bitmask[i];
			drop_mask_pyld[i] = ipahal_construct_imm_cmd(
				IPA_IMM_CMD_REGISTER_WRITE,
				&drop_mask, false);
			if (!drop_mask_pyld[i]) {
				int j;

				IPAERR(
					"failed to construct register_write imm cmd\n"
				);
				for (j = i - 1; j >= 0; j--)
					ipahal_destroy_imm_cmd(
						drop_mask_pyld[j]);
				ret = -ENOMEM;
				goto destroy_coal_cmd;
			}
			desc[num_cmd].opcode = drop_mask_pyld[i]->opcode;
			desc[num_cmd].pyld = drop_mask_pyld[i]->data;
			desc[num_cmd].len = drop_mask_pyld[i]->len;
			desc[num_cmd].type = IPA_IMM_CMD_DESC;
			++num_cmd;
		}
	}

	drop_base.skip_pipeline_clear = false;
	drop_base.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	drop_base.offset = ipahal_get_reg_n_ofst(IPA_STAT_DROP_CNT_BASE_n,
		ipa3_ctx->ee);
	drop_base.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(ap_stats_drop_ofst);
	drop_base.value_mask = ~0;
	drop_base_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&drop_base, false);
	if (!drop_base_pyld) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_drop_mask;
	}
	desc[num_cmd].opcode = drop_base_pyld->opcode;
	desc[num_cmd].pyld = drop_base_pyld->data;
	desc[num_cmd].len = drop_base_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	cmd.size = pyld->len;
	cmd.system_addr = dma_address;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(ap_stats_drop_ofst);
	cmd_pyld = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_drop_base;
	}
	desc[num_cmd].opcode = cmd_pyld->opcode;
	desc[num_cmd].pyld = cmd_pyld->data;
	desc[num_cmd].len = cmd_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	++num_cmd;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ret = 0;

destroy_imm:
	ipahal_destroy_imm_cmd(cmd_pyld);
destroy_drop_base:
	ipahal_destroy_imm_cmd(drop_base_pyld);
destroy_drop_mask:
	for (i = 0; i < IPA_EP_ARR_SIZE; i++)
		if (drop_mask_pyld[i])
			ipahal_destroy_imm_cmd(drop_mask_pyld[i]);
destroy_coal_cmd:
	if (coal_cmd_pyld)
		ipahal_destroy_imm_cmd(coal_cmd_pyld);
unmap:
	dma_unmap_single(ipa3_ctx->pdev, dma_address, pyld->len, DMA_TO_DEVICE);
destroy_init_pyld:
	ipahal_destroy_stats_init_pyld(pyld);
fail_free_tmp_drop:
		kfree(tmp_drop);
fail_free_desc:
		kfree(desc);
	return ret;
}

int ipa_client_get_stats(enum ipa_client_type client, u32 inst_id, struct ipa_drop_stats *out){
	int ret = 0;
	struct ipa_drop_stats *client_stat;
	int ep_idx, reg_idx;

	if (!out)
		return -EINVAL;

	if(client == -1){
		if (inst_id == 0) {
			client = IPA_CLIENT_ETHERNET_CONS;
		} else if (inst_id == 1) {
			client = IPA_CLIENT_ETHERNET2_CONS;
		} else {
			IPAERR("invalid inst_id %u\n", inst_id);
			return -EINVAL;
		}
	}

	if (client >= IPA_CLIENT_MAX ||
		!IPA_CLIENT_IS_CONS(client) ||
		IPA_CLIENT_IS_TEST(client)) {
		IPAERR("invalid client %d\n", client);
		return -EINVAL;
	}
	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return -EOPNOTSUPP;  /* Feature not enabled */

	ep_idx = ipa_get_ep_mapping(client);
	if (ep_idx == IPA_EP_NOT_ALLOCATED)
			return -ENODEV;  /* Endpoint not configured */

	reg_idx = ipahal_get_ep_reg_idx(ep_idx);
	if (!(ipa3_ctx->hw_stats->drop.init.enabled_bitmask[reg_idx] &
	      ipahal_get_ep_bit(ep_idx)))
			return -ENOENT;  /* Stats not enabled for this pipe */

	if (unlikely(in_interrupt() || in_atomic() || rcu_preempt_depth() > 0)) {
		IPADBG("In atomic/interrupt context. scheduling the work to query the stats.\n");
		schedule_work(&update_drop_stats_work);
		ret = 0;
	} else {
		/* reading stats will reset them in hardware */
		ret = ipa_get_drop_stats(NULL);
		if (ret) {
			IPAERR("ipa_get_drop_stats failed %d\n", ret);
			goto bail;
		}
	}

	client_stat = &ipa3_ctx->hw_stats->drop.stats.client[client];

	*out = *client_stat;

bail:
	return ret;
}
EXPORT_SYMBOL(ipa_client_get_stats);
int ipa_get_drop_stats(struct ipa_drop_stats_all *out)
{
	int i;
	int ret;
	struct ipahal_stats_get_offset_drop get_offset = { { 0 } };
	struct ipahal_stats_offset offset = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld[2];
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc[2];
	struct ipahal_stats_drop_all *stats;
	int num_cmd = 0;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	memset(desc, 0, sizeof(desc));
	memset(cmd_pyld, 0, sizeof(cmd_pyld));

	get_offset.init = ipa3_ctx->hw_stats->drop.init;
	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_DROP, &get_offset,
		&offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		return ret;
	}

	IPADBG_LOW("offset = %d size = %d\n", offset.offset, offset.size);

	if (offset.size == 0)
		return 0;

	mem.size = offset.size;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev,
		mem.size,
		&mem.phys_base,
		GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory\n");
		return ret;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&cmd_pyld[num_cmd]);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto free_dma_mem;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	cmd.is_read = true;
	cmd.clear_after_read = true;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(ap_stats_drop_ofst) + offset.offset;
	cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
		IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld[num_cmd]) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
	++num_cmd;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	stats = kzalloc(sizeof(*stats), GFP_KERNEL);
	if (!stats) {
		ret = -ENOMEM;
		goto destroy_imm;
	}

	ret = ipahal_parse_stats(IPAHAL_HW_STATS_DROP,
		&ipa3_ctx->hw_stats->drop.init, mem.base, stats);
	if (ret) {
		IPAERR("failed to parse stats (error %d)\n", ret);
		goto free_stats;
	}

	/*
	 * update driver cache.
	 * the stats were read from hardware with clear_after_read meaning
	 * hardware stats are 0 now
	 */
	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == -1 || ep_idx >= ipa3_get_max_num_pipes())
			continue;

		if (ipa3_ctx->ep[ep_idx].client != i)
			continue;

		ipa3_ctx->hw_stats->drop.stats.client[i].drop_byte_cnt +=
			stats->stats[ep_idx].drop_byte_cnt;
		ipa3_ctx->hw_stats->drop.stats.client[i].drop_packet_cnt +=
			stats->stats[ep_idx].drop_packet_cnt;
		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
			ipa3_ctx->hw_stats->drop.stats.client[i].accumulated_holb_time +=
				stats->stats[ep_idx].accumulated_holb_time;
			ipa3_ctx->hw_stats->drop.stats.client[i].holb_timer_count +=
				stats->stats[ep_idx].holb_timer_count;
		}
	}


	if (!out) {
		ret = 0;
		goto free_stats;
	}

	/* copy results to out parameter */
	*out = ipa3_ctx->hw_stats->drop.stats;

	ret = 0;
free_stats:
	kfree(stats);
destroy_imm:
	for (i = 0; i < num_cmd; i++)
		ipahal_destroy_imm_cmd(cmd_pyld[i]);
free_dma_mem:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
	return ret;

}

int ipa_reset_drop_stats(enum ipa_client_type client)
{
	int ret;
	struct ipa_drop_stats *stats;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	if (client >= IPA_CLIENT_MAX) {
		IPAERR("invalid client %d\n", client);
		return -EINVAL;
	}

	/* reading stats will reset them in hardware */
	ret = ipa_get_drop_stats(NULL);
	if (ret) {
		IPAERR("ipa_get_drop_stats failed %d\n", ret);
		return ret;
	}

	/* reset driver's cache */
	stats = &ipa3_ctx->hw_stats->drop.stats.client[client];
	memset(stats, 0, sizeof(*stats));
	return 0;
}

int ipa_reset_all_drop_stats(void)
{
	int ret;
	struct ipa_drop_stats_all *stats;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	/* reading stats will reset them in hardware */
	ret = ipa_get_drop_stats(NULL);
	if (ret) {
		IPAERR("ipa_get_drop_stats failed %d\n", ret);
		return ret;
	}

	/* reset driver's cache */
	stats = &ipa3_ctx->hw_stats->drop.stats;
	memset(stats, 0, sizeof(*stats));
	return 0;
}

/*
 * Map the NAT and CT stats counters through the SRAM direct access window, so
 * ipa_read_nat_ct_stats() can read them without an immediate command. The
 * mapping is kept for the lifetime of the driver. Failing to map is not fatal:
 * ipa_get_nat_ct_stats() does not need it, and ipa_read_nat_ct_stats() then
 * returns -ENODEV.
 */
static void ipa_map_nat_ct_stats(void)
{
	phys_addr_t phys;

	if (ipa3_ctx->hw_stats->nat_ct.mmio)
		return;

	phys = ipa3_ctx->ipa_wrapper_base +
		ipa3_ctx->ctrl->ipa_reg_base_ofst +
		ipahal_get_reg_n_ofst(IPA_SW_AREA_RAM_DIRECT_ACCESS_n,
			ipa3_ctx->smem_restricted_bytes / 4) +
		IPA_MEM_PART(nat_ct_stats_counters_ofst);

	/* The counters are read one 64-bit word at a time */
	if (!IS_ALIGNED(phys, sizeof(u64))) {
		IPAERR("NAT and CT stats at %pa are not 64-bit aligned\n", &phys);
		return;
	}

	ipa3_ctx->hw_stats->nat_ct.mmio = ioremap(phys,
		IPA_MEM_PART(nat_ct_stats_counters_size));
	if (!ipa3_ctx->hw_stats->nat_ct.mmio)
		IPAERR("fail to ioremap NAT and CT stats\n");
}

int ipa_init_nat_ct_stats(void)
{
	struct ipahal_stats_init_pyld *pyld;
	struct ipahal_stats_init_pyld *cfg_pyld = NULL;
	struct ipahal_stats_nat_ct_cfg cfg = { { 0 } };
	struct {
		u32 size;
		dma_addr_t system_addr;
		u32 local_addr;
	} cfg_dma_cmds[3];
	struct ipahal_imm_cmd_pyld *cfg_cmd_pyld[ARRAY_SIZE(cfg_dma_cmds)] =
		{ NULL };
	struct ipa_hw_stats_nat_ct *nat_ct;
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld = NULL;
	struct ipahal_imm_cmd_register_write reg_write = {0};
	struct ipahal_imm_cmd_pyld *reg_write_pyld[10] = {0};
	struct ipahal_imm_cmd_pyld *coal_cmd_pyld = NULL;
	struct ipa3_desc desc[IPA_INIT_NAT_CT_STATS_MAX_CMD_NUM] = { {0} };
	dma_addr_t dma_address, cfg_dma_address;
	u32 entry_size;
	int ret;
	int num_cmd = 0;
	int i;

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v7_0)
		return 0;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	nat_ct = &ipa3_ctx->hw_stats->nat_ct;
	entry_size = ipahal_stats_get_hw_entry_size(IPAHAL_HW_STATS_NAT_CT);
	if (IPA_MEM_PART(nat_ct_stats_counters_size) % entry_size) {
		IPAERR("NAT/CT SRAM partition size %u not a multiple of %u\n",
			IPA_MEM_PART(nat_ct_stats_counters_size), entry_size);
		ret = -EINVAL;
		goto clear_capacity;
	}
	/*
	 * Both CFG partitions must be exactly one bitmap so the boot-time CFG
	 * DMA fully initializes each partition.
	 */
	if (IPA_MEM_PART(nat_ct_stats_cfg_size) != IPAHAL_NAT_CT_CFG_BYTES ||
	    IPA_MEM_PART(nat_ct_drop_stats_cfg_size) !=
		    IPAHAL_NAT_CT_CFG_BYTES) {
		IPAERR("invalid NAT/CT CFG partition sizes %u/%u (expected %u)\n",
			IPA_MEM_PART(nat_ct_stats_cfg_size),
			IPA_MEM_PART(nat_ct_drop_stats_cfg_size),
			IPAHAL_NAT_CT_CFG_BYTES);
		ret = -EINVAL;
		goto clear_capacity;
	}
	nat_ct->init.max_counters =
		IPA_MEM_PART(nat_ct_stats_counters_size) / entry_size;

	IPADBG("max_counters = %d\n",
		ipa3_ctx->hw_stats->nat_ct.init.max_counters);

	pyld = ipahal_stats_generate_init_pyld(IPAHAL_HW_STATS_NAT_CT,
		&ipa3_ctx->hw_stats->nat_ct.init, false);
	if (!pyld) {
		IPAERR("failed to generate pyld\n");
		ret = -ENOMEM;
		goto clear_capacity;
	}

	/*
	 * Drop counters use the same entry format and max_counters as the
	 * normal counters, so the same zeroed init payload initializes both.
	 */
	if (pyld->len > IPA_MEM_PART(nat_ct_drop_stats_counters_size)) {
		IPAERR("NAT/CT drop SRAM partition too small %u < %u\n",
			IPA_MEM_PART(nat_ct_drop_stats_counters_size),
			pyld->len);
		ret = -EINVAL;
		goto destroy_init_pyld;
	}

	dma_address = dma_map_single(ipa3_ctx->pdev,
		pyld->data,
		pyld->len,
		DMA_TO_DEVICE);
	if (dma_mapping_error(ipa3_ctx->pdev, dma_address)) {
		IPAERR("failed to DMA map\n");
		ret = -EPERM;
		goto destroy_init_pyld;
	}

	cfg_pyld = ipahal_stats_generate_nat_ct_cfg_pyld(&cfg,
		IPAHAL_NAT_CT_MAX_COUNTERS, false);
	if (!cfg_pyld) {
		IPAERR("failed to generate NAT/CT cfg pyld\n");
		ret = -ENOMEM;
		goto unmap;
	}
	cfg_dma_address = dma_map_single(ipa3_ctx->pdev, cfg_pyld->data,
		cfg_pyld->len, DMA_TO_DEVICE);
	if (dma_mapping_error(ipa3_ctx->pdev, cfg_dma_address)) {
		IPAERR("failed to DMA map NAT/CT cfg pyld\n");
		ret = -EPERM;
		goto destroy_cfg_pyld;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&coal_cmd_pyld);
		if (!coal_cmd_pyld) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto unmap_cfg;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], coal_cmd_pyld);
		num_cmd++;
	}

	/* 1. IPA_STAT_NAT_AND_CONN_TRACK_IPV4_BASE */
	reg_write.skip_pipeline_clear = false;
	reg_write.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	reg_write.offset = ipahal_get_reg_ofst(IPA_STAT_NAT_AND_CONN_TRACK_IPV4_BASE);
	reg_write.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_stats_counters_ofst);
	reg_write.value_mask = ~0;
	reg_write_pyld[0] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[0]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[0]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[0]->data;
	desc[num_cmd].len = reg_write_pyld[0]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 2. IPA_STAT_NAT_AND_CONN_TRACK_IPV6_BASE */
	reg_write.offset = ipahal_get_reg_ofst(IPA_STAT_NAT_AND_CONN_TRACK_IPV6_BASE);
	reg_write.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_stats_counters_ofst);
	reg_write_pyld[1] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[1]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[1]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[1]->data;
	desc[num_cmd].len = reg_write_pyld[1]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 3. IPA_STAT_NAT_AND_CONN_TRACK_IPV4_CFG_BASE */
	reg_write.offset = ipahal_get_reg_ofst(IPA_STAT_NAT_AND_CONN_TRACK_IPV4_CFG_BASE);
	reg_write.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_stats_cfg_ofst);
	reg_write_pyld[2] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[2]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[2]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[2]->data;
	desc[num_cmd].len = reg_write_pyld[2]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 4. IPA_STAT_NAT_AND_CONN_TRACK_IPV6_CFG_BASE */
	reg_write.offset = ipahal_get_reg_ofst(IPA_STAT_NAT_AND_CONN_TRACK_IPV6_CFG_BASE);
	reg_write.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_stats_cfg_ofst);
	reg_write_pyld[3] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[3]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[3]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[3]->data;
	desc[num_cmd].len = reg_write_pyld[3]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 5. IPA_STAT_NAT_AND_CONN_TRACK_MAX_COUNTERS */
	reg_write.offset = ipahal_get_reg_ofst(IPA_STAT_NAT_AND_CONN_TRACK_MAX_COUNTERS);
	reg_write.value =
		(((u32)ipa3_ctx->hw_stats->nat_ct.init.max_counters <<
		  IPAHAL_STAT_IPV6_MAX_COUNTERS_SHFT) &
		 IPAHAL_STAT_IPV6_MAX_COUNTERS_BMSK) |
		(((u32)ipa3_ctx->hw_stats->nat_ct.init.max_counters <<
		  IPAHAL_STAT_IPV4_MAX_COUNTERS_SHFT) &
		 IPAHAL_STAT_IPV4_MAX_COUNTERS_BMSK);
	reg_write_pyld[4] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[4]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[4]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[4]->data;
	desc[num_cmd].len = reg_write_pyld[4]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 6. IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV4_BASE */
	reg_write.offset = ipahal_get_reg_ofst(
		IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV4_BASE);
	reg_write.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_drop_stats_counters_ofst);
	reg_write_pyld[5] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[5]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[5]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[5]->data;
	desc[num_cmd].len = reg_write_pyld[5]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 7. IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV6_BASE */
	reg_write.offset = ipahal_get_reg_ofst(
		IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV6_BASE);
	reg_write_pyld[6] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[6]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[6]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[6]->data;
	desc[num_cmd].len = reg_write_pyld[6]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 8. IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV4_CFG_BASE */
	reg_write.offset = ipahal_get_reg_ofst(
		IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV4_CFG_BASE);
	reg_write.value = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_drop_stats_cfg_ofst);
	reg_write_pyld[7] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[7]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[7]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[7]->data;
	desc[num_cmd].len = reg_write_pyld[7]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 9. IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV6_CFG_BASE */
	reg_write.offset = ipahal_get_reg_ofst(
		IPA_DROP_STAT_NAT_AND_CONN_TRACK_IPV6_CFG_BASE);
	reg_write_pyld[8] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[8]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[8]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[8]->data;
	desc[num_cmd].len = reg_write_pyld[8]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 10. IPA_DROP_STAT_NAT_AND_CONN_TRACK_MAX_COUNTERS */
	reg_write.offset = ipahal_get_reg_ofst(
		IPA_DROP_STAT_NAT_AND_CONN_TRACK_MAX_COUNTERS);
	reg_write.value =
		(((u32)ipa3_ctx->hw_stats->nat_ct.init.max_counters <<
		  IPV6_MAX_COUNTERS_SHFT) & IPV6_MAX_COUNTERS_BMSK) |
		(((u32)ipa3_ctx->hw_stats->nat_ct.init.max_counters <<
		  IPV4_MAX_COUNTERS_SHFT) & IPV4_MAX_COUNTERS_BMSK);
	reg_write_pyld[9] = ipahal_construct_imm_cmd(IPA_IMM_CMD_REGISTER_WRITE,
		&reg_write, false);
	if (!reg_write_pyld[9]) {
		IPAERR("failed to construct register_write imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = reg_write_pyld[9]->opcode;
	desc[num_cmd].pyld = reg_write_pyld[9]->data;
	desc[num_cmd].len = reg_write_pyld[9]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 11. Init payload */
	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_FULL_PIPELINE_CLEAR;
	cmd.size = pyld->len;
	cmd.system_addr = dma_address;
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes + IPA_MEM_PART(nat_ct_stats_counters_ofst);
	cmd_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}
	desc[num_cmd].opcode = cmd_pyld->opcode;
	desc[num_cmd].pyld = cmd_pyld->data;
	desc[num_cmd].len = cmd_pyld->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	/* 12. Normal CFG; 13. drop counters; 14. drop CFG payloads */
	cfg_dma_cmds[0].size = cfg_pyld->len;
	cfg_dma_cmds[0].system_addr = cfg_dma_address;
	cfg_dma_cmds[0].local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_stats_cfg_ofst);
	cfg_dma_cmds[1].size = pyld->len;
	cfg_dma_cmds[1].system_addr = dma_address;
	cfg_dma_cmds[1].local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_drop_stats_counters_ofst);
	cfg_dma_cmds[2].size = cfg_pyld->len;
	cfg_dma_cmds[2].system_addr = cfg_dma_address;
	cfg_dma_cmds[2].local_addr = ipa3_ctx->smem_restricted_bytes +
		IPA_MEM_PART(nat_ct_drop_stats_cfg_ofst);
	for (i = 0; i < ARRAY_SIZE(cfg_cmd_pyld); i++) {
		cmd.size = cfg_dma_cmds[i].size;
		cmd.system_addr = cfg_dma_cmds[i].system_addr;
		cmd.local_addr = cfg_dma_cmds[i].local_addr;
		cfg_cmd_pyld[i] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
		if (!cfg_cmd_pyld[i]) {
			IPAERR("failed to construct dma_shared_mem imm cmd\n");
			ret = -ENOMEM;
			goto destroy_imm;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd++], cfg_cmd_pyld[i]);
	}

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ipa_map_nat_ct_stats();
	ret = 0;

destroy_imm:
	for (i = 0; i < ARRAY_SIZE(cfg_cmd_pyld); i++)
		if (cfg_cmd_pyld[i])
			ipahal_destroy_imm_cmd(cfg_cmd_pyld[i]);
	if (cmd_pyld)
		ipahal_destroy_imm_cmd(cmd_pyld);
	for (i = 0; i < ARRAY_SIZE(reg_write_pyld); i++)
		if (reg_write_pyld[i])
			ipahal_destroy_imm_cmd(reg_write_pyld[i]);
	if (coal_cmd_pyld)
		ipahal_destroy_imm_cmd(coal_cmd_pyld);
unmap_cfg:
	dma_unmap_single(ipa3_ctx->pdev, cfg_dma_address, cfg_pyld->len,
		DMA_TO_DEVICE);
destroy_cfg_pyld:
	ipahal_destroy_stats_init_pyld(cfg_pyld);
unmap:
	dma_unmap_single(ipa3_ctx->pdev, dma_address, pyld->len, DMA_TO_DEVICE);
destroy_init_pyld:
	ipahal_destroy_stats_init_pyld(pyld);
clear_capacity:
	/* Capacity stays published only if counters and CFG were initialized. */
	if (ret)
		nat_ct->init.max_counters = 0;
	return ret;
}

int ipa_get_nat_ct_stats_range(u16 start_index, u16 end_index,
	struct ipahal_stats_nat_ct *out, u16 out_count)
{
	struct ipahal_stats_get_offset_nat_ct get_offset = { 0 };
	struct ipahal_stats_offset offset = { 0 };
	struct ipahal_stats_offset end_offset = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld[2] = {0};
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc[2] = { {0} };
	u32 stats_count;
	u32 stats_idx;
	int ret;
	int num_cmd = 0;
	int i;

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v7_0) {
		return -ENODEV;
	}

	if (!out)
		return -EINVAL;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled)) {
		return -EPERM;
	}

	get_offset.max_counters = ipa3_ctx->hw_stats->nat_ct.init.max_counters;
	if (start_index < 1 || start_index > end_index ||
		end_index > get_offset.max_counters)
		return -EINVAL;

	stats_count = end_index - start_index + 1;
	if (out_count < stats_count)
		return -ENOSPC;

	get_offset.counter_index = start_index;

	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_NAT_CT, &get_offset, &offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		return ret;
	}

	get_offset.counter_index = end_index;
	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_NAT_CT, &get_offset,
		&end_offset);
	if (ret) {
		IPAERR("failed to get end offset from hal %d\n", ret);
		return ret;
	}

	mem.size = end_offset.offset + end_offset.size - offset.offset;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev, mem.size, &mem.phys_base, GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory\n");
		return -ENOMEM;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) !=
		IPA_EP_NOT_ALLOCATED && !ipa3_ctx->ulso_wa) {
		ipa_close_coal_frame(&cmd_pyld[num_cmd]);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("failed to construct coal close IC\n");
			ret = -ENOMEM;
			goto free_dma;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		num_cmd++;
	}

	cmd.is_read = true;
	cmd.clear_after_read = true; /* Typically read-and-clear for stats */
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;

	/* Calculate local address */
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes + IPA_MEM_PART(nat_ct_stats_counters_ofst) + offset.offset;

	cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld[num_cmd]) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto destroy_imm;
	}

	desc[num_cmd].opcode = cmd_pyld[num_cmd]->opcode;
	desc[num_cmd].pyld = cmd_pyld[num_cmd]->data;
	desc[num_cmd].len = cmd_pyld[num_cmd]->len;
	desc[num_cmd].type = IPA_IMM_CMD_DESC;
	num_cmd++;

	ret = ipa3_send_cmd(num_cmd, desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	for (stats_idx = 0; stats_idx < stats_count; stats_idx++) {
		ret = ipahal_parse_stats(IPAHAL_HW_STATS_NAT_CT, NULL,
			(u8 *)mem.base + stats_idx * offset.size, &out[stats_idx]);
		if (ret) {
			IPAERR("failed to parse stats\n");
			break;
		}
	}

destroy_imm:
	for (i = 0; i < num_cmd; i++)
		ipahal_destroy_imm_cmd(cmd_pyld[i]);
free_dma:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
	return ret;
}

int ipa_get_nat_ct_stats(u16 counter_index,
	struct ipahal_stats_nat_ct *out)
{
	return ipa_get_nat_ct_stats_range(counter_index, counter_index, out, 1);
}

/*
 * ipa_read_nat_ct_stats() - Read a NAT and CT stats counter from SRAM
 *
 * Unlike ipa_get_nat_ct_stats(), the counter is read through the SRAM direct
 * access window: no immediate command is sent and the counter is not cleared,
 * so it keeps counting from its previous value. Each 64-bit word is read in a
 * single access, which HW updates atomically.
 *
 * The caller must hold an IPA clock vote.
 */
int ipa_read_nat_ct_stats(u16 counter_index,
	struct ipahal_stats_nat_ct *out)
{
	struct ipahal_stats_get_offset_nat_ct get_offset = { 0 };
	struct ipahal_stats_offset offset = { 0 };
	u64 raw[4];
	u32 i;
	int ret;

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v7_0)
		return -ENODEV;

	if (!out)
		return -EINVAL;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return -EPERM;

	if (!ipa3_ctx->hw_stats->nat_ct.mmio)
		return -ENODEV;

	get_offset.counter_index = counter_index;
	get_offset.max_counters = ipa3_ctx->hw_stats->nat_ct.init.max_counters;

	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_NAT_CT, &get_offset, &offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		return ret;
	}

	if (offset.size > sizeof(raw)) {
		IPAERR("counter size %u is larger than %zu\n",
			offset.size, sizeof(raw));
		return -EINVAL;
	}

	for (i = 0; i < offset.size / sizeof(raw[0]); i++)
		raw[i] = readq_relaxed(ipa3_ctx->hw_stats->nat_ct.mmio +
			offset.offset + i * sizeof(raw[0]));

	return ipahal_parse_stats(IPAHAL_HW_STATS_NAT_CT, NULL, raw, out);
}

int ipa_set_nat_ct_stats(u16 counter_index,
	struct ipahal_stats_nat_ct stats)
{
	struct ipahal_stats_get_offset_nat_ct get_offset = { 0 };
	struct ipahal_stats_offset offset = { 0 };
	struct ipahal_imm_cmd_dma_shared_mem cmd = { 0 };
	struct ipahal_imm_cmd_pyld *cmd_pyld = NULL;
	struct ipa_mem_buffer mem;
	struct ipa3_desc desc = { 0 };
	int ret;

	if (ipa3_ctx->ipa_hw_type < IPA_HW_v7_0)
		return -ENODEV;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return -EPERM;

	get_offset.counter_index = counter_index;
	get_offset.max_counters = ipa3_ctx->hw_stats->nat_ct.init.max_counters;

	ret = ipahal_stats_get_offset(IPAHAL_HW_STATS_NAT_CT, &get_offset, &offset);
	if (ret) {
		IPAERR("failed to get offset from hal %d\n", ret);
		return ret;
	}

	mem.size = offset.size;
	mem.base = dma_alloc_coherent(ipa3_ctx->pdev, mem.size, &mem.phys_base, GFP_KERNEL);
	if (!mem.base) {
		IPAERR("fail to alloc DMA memory\n");
		return -ENOMEM;
	}

	ipahal_set_nat_ct_sw_stats(mem.base, stats);

	cmd.is_read = false;
	cmd.skip_pipeline_clear = false;
	cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	cmd.size = mem.size;
	cmd.system_addr = mem.phys_base;

	/* Calculate local address */
	cmd.local_addr = ipa3_ctx->smem_restricted_bytes + IPA_MEM_PART(nat_ct_stats_counters_ofst) + offset.offset;

	cmd_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_DMA_SHARED_MEM, &cmd, false);
	if (!cmd_pyld) {
		IPAERR("failed to construct dma_shared_mem imm cmd\n");
		ret = -ENOMEM;
		goto free_dma;
	}

	desc.opcode = cmd_pyld->opcode;
	desc.pyld = cmd_pyld->data;
	desc.len = cmd_pyld->len;
	desc.type = IPA_IMM_CMD_DESC;

	ret = ipa3_send_cmd(1, &desc);
	if (ret) {
		IPAERR("failed to send immediate command (error %d)\n", ret);
		goto destroy_imm;
	}

	ret = 0;

destroy_imm:
	ipahal_destroy_imm_cmd(cmd_pyld);
free_dma:
	dma_free_coherent(ipa3_ctx->pdev, mem.size, mem.base, mem.phys_base);
	return ret;
}

#ifndef CONFIG_DEBUG_FS
static ssize_t quota_store(struct device *dev, struct device_attribute *attr, const char *ubuf, size_t count)
{
	s8 client = 0;
	int ret;

	mutex_lock(&ipa3_ctx->lock);

	ret = kstrtos8(ubuf, 0, &client);
	if (ret != 0)
	{
		mutex_unlock(&ipa3_ctx->lock);
		return ret;
	}

	if (client == -1)
		ipa_reset_all_quota_stats();
	else
		ipa_reset_quota_stats(client);

	mutex_unlock(&ipa3_ctx->lock);
	return count;
}

static ssize_t quota_show(struct device *dev, struct device_attribute *attr, char *ubuf)
{
	int nbytes = 0;
	struct ipa_quota_stats_all *out;
	int i, reg_idx;
	int res;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	mutex_lock(&ipa3_ctx->lock);
	res = ipa_get_quota_stats(out);
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree(out);
		return res;
	}
	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == -1)
			continue;

		if (IPA_CLIENT_IS_TEST(i))
			continue;

		reg_idx = ipahal_get_ep_reg_idx(ep_idx);
		if (!(ipa3_ctx->hw_stats->quota.init.enabled_bitmask[reg_idx] &
			ipahal_get_ep_bit(ep_idx)))
			continue;

		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"%s:\n",
			ipa_clients_strings[i]);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv4_bytes=%llu\n",
			out->client[ep_idx].num_ipv4_bytes);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv6_bytes=%llu\n",
			out->client[ep_idx].num_ipv6_bytes);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv4_pkts=%u\n",
			out->client[ep_idx].num_ipv4_pkts);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv6_pkts=%u\n",
			out->client[ep_idx].num_ipv6_pkts);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"\n");

	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree(out);

	memcpy(ubuf, dbg_buff, nbytes);
	return nbytes;
}

static ssize_t tethering_store(struct device *dev, struct device_attribute *attr, const char *ubuf, size_t count)
{
	s8 client = 0;
	int ret;

	mutex_lock(&ipa3_ctx->lock);

	ret = kstrtos8(ubuf, 0, &client);
	if (ret != 0)
	{
		mutex_unlock(&ipa3_ctx->lock);
		return ret;
	}

	if (client == -1)
		ipa_reset_all_teth_stats();
	else
		ipa_reset_all_cons_teth_stats(client);

	mutex_unlock(&ipa3_ctx->lock);
	return count;
}

static ssize_t tethering_show(struct device *dev, struct device_attribute *attr, char *ubuf)
{
	int nbytes = 0;
	struct ipa_quota_stats_all *out;
	int i, j, prod_reg, cons_reg;
	int res;

	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	mutex_lock(&ipa3_ctx->lock);

	res = ipa_get_teth_stats();
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree(out);
		return res;
	}

	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == IPA_EP_NOT_ALLOCATED)
			continue;

		if (!IPA_CLIENT_IS_PROD(i))
			continue;

		if (IPA_CLIENT_IS_TEST(i))
			continue;

		prod_reg = ipahal_get_ep_reg_idx(ep_idx);
		if (!(ipa3_ctx->hw_stats->teth.init.prod_bitmask[prod_reg] &
			ipahal_get_ep_bit(ep_idx)))
			continue;

		res = ipa_query_teth_stats(i, out, false);
		if (res) {
			mutex_unlock(&ipa3_ctx->lock);
			kfree(out);
			return res;
		}

		for (j = 0; j < IPA_CLIENT_MAX; j++) {
			int cons_idx = ipa_get_ep_mapping(j);

			if (cons_idx == IPA_EP_NOT_ALLOCATED)
				continue;

			if (IPA_CLIENT_IS_TEST(j))
				continue;

			cons_reg = ipahal_get_ep_reg_idx(cons_idx);
			if (!(ipa3_ctx->hw_stats->teth.init.
				cons_bitmask[ep_idx][cons_reg]
				& ipahal_get_ep_bit(cons_idx)))
				continue;

			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"%s->%s:\n",
				ipa_clients_strings[i],
				ipa_clients_strings[j]);
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"num_ipv4_bytes=%llu\n",
				out->client[cons_idx].num_ipv4_bytes);
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"num_ipv6_bytes=%llu\n",
				out->client[cons_idx].num_ipv6_bytes);
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"num_ipv4_pkts=%u\n",
				out->client[cons_idx].num_ipv4_pkts);
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"num_ipv6_pkts=%u\n",
				out->client[cons_idx].num_ipv6_pkts);
			/* Non-IP counters are non-zero only when the pair's
			 * Non-IP bit is set.
			 */
			if ((ipa3_ctx->hw_stats->teth.init.nonip_bitmask[
				prod_reg] & ipahal_get_ep_bit(ep_idx)) ||
				(ipa3_ctx->hw_stats->teth.init.nonip_bitmask[
				cons_reg] & ipahal_get_ep_bit(cons_idx))) {
				nbytes += scnprintf(dbg_buff + nbytes,
					IPA_MAX_MSG_LEN - nbytes,
					"num_nonip_bytes=%llu\n",
					out->client[cons_idx].num_nonip_bytes);
				nbytes += scnprintf(dbg_buff + nbytes,
					IPA_MAX_MSG_LEN - nbytes,
					"num_nonip_pkts=%u\n",
					out->client[cons_idx].num_nonip_pkts);
			}
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"\n");
		}
	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree(out);

	memcpy(ubuf, dbg_buff, nbytes);
	return nbytes;
}

static ssize_t flt_rt_store(struct device *dev, struct device_attribute *attr, const char *ubuf, size_t count)
{
	struct ipa_ioc_flt_rt_query *query;
	int pyld_size = 0;
	int max_cnt_id;
	int ret;

	max_cnt_id = (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) ?
		IPA_MAX_FLT_RT_CNT_INDEX_V7 : IPA_MAX_FLT_RT_CNT_INDEX;

	query = kzalloc(sizeof(struct ipa_ioc_flt_rt_query),
		GFP_KERNEL);
	if (!query)
		return -ENOMEM;
	query->stats_size = sizeof(struct ipa_flt_rt_stats);
	pyld_size = max_cnt_id *
		sizeof(struct ipa_flt_rt_stats);
	query->stats = (uint64_t)kzalloc(pyld_size, GFP_KERNEL);
	if (!query->stats) {
		kfree(query);
		return -ENOMEM;
	}

	mutex_lock(&ipa3_ctx->lock);
	if (count >= sizeof(dbg_buff)) {
		ret = -EFAULT;
		goto bail;
	}

	memcpy(dbg_buff, ubuf, count);

	dbg_buff[count] = '\0';
	if (strcmp(dbg_buff, "reset\n") == 0) {
		query->reset = 1;
		query->start_id = 1;
		query->end_id = max_cnt_id;
		ipa_get_flt_rt_stats(query);
	} else {
		IPAERR("unsupport flt_rt command\n");
	}

	ret = count;
bail:
	kfree((void *)(uintptr_t)(query->stats));
	kfree(query);
	mutex_unlock(&ipa3_ctx->lock);
	return ret;
}

static ssize_t flt_rt_show(struct device *dev, struct device_attribute *attr, char *ubuf)
{
	int nbytes = 0;
	int i;
	int res;
	int pyld_size = 0;
	int max_cnt_id;
	struct ipa_ioc_flt_rt_query *query;

	max_cnt_id = (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) ?
		IPA_MAX_FLT_RT_CNT_INDEX_V7 : IPA_MAX_FLT_RT_CNT_INDEX;

	query = kzalloc(sizeof(struct ipa_ioc_flt_rt_query),
		GFP_KERNEL);
	if (!query)
		return -ENOMEM;
	query->start_id = 1;
	query->end_id = max_cnt_id;
	query->reset = false;
	query->stats_size = sizeof(struct ipa_flt_rt_stats);
	pyld_size = max_cnt_id *
		sizeof(struct ipa_flt_rt_stats);
	query->stats = (uint64_t)kzalloc(pyld_size, GFP_KERNEL);
	if (!query->stats) {
		kfree(query);
		return -ENOMEM;
	}
	mutex_lock(&ipa3_ctx->lock);
	res = ipa_get_flt_rt_stats(query);
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree((void *)(uintptr_t)(query->stats));
		kfree(query);
		return res;
	}
	for (i = 0; i < max_cnt_id; i++) {
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"cnt_id: %d\n", i + 1);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_pkts: %d\n",
			((struct ipa_flt_rt_stats *)
			query->stats)[i].num_pkts);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_pkts_hash: %d\n",
			((struct ipa_flt_rt_stats *)
			query->stats)[i].num_pkts_hash);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_bytes: %lld\n",
			((struct ipa_flt_rt_stats *)
			query->stats)[i].num_bytes);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"\n");
	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree((void *)(uintptr_t)(query->stats));
	kfree(query);
	memcpy(ubuf, dbg_buff, nbytes);
	return nbytes;
}

static ssize_t drop_store(struct device *dev, struct device_attribute *attr, const char *ubuf, size_t count)
{
	s8 client = 0;
	int ret;

	mutex_lock(&ipa3_ctx->lock);

	ret = kstrtos8(ubuf, 0, &client);
	if (ret != 0)
	{
		mutex_unlock(&ipa3_ctx->lock);
		return ret;
	}

	if (client == -1)
		ipa_reset_all_drop_stats();
	else
		ipa_reset_drop_stats(client);
	
	mutex_unlock(&ipa3_ctx->lock);
	return count;	
}

static ssize_t drop_show(struct device *dev, struct device_attribute *attr, char *ubuf)
{
	int nbytes = 0;
	struct ipa_drop_stats_all *out;
	int i, reg_idx;
	int res;

	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	mutex_lock(&ipa3_ctx->lock);
	res = ipa_get_drop_stats(out);
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree(out);
		return res;
	}

	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == IPA_EP_NOT_ALLOCATED)
			continue;

		if (!IPA_CLIENT_IS_CONS(i))
			continue;

		if (IPA_CLIENT_IS_TEST(i))
			continue;

		reg_idx = ipahal_get_ep_reg_idx(ep_idx);
		if (!(ipa3_ctx->hw_stats->drop.init.enabled_bitmask[reg_idx] &
			ipahal_get_ep_bit(ep_idx)))
			continue;

		/* Use more descriptive names for WLAN2_CONS pipes */
		if(i == IPA_CLIENT_WLAN2_CONS) {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"IPA_CLIENT_WLAN2_HIGHSPEED_CONS:\n");
		} else if(i == IPA_CLIENT_WLAN2_CONS1 ||
				i == IPA_CLIENT_WLAN4_CONS) {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				" IPA_CLIENT_WLAN2_LOWSPEED_CONS:\n");
		} else {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"%s:\n",
				ipa_clients_strings[i]);
		}

		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"drop_byte_cnt=%llu\n",
			out->client[i].drop_byte_cnt);

		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"drop_packet_cnt=%llu\n",
			out->client[i].drop_packet_cnt);

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"accumulated_holb_time=%llu\n",
				out->client[i].accumulated_holb_time);
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"holb_timer_count=%u\n",
				out->client[i].holb_timer_count);
		}
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"\n");
	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree(out);

	memcpy(ubuf, dbg_buff, nbytes);
	return nbytes;
}

static ssize_t enable_drop_stats_store(struct device *dev, struct device_attribute *attr, const char *ubuf, size_t count)
{
	unsigned int pipe_num = 0;
	bool enable_pipe = true;
	u32 pipe_bitmask[IPA_EP_ARR_SIZE] = {0};
	u32 pipe_ep_reg_idx = 0;
	u32 pipe_ep_reg_bit = 0;
	char seprator = ',';
	int i, j;
	bool is_pipe = false;
	ssize_t ret;
	int pipe_num_temp;

	if (ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled) {
		for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
			pipe_bitmask[i] =
				ipa3_ctx->hw_stats->drop.init.enabled_bitmask[i];
		}
	}

	mutex_lock(&ipa3_ctx->lock);
	if (count >= sizeof(dbg_buff)) {
		ret = -EFAULT;
		goto bail;
	}

	memcpy(dbg_buff, ubuf, count);
	dbg_buff[count] = '\0';
	IPADBG("data is %s", dbg_buff);

	i = 0;
	while (dbg_buff[i] != ' ' && i < count)
		i++;
	j = i;
	i++;
	if (i < count) {
		if (dbg_buff[i] == '0') {
			enable_pipe = false;
			IPADBG("Drop stats will be disabled for pipes:");
		}
	}

	for (i = 0; i < j; i++) {
		if (dbg_buff[i] >= '0' && dbg_buff[i] <= '9') {
			pipe_num = (pipe_num * 10) + (dbg_buff[i] - '0');
			pipe_ep_reg_idx = ipahal_get_ep_reg_idx(pipe_num);
			pipe_ep_reg_bit = ipahal_get_ep_bit(pipe_num);
			is_pipe = true;
		}
		pipe_num_temp = ipa3_get_client_by_pipe(pipe_num);
		if (dbg_buff[i] == seprator) {
			/* Removing ADPL and ODL stats as Q6 supports it from IPA_5_0 */
			if ((pipe_num_temp == IPA_CLIENT_USB_DPL_CONS ||
				pipe_num_temp == IPA_CLIENT_ODL_DPL_CONS) &&
				ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0) {
				pipe_num = 0;
				is_pipe = false;
				continue;
			}

			else if (pipe_num >= 0 && pipe_num < ipa3_ctx->ipa_num_pipes
				&& pipe_num_temp < IPA_CLIENT_MAX) {
				IPADBG("pipe number %u\n", pipe_num);
				if (enable_pipe)
					pipe_bitmask[pipe_ep_reg_idx] |=
						pipe_ep_reg_bit;
				else
					pipe_bitmask[pipe_ep_reg_idx] &=
						~pipe_ep_reg_bit;
			}
			pipe_num = 0;
			is_pipe = false;
		}
	}
	pipe_num_temp = ipa3_get_client_by_pipe(pipe_num);
	/* Removing ADPL and ODL stats as Q6 supports it from IPA_5_0 */
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0 &&
		(pipe_num_temp == IPA_CLIENT_USB_DPL_CONS ||
		pipe_num_temp == IPA_CLIENT_ODL_DPL_CONS)) {
		IPAERR("Enable/Disable hw stats on DPL is not supported");
	} else if (is_pipe && pipe_num >= 0 && pipe_num < ipa3_ctx->ipa_num_pipes &&
		ipa3_get_client_by_pipe(pipe_num) < IPA_CLIENT_MAX) {
		IPADBG("pipe number %u\n", pipe_num);
		if (enable_pipe)
			pipe_bitmask[pipe_ep_reg_idx] |= pipe_ep_reg_bit;
		else
			pipe_bitmask[pipe_ep_reg_idx] &= ~pipe_ep_reg_bit;
	}

	ipa_init_drop_stats(pipe_bitmask);
	ret = count;
bail:
	mutex_unlock(&ipa3_ctx->lock);
	return ret;
}

static DEVICE_ATTR_RW(quota);
static DEVICE_ATTR_RW(tethering);
static DEVICE_ATTR_RW(flt_rt);
static DEVICE_ATTR_RW(drop);

static DEVICE_ATTR_WO(enable_drop_stats);

static struct attribute *ipa_stats_attrs[] = {
	&dev_attr_quota.attr,
	&dev_attr_tethering.attr,
	&dev_attr_flt_rt.attr,
	&dev_attr_drop.attr,
	&dev_attr_enable_drop_stats.attr,
	NULL
};

const struct attribute_group ipa_stats_attr_group = {
	.name		= "hw_stats",
	.attrs		= ipa_stats_attrs,
};
int ipa_sysfs_init_stats(void)
{
	int ret = -1;

	ret = sysfs_create_group(kernel_kobj, &ipa_stats_attr_group);
	if (ret != 0) {
		pr_err("Fail to create IPA syfs attribute\n");
	}
	return ret;
}
void ipa_sysfs_deinit_stats(void)
{
		sysfs_remove_group(kernel_kobj, &ipa_stats_attr_group);
}
#else
#define IPA_MAX_MSG_LEN 4096

static ssize_t ipa_debugfs_reset_quota_stats(struct file *file,
	const char __user *ubuf, size_t count, loff_t *ppos)
{
	s8 client = 0;
	int ret;

	mutex_lock(&ipa3_ctx->lock);

	ret = kstrtos8_from_user(ubuf, count, 0, &client);
	if (ret)
		goto bail;

	if (client == -1)
		ipa_reset_all_quota_stats();
	else
		ipa_reset_quota_stats(client);

	ret = count;
bail:
	mutex_unlock(&ipa3_ctx->lock);
	return ret;
}

static ssize_t ipa_debugfs_print_quota_stats(struct file *file,
	char __user *ubuf, size_t count, loff_t *ppos)
{
	int nbytes = 0;
	struct ipa_quota_stats_all *out;
	int i, reg_idx;
	int res;

	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	mutex_lock(&ipa3_ctx->lock);
	res = ipa_get_quota_stats(out);
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree(out);
		return res;
	}
	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == -1)
			continue;

		if (IPA_CLIENT_IS_TEST(i))
			continue;

		reg_idx = ipahal_get_ep_reg_idx(ep_idx);
		if (!(ipa3_ctx->hw_stats->quota.init.enabled_bitmask[reg_idx] &
			ipahal_get_ep_bit(ep_idx)))
			continue;

		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"%s:\n",
			ipa_clients_strings[i]);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv4_bytes=%llu\n",
			out->client[ep_idx].num_ipv4_bytes);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv6_bytes=%llu\n",
			out->client[ep_idx].num_ipv6_bytes);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv4_pkts=%u\n",
			out->client[ep_idx].num_ipv4_pkts);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_ipv6_pkts=%u\n",
			out->client[ep_idx].num_ipv6_pkts);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"\n");

	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree(out);

	return simple_read_from_buffer(ubuf, count, ppos, dbg_buff, nbytes);
}

static ssize_t ipa_debugfs_reset_tethering_stats(struct file *file,
	const char __user *ubuf, size_t count, loff_t *ppos)
{
	s8 client = 0;
	int ret;

	mutex_lock(&ipa3_ctx->lock);

	ret = kstrtos8_from_user(ubuf, count, 0, &client);
	if (ret)
		goto bail;

	if (client == -1)
		ipa_reset_all_teth_stats();
	else
		ipa_reset_all_cons_teth_stats(client);

	ret = count;
bail:
	mutex_unlock(&ipa3_ctx->lock);
	return ret;
}

static int ipa_debugfs_print_tethering_stats(struct seq_file *seq, void *v)
{
	struct ipa_quota_stats_all *out;
	int i, j, prod_reg, cons_reg;
	int res;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled &&
		ipa3_ctx->hw_stats->teth_stats_enabled))
		return 0;

	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	mutex_lock(&ipa3_ctx->lock);

	res = ipa_get_teth_stats();
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree(out);
		return res;
	}

	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == IPA_EP_NOT_ALLOCATED)
			continue;

		if (!IPA_CLIENT_IS_PROD(i))
			continue;

		if (IPA_CLIENT_IS_TEST(i))
			continue;

		prod_reg = ipahal_get_ep_reg_idx(ep_idx);
		if (!(ipa3_ctx->hw_stats->teth.init.prod_bitmask[prod_reg] &
			ipahal_get_ep_bit(ep_idx)))
			continue;

		res = ipa_query_teth_stats(i, out, false);
		if (res) {
			mutex_unlock(&ipa3_ctx->lock);
			kfree(out);
			return res;
		}

		for (j = 0; j < IPA_CLIENT_MAX; j++) {
			int cons_idx = ipa_get_ep_mapping(j);

			if (cons_idx == IPA_EP_NOT_ALLOCATED)
				continue;

			if (IPA_CLIENT_IS_TEST(j))
				continue;

			cons_reg = ipahal_get_ep_reg_idx(cons_idx);
			if (!(ipa3_ctx->hw_stats->teth.init.
				cons_bitmask[ep_idx][cons_reg]
				& ipahal_get_ep_bit(cons_idx)))
				continue;

			seq_printf(seq, "%s->%s:\n",
				ipa_clients_strings[i],
				ipa_clients_strings[j]);
			seq_printf(seq, "num_ipv4_bytes=%llu\n",
				out->client[cons_idx].num_ipv4_bytes);
			seq_printf(seq, "num_ipv6_bytes=%llu\n",
				out->client[cons_idx].num_ipv6_bytes);
			seq_printf(seq, "num_ipv4_pkts=%u\n",
				out->client[cons_idx].num_ipv4_pkts);
			seq_printf(seq, "num_ipv6_pkts=%u\n",
				out->client[cons_idx].num_ipv6_pkts);
			/* Non-IP counters are non-zero only when the pair's
			 * Non-IP bit is set.
			 */
			if ((ipa3_ctx->hw_stats->teth.init.nonip_bitmask[
				prod_reg] & ipahal_get_ep_bit(ep_idx)) ||
				(ipa3_ctx->hw_stats->teth.init.nonip_bitmask[
				cons_reg] & ipahal_get_ep_bit(cons_idx))) {
				seq_printf(seq, "num_nonip_bytes=%llu\n",
					out->client[cons_idx].num_nonip_bytes);
				seq_printf(seq, "num_nonip_pkts=%u\n",
					out->client[cons_idx].num_nonip_pkts);
			}
			seq_putc(seq, '\n');
		}
	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree(out);

	return 0;
}

static int ipa_debugfs_tethering_open(struct inode *inode, struct file *file)
{
	return single_open(file, ipa_debugfs_print_tethering_stats,
		inode->i_private);
}

static const struct file_operations ipa3_tethering_ops = {
	.owner = THIS_MODULE,
	.open = ipa_debugfs_tethering_open,
	.read = seq_read,
	.write = ipa_debugfs_reset_tethering_stats,
	.llseek = seq_lseek,
	.release = single_release,
};

static ssize_t ipa_debugfs_control_flt_rt_stats(struct file *file,
	const char __user *ubuf, size_t count, loff_t *ppos)
{
	struct ipa_ioc_flt_rt_query *query;
	unsigned long missing;
	int pyld_size = 0;
	int max_cnt_id;
	int ret;

	max_cnt_id = (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) ?
		IPA_MAX_FLT_RT_CNT_INDEX_V7 : IPA_MAX_FLT_RT_CNT_INDEX;

	query = kzalloc(sizeof(struct ipa_ioc_flt_rt_query),
		GFP_KERNEL);
	if (!query)
		return -ENOMEM;
	query->stats_size = sizeof(struct ipa_flt_rt_stats);
	pyld_size = max_cnt_id *
		sizeof(struct ipa_flt_rt_stats);
	query->stats = (uint64_t)kzalloc(pyld_size, GFP_KERNEL);
	if (!query->stats) {
		kfree(query);
		return -ENOMEM;
	}

	mutex_lock(&ipa3_ctx->lock);
	if (count >= sizeof(dbg_buff)) {
		ret = -EFAULT;
		goto bail;
	}

	missing = copy_from_user(dbg_buff, ubuf, count);
	if (missing) {
		ret = -EFAULT;
		goto bail;
	}

	dbg_buff[count] = '\0';
	if (strcmp(dbg_buff, "reset\n") == 0) {
		query->reset = 1;
		query->start_id = 1;
		query->end_id = max_cnt_id;
		ipa_get_flt_rt_stats(query);
	} else {
		IPAERR("unsupport flt_rt command\n");
	}

	ret = count;
bail:
	kfree((void *)(uintptr_t)(query->stats));
	kfree(query);
	mutex_unlock(&ipa3_ctx->lock);
	return ret;
}

static ssize_t ipa_debugfs_print_flt_rt_stats(struct file *file,
	char __user *ubuf, size_t count, loff_t *ppos)
{
	int nbytes = 0;
	int i;
	int res;
	int pyld_size = 0;
	int max_cnt_id;
	struct ipa_ioc_flt_rt_query *query;

	max_cnt_id = (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) ?
		IPA_MAX_FLT_RT_CNT_INDEX_V7 : IPA_MAX_FLT_RT_CNT_INDEX;

	query = kzalloc(sizeof(struct ipa_ioc_flt_rt_query),
		GFP_KERNEL);
	if (!query)
		return -ENOMEM;
	query->start_id = 1;
	query->end_id = max_cnt_id;
	query->reset = false;
	query->stats_size = sizeof(struct ipa_flt_rt_stats);
	pyld_size = max_cnt_id *
		sizeof(struct ipa_flt_rt_stats);
	query->stats = (uint64_t)kzalloc(pyld_size, GFP_KERNEL);
	if (!query->stats) {
		kfree(query);
		return -ENOMEM;
	}
	mutex_lock(&ipa3_ctx->lock);
	res = ipa_get_flt_rt_stats(query);
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree((void *)(uintptr_t)(query->stats));
		kfree(query);
		return res;
	}
	for (i = 0; i < max_cnt_id; i++) {
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"cnt_id: %d\n", i + 1);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_pkts: %d\n",
			((struct ipa_flt_rt_stats *)
			query->stats)[i].num_pkts);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_pkts_hash: %d\n",
			((struct ipa_flt_rt_stats *)
			query->stats)[i].num_pkts_hash);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"num_bytes: %lld\n",
			((struct ipa_flt_rt_stats *)
			query->stats)[i].num_bytes);
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"\n");
	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree((void *)(uintptr_t)(query->stats));
	kfree(query);
	return simple_read_from_buffer(ubuf, count, ppos, dbg_buff, nbytes);
}

static ssize_t ipa_debugfs_reset_drop_stats(struct file *file,
	const char __user *ubuf, size_t count, loff_t *ppos)
{
	s8 client = 0;
	int ret;

	mutex_lock(&ipa3_ctx->lock);

	ret = kstrtos8_from_user(ubuf, count, 0, &client);
	if (ret)
		goto bail;

	if (client == -1)
		ipa_reset_all_drop_stats();
	else
		ipa_reset_drop_stats(client);

	ret = count;
bail:
	mutex_unlock(&ipa3_ctx->lock);
	return count;
}

static ssize_t ipa_debugfs_print_drop_stats(struct file *file,
	char __user *ubuf, size_t count, loff_t *ppos)
{
	int nbytes = 0;
	struct ipa_drop_stats_all *out;
	int i, reg_idx;
	int res;

	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	mutex_lock(&ipa3_ctx->lock);
	res = ipa_get_drop_stats(out);
	if (res) {
		mutex_unlock(&ipa3_ctx->lock);
		kfree(out);
		return res;
	}

	for (i = 0; i < IPA_CLIENT_MAX; i++) {
		int ep_idx = ipa_get_ep_mapping(i);

		if (ep_idx == IPA_EP_NOT_ALLOCATED)
			continue;

		if (!IPA_CLIENT_IS_CONS(i))
			continue;

		if (IPA_CLIENT_IS_TEST(i))
			continue;

		reg_idx = ipahal_get_ep_reg_idx(ep_idx);
		if (!(ipa3_ctx->hw_stats->drop.init.enabled_bitmask[reg_idx] &
			ipahal_get_ep_bit(ep_idx)))
			continue;

		/* Use more descriptive names for WLAN2_CONS pipes */
		if(i == IPA_CLIENT_WLAN2_CONS) {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"IPA_CLIENT_WLAN2_HIGHSPEED_CONS:\n");
		} else if(i == IPA_CLIENT_WLAN2_CONS1 ||
				i == IPA_CLIENT_WLAN4_CONS) {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"IPA_CLIENT_WLAN2_LOWSPEED_CONS:\n");
		} else {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"%s:\n",
				ipa_clients_strings[i]);
		}

		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"drop_byte_cnt=%llu\n",
			out->client[i].drop_byte_cnt);

		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"drop_packet_cnt=%llu\n",
			out->client[i].drop_packet_cnt);

		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0) {
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"accumulated_holb_time=%llu\n",
				out->client[i].accumulated_holb_time);
			nbytes += scnprintf(dbg_buff + nbytes,
				IPA_MAX_MSG_LEN - nbytes,
				"holb_timer_count=%u\n",
				out->client[i].holb_timer_count);
		}
		nbytes += scnprintf(dbg_buff + nbytes,
			IPA_MAX_MSG_LEN - nbytes,
			"\n");
	}
	mutex_unlock(&ipa3_ctx->lock);
	kfree(out);

	return simple_read_from_buffer(ubuf, count, ppos, dbg_buff, nbytes);
}

static ssize_t ipa_debugfs_enable_disable_drop_stats(struct file *file,
	const char __user *ubuf, size_t count, loff_t *ppos)
{
	unsigned long missing;
	unsigned int pipe_num = 0;
	bool enable_pipe = true;
	u32 pipe_bitmask[IPA_EP_ARR_SIZE] = {0};
	u32 pipe_ep_reg_idx = 0;
	u32 pipe_ep_reg_bit = 0;
	char seprator = ',';
	int i, j;
	bool is_pipe = false;
	ssize_t ret;
	int pipe_num_temp;

	if (ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled) {
		for (i = 0; i < IPA_EP_ARR_SIZE; i++) {
			pipe_bitmask[i] =
				ipa3_ctx->hw_stats->drop.init.enabled_bitmask[i];
		}
	}

	mutex_lock(&ipa3_ctx->lock);
	if (count >= sizeof(dbg_buff)) {
		ret = -EFAULT;
		goto bail;
	}

	missing = copy_from_user(dbg_buff, ubuf, count);
	if (missing) {
		ret = -EFAULT;
		goto bail;
	}
	dbg_buff[count] = '\0';
	IPADBG("data is %s", dbg_buff);

	i = 0;
	while (dbg_buff[i] != ' ' && i < count)
		i++;
	j = i;
	i++;
	if (i < count) {
		if (dbg_buff[i] == '0') {
			enable_pipe = false;
			IPADBG("Drop stats will be disabled for pipes:");
		}
	}

	for (i = 0; i < j; i++) {
		if (dbg_buff[i] >= '0' && dbg_buff[i] <= '9') {
			pipe_num = (pipe_num * 10) + (dbg_buff[i] - '0');
			pipe_ep_reg_idx = ipahal_get_ep_reg_idx(pipe_num);
			pipe_ep_reg_bit = ipahal_get_ep_bit(pipe_num);
			is_pipe = true;
		}
		pipe_num_temp = ipa3_get_client_by_pipe(pipe_num);
		if (dbg_buff[i] == seprator) {
			/* Removing ADPL and ODL stats as Q6 supports it from IPA_5_0 */
			if ((pipe_num_temp == IPA_CLIENT_USB_DPL_CONS ||
				pipe_num_temp == IPA_CLIENT_ODL_DPL_CONS) &&
				ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0) {
				pipe_num = 0;
				is_pipe = false;
				continue;
			}

			else if (pipe_num >= 0 && pipe_num < ipa3_ctx->ipa_num_pipes
				&& pipe_num_temp < IPA_CLIENT_MAX) {
				IPADBG("pipe number %u\n", pipe_num);
				if (enable_pipe)
					pipe_bitmask[pipe_ep_reg_idx] |=
						pipe_ep_reg_bit;
				else
					pipe_bitmask[pipe_ep_reg_idx] &=
						~pipe_ep_reg_bit;
			}
			pipe_num = 0;
			is_pipe = false;
		}
	}
	pipe_num_temp = ipa3_get_client_by_pipe(pipe_num);
	/* Removing ADPL and ODL stats as Q6 supports it from IPA_5_0 */
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0 &&
		(pipe_num_temp == IPA_CLIENT_USB_DPL_CONS ||
		pipe_num_temp == IPA_CLIENT_ODL_DPL_CONS)) {
		IPAERR("Enable/Disable hw stats on DPL is not supported");
	} else if (is_pipe && pipe_num >= 0 && pipe_num < ipa3_ctx->ipa_num_pipes &&
		ipa3_get_client_by_pipe(pipe_num) < IPA_CLIENT_MAX) {
		IPADBG("pipe number %u\n", pipe_num);
		if (enable_pipe)
			pipe_bitmask[pipe_ep_reg_idx] |= pipe_ep_reg_bit;
		else
			pipe_bitmask[pipe_ep_reg_idx] &= ~pipe_ep_reg_bit;
	}

	ipa_init_drop_stats(pipe_bitmask);
	ret = count;
bail:
	mutex_unlock(&ipa3_ctx->lock);
	return ret;
}

static const struct file_operations ipa3_quota_ops = {
	.read = ipa_debugfs_print_quota_stats,
	.write = ipa_debugfs_reset_quota_stats,
};

static const struct file_operations ipa3_flt_rt_ops = {
	.read = ipa_debugfs_print_flt_rt_stats,
	.write = ipa_debugfs_control_flt_rt_stats,
};

static const struct file_operations ipa3_drop_ops = {
	.read = ipa_debugfs_print_drop_stats,
	.write = ipa_debugfs_reset_drop_stats,
};

static const struct file_operations ipa3_enable_drop_ops = {
	.write = ipa_debugfs_enable_disable_drop_stats,
};



int ipa_debugfs_init_stats(struct dentry *parent)
{
	const mode_t read_write_mode = 0664;
	const mode_t write_mode = 0220;
	struct dentry *file;
	struct dentry *dent;

	if (!(ipa3_ctx->hw_stats && ipa3_ctx->hw_stats->enabled))
		return 0;

	dent = debugfs_create_dir("hw_stats", parent);
	if (IS_ERR_OR_NULL(dent)) {
		IPAERR("fail to create folder in debug_fs\n");
		return -EFAULT;
	}

	file = debugfs_create_file("quota", read_write_mode, dent, NULL,
		&ipa3_quota_ops);
	if (IS_ERR_OR_NULL(file)) {
		IPAERR("fail to create file %s\n", "quota");
		goto fail;
	}

	file = debugfs_create_file("drop", read_write_mode, dent, NULL,
		&ipa3_drop_ops);
	if (IS_ERR_OR_NULL(file)) {
		IPAERR("fail to create file %s\n", "drop");
		goto fail;
	}

	file = debugfs_create_file("enable_drop_stats", write_mode, dent, NULL,
		&ipa3_enable_drop_ops);
	if (IS_ERR_OR_NULL(file)) {
		IPAERR("fail to create file %s\n", "enable_drop_stats");
		goto fail;
	}

	file = debugfs_create_file("tethering", read_write_mode, dent, NULL,
		&ipa3_tethering_ops);
	if (IS_ERR_OR_NULL(file)) {
		IPAERR("fail to create file %s\n", "tethering");
		goto fail;
	}

	file = debugfs_create_file("flt_rt", read_write_mode, dent, NULL,
		&ipa3_flt_rt_ops);
	if (IS_ERR_OR_NULL(file)) {
		IPAERR("fail to create file flt_rt\n");
		goto fail;
	}

	return 0;
fail:
	debugfs_remove_recursive(dent);
	return -EFAULT;
}
#endif
