/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2017-2021, The Linux Foundation. All rights reserved.
 */

#ifndef _IPAHAL_HW_STATS_I_H_
#define _IPAHAL_HW_STATS_I_H_

#include "ipahal_hw_stats.h"

int ipahal_hw_stats_init(enum ipa_hw_type ipa_hw_type);

struct ipahal_stats_quota_hw {
	u64 num_ipv4_bytes;
	u64 num_ipv4_pkts:32;
	u64 num_ipv6_pkts:32;
	u64 num_ipv6_bytes;
};

struct ipahal_stats_tethering_hdr_hw {
	u64 dst_mask:32;
	u64 offset:32;
};

struct ipahal_stats_tethering_hdr_v5_0_hw {
	u64 dst_mask_31_0:32;
	u64 dst_mask_63_32:32;
	u64 dst_mask_95_64:32;
	u64 dst_mask_127_96:32;
	u64 offset:32;
	u64 reserved:32;
};

struct ipahal_stats_tethering_hdr_v7_0_hw {
	u64 dst_mask_31_0:32;
	u64 dst_mask_63_32:32;
	u64 dst_mask_95_64:32;
	u64 dst_mask_127_96:32;
	u64 offset:32;
	u64 cfg_start_index:32;
};


struct ipahal_stats_tethering_hw {
	u64 num_ipv4_bytes;
	u64 num_ipv4_pkts:32;
	u64 num_ipv6_pkts:32;
	u64 num_ipv6_bytes;
};

/*
 * struct ipahal_stats_tethering_v7_0_hw - IPA 7.0 Non-IP-enabled tethering
 * counter: 40B, used for pairs whose Non-IP config bit is set.
 */
struct ipahal_stats_tethering_v7_0_hw {
	u64 num_ipv4_bytes;
	u64 num_ipv4_pkts:32;
	u64 num_ipv6_pkts:32;
	u64 num_ipv6_bytes;
	u64 reserved:32;
	u64 num_nonip_pkts:32;
	u64 num_nonip_bytes;
};

struct ipahal_stats_flt_rt_hdr_hw {
	u64 en_mask:32;
	u64 reserved:16;
	u64 cnt_offset:16;
};

struct ipahal_stats_flt_rt_hw {
	u64 num_packets_hash:32;
	u64 num_packets:32;
};

struct ipahal_stats_flt_rt_v4_5_hw {
	u64 num_packets_hash:32;
	u64 num_packets:32;
	u64 num_bytes;
};

struct ipahal_stats_drop_hw {
	u64 drop_byte_cnt:40;
	u64 drop_packet_cnt:24;
};

/*
 * IPA 7.0 extends the legacy 8-byte drop-stats entry to 16 bytes:
 * the lower 64 bits keep the legacy drop byte/packet counters
 * (same widths/order as ipahal_stats_drop_hw), the upper 64 bits
 * add HOLB timer tracking.
 */
struct ipahal_stats_drop_hw_v7_0 {
	struct ipahal_stats_drop_hw legacy;
	u64 accumulated_holb_time:40;
	u64 holb_timer_count:24;
};

struct ipahal_stats_nat_ct_hw {
	/* Each packet-count word is [63:32] total, [31:0] cache hits. */
	u64 num_pkts_cache_inbound:32;
	u64 num_pkts_inbound:32;
	u64 num_bytes_inbound;
	u64 num_pkts_cache_outbound:32;
	u64 num_pkts_outbound:32;
	u64 num_bytes_outbound;
};

#endif /* _IPAHAL_HW_STATS_I_H_ */
