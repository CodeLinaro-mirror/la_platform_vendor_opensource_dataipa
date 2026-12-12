// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/ctype.h>
#include <linux/etherdevice.h>
#include "ipahal_nat.h"
#include "gsi.h"
#include "ipa_i.h"

#define READ_BIT(val, n) (((val) >> (n)) & 0x1)
#define IPA_HM_MAX_RETRYCNT 10
#define STA_RULE_INCORRECT BIT(0)
#define AP_RULE_INCORRECT BIT(1)
#define IPA_BAD_STATE -3

struct ipa_rc_queue rc_list;
struct ipa_rc_wlan_info ipa_rc_wlan_info;
EXPORT_SYMBOL(ipa_rc_wlan_info);
unsigned int query_timer = 1000; // is 1000 milliseconds;

const char * const ipa_rc_client_names[MAX_RC_CLIENTS] = {
	"ETH", "WLAN", "MODEM", "OTHERS"
};

/* Global context pointer */
struct ipa_rc_wq_ctx *rc_ctx;
EXPORT_SYMBOL(rc_ctx);
static bool has_ul_dl_rule, modem_rule;

struct ipa_rc_dbg_work {
	struct work_struct work;
	u32 res;
};

static char msg_buff[IPA_MAX_MSG_LEN + 1];
static struct chan_param_monitor chan_info[MAX_NUM_CONS_CLIENT][2];

/* Drop detection state — per client, per direction */
static u32  drop_prev_cnts[MAX_RC_CLIENTS][DATA_DIR];
static bool drop_win[MAX_RC_CLIENTS][DATA_DIR][DROP_SAMPLE_WINDOW];
static int  drop_win_idx[MAX_RC_CLIENTS][DATA_DIR];
static enum ipa_rc_state_err persistent_drop_status;

static const struct {
	enum ipa_rc_state_err bit;
	const char *name;
} ipa_rc_err_names[] = {
	{ IPA_CHANNEL_ETH_NOT_STARTED,        "IPA_CHANNEL_ETH_NOT_STARTED"        },
	{ IPA_CHANNEL_WLAN_NOT_STARTED,       "IPA_CHANNEL_WLAN_NOT_STARTED"       },
	{ IPA_CHANNEL_APPS_EMB_NO_BUFF,       "IPA_CHANNEL_APPS_EMB_NO_BUFF"       },
	{ IPA_CHANNEL_Q6_NO_BUFF,             "IPA_CHANNEL_Q6_NO_BUFF"             },
	{ IPA_CHANNEL_ETH_NO_BUFF,            "IPA_CHANNEL_ETH_NO_BUFF"            },
	{ IPA_CHANNEL_WLAN_NO_BUFF,           "IPA_CHANNEL_WLAN_NO_BUFF"           },
	{ IPA_DRIVER_ETH_PKT_DROP,            "IPA_DRIVER_ETH_PKT_DROP"            },
	{ IPA_DRIVER_WLAN_AP_PKT_DROP,        "IPA_DRIVER_WLAN_AP_PKT_DROP"        },
	{ IPA_DRIVER_WLAN_STA_PKT_DROP,       "IPA_DRIVER_WLAN_STA_PKT_DROP"       },
	{ IPA_ETH_FILTER_RULE_INCORRECT,      "IPA_ETH_FILTER_RULE_INCORRECT"      },
	{ IPA_WLAN_AP_FILTER_RULE_INCORRECT,  "IPA_WLAN_AP_FILTER_RULE_INCORRECT"  },
	{ IPA_WLAN_STA_FILTER_RULE_INCORRECT, "IPA_WLAN_STA_FILTER_RULE_INCORRECT" },
	{ IPA_NAT_NOT_INITIALIZED,            "IPA_NAT_NOT_INITIALIZED"            },
};

/* Common Queue Implementations */
void rc_list_init(struct ipa_rc_queue *q)
{
	if (!q) {
		IPAERR("rc list not inited\n");
		return;
	}
	INIT_LIST_HEAD(&q->head);
	q->size = 0;
	spin_lock_init(&q->lock);
}

bool rc_list_is_empty(struct ipa_rc_queue *q)
{
	unsigned long flags;
	bool empty;

	if (!q) {
		IPAERR("rc list not inited\n");
		return true;
	}
	spin_lock_irqsave(&q->lock, flags);
	empty = (q->size == 0);
	spin_unlock_irqrestore(&q->lock, flags);
	return empty;
}

bool rc_list_is_full(struct ipa_rc_queue *q)
{
	unsigned long flags;
	bool full;

	if (!q) {
		IPAERR("rc list not inited\n");
		return false;
	}
	spin_lock_irqsave(&q->lock, flags);
	full = (q->size >= LIST_MAX_LEN_DEBUG);
	spin_unlock_irqrestore(&q->lock, flags);
	return full;
}

size_t rc_list_size(struct ipa_rc_queue *q)
{
	unsigned long flags;
	size_t s;

	if (!q) {
		IPAERR("rc list not inited\n");
		return 0;
	}
	spin_lock_irqsave(&q->lock, flags);
	s = q->size;
	spin_unlock_irqrestore(&q->lock, flags);
	return s;
}

int rc_list_enqueue(struct ipa_rc_queue *q, struct ipa_rc_health_monitor *p)
{
	unsigned long flags;

	if (!q) {
		IPAERR("rc list not inited\n");
		return -EINVAL;
	}

	INIT_LIST_HEAD(&p->node);

	spin_lock_irqsave(&q->lock, flags);
	if (q->size >= LIST_MAX_LEN_DEBUG) {
		IPAERR("rc list full\n");
		spin_unlock_irqrestore(&q->lock, flags);
		return -ENOMEM;
	}
	list_add(&p->node, &q->head);
	q->size++;
	spin_unlock_irqrestore(&q->lock, flags);

	return 0;
}

void rc_list_dequeue(struct ipa_rc_queue *q)
{
	struct ipa_rc_health_monitor *p = NULL;
	unsigned long flags;

	if (!q) {
		IPAERR("rc list not inited\n");
		return;
	}

	spin_lock_irqsave(&q->lock, flags);
	if (q->size == 0) {
		IPAERR("rc list empty\n");
		spin_unlock_irqrestore(&q->lock, flags);
		return;
	}

	p = list_last_entry(&q->head, struct ipa_rc_health_monitor, node);
	list_del(&p->node);
	kfree(p);
	q->size--;
	spin_unlock_irqrestore(&q->lock, flags);

	return;
}

void rc_list_clear(struct ipa_rc_queue *q)
{
	struct ipa_rc_health_monitor *p, *tmp;
	unsigned long flags;

	if (!q) {
		IPAERR("rc list not inited\n");
		return;
	}

	spin_lock_irqsave(&q->lock, flags);
	list_for_each_entry_safe(p, tmp, &q->head, node) {
		list_del_init(&p->node);
		q->size--;
		kfree(p);
	}
	spin_unlock_irqrestore(&q->lock, flags);
}

/* IPA HM helper functions */
bool is_wlan_sta_pkt(struct ipahal_pkt_status *status)
{
	enum ipa_client_type clnt;
	struct ipa_rc_wlan_intf_info *it;

	clnt = ipa3_get_client_by_pipe(status->endp_src_idx);
	if(!IPA_CLIENT_IS_WLAN_PROD(clnt)) {
		if(ipa3_ctx->is_rc_log_enabled)
			IPADBG("src: %d not wlan pipe\n", status->endp_src_idx);

		return false;
	}

	if(ipa3_ctx->is_rc_log_enabled)
		IPADBG("status metadata: %d\n", ntohl(status->metadata));

	spin_lock_bh(&rc_ctx->rc_lock);
	list_for_each_entry(it, &ipa_rc_wlan_info.head, link) {
		if(((it->metadata) & (it->metadata_mask)) == (ntohl(status->metadata) & (it->metadata_mask))) {
			spin_unlock_bh(&rc_ctx->rc_lock);
			return it->wlan_msg_type == WLAN_STA_CONNECT;
		}
	}
	spin_unlock_bh(&rc_ctx->rc_lock);

	if(ipa3_ctx->is_rc_log_enabled)
		IPADBG("can't find sta pkt\n");

	return false;
}

int get_rc_client(int src_idx)
{
	enum ipa_client_type client;

	client = ipa3_get_client_by_pipe(src_idx);

	if(IPA_CLIENT_IS_ETH_PROD(src_idx))
		return ETH;
	else if(IPA_CLIENT_IS_WLAN_PROD(client))
		return WLAN;
	else if(IPA_CLIENT_IS_Q6_PROD(client))
		return MODEM;
	else
		return OTHERS;
}

bool is_frg_rule(struct ipa_rule_attrib *attrib)
{
	return (attrib->attrib_mask & IPA_FLT_FRAGMENT);
}

bool is_tcp_syn_rule(struct ipa_rule_attrib *attrib)
{
	if(attrib->attrib_mask & IPA_FLT_PROTOCOL) {
		return (attrib->attrib_mask & IPA_FLT_TCP_SYN) ||
			(attrib->u.v4.protocol == 0x01); /*ICMP prot*/
	}
	return false;
}

static bool is_dst_multi_or_broadcast_host(struct ipa_rule_attrib *attrib, enum ipa_ip_type ip)
{
	const uint32_t dst_addr = attrib->u.v4.dst_addr;
	const uint32_t dst_mask = attrib->u.v4.dst_addr_mask;

	/* 224.0.0.0 = 0xE0000000, 240.0.0.0 = 0xF0000000 */
	/* 255.255.255.255 = 0xFFFFFFFF */
	const bool is_multicast_block =
		(dst_addr == 0xE0000000u) && (dst_mask == 0xF0000000u);

	const bool is_limited_broadcast =
		(dst_addr == 0xFFFFFFFFu) && (dst_mask == 0xFFFFFFFFu);

	/* Only IPv4 supported currently */
	if (ip != IPA_IP_v4)
		return false;

	return is_multicast_block || is_limited_broadcast;
}

bool has_default_rt_tbl(u32 rt_tbl_idx)
{
	struct ipa3_rt_tbl *tbl = NULL;
	struct ipa3_rt_entry *entry = NULL;
	struct ipa3_rt_tbl_set *set = NULL;

	set = &ipa3_ctx->rt_tbl_set[IPA_IP_v4];

	if(list_empty(&set->head_rt_tbl_list)) {
		IPADBG("Rt table list is empty\n");
		return false;
	}

	list_for_each_entry(tbl, &set->head_rt_tbl_list, link) {
		if(!list_empty(&tbl->head_rt_rule_list)) {
			list_for_each_entry(entry, &tbl->head_rt_rule_list, link) {
				if(entry->tbl->idx == rt_tbl_idx) {
					return (strcmp(entry->tbl->name, "ipa_dflt_rt") == 0);
				}
			}
		}
	}
	return false;
}

static bool is_dst_pvt_subnet(struct ipa3_flt_entry *entry)
{
	u32 rt_tbl_idx;
	struct ipa3_rt_tbl *rt_tbl = NULL;

	rt_tbl = ipa3_id_find(entry->rule.rt_tbl_hdl);
	if (rt_tbl == NULL || rt_tbl->cookie != IPA_RT_TBL_COOKIE)
		rt_tbl_idx =  ~0;
	else
		rt_tbl_idx = rt_tbl->idx;

	/*attrib_mask has been checked as IPA_FLT_DST_ADDR before calling this api*/
	return (entry->rule.action == IPA_PASS_TO_ROUTING
		&& has_default_rt_tbl(rt_tbl_idx));
}

static bool is_lan2lan_rule(struct ipa_rule_attrib *attrib)
{
	return ((attrib->attrib_mask & IPA_FLT_MAC_DST_ADDR_ETHER_II) ||
		(attrib->attrib_mask & IPA_FLT_MAC_DST_ADDR_802_3) ||
		(attrib->attrib_mask & IPA_FLT_MAC_DST_ADDR_L2TP) ||
		(attrib->attrib_mask & IPA_FLT_MAC_DST_ADDR_802_1Q) ||
		(attrib->attrib_mask & IPA_FLT_L2TP_UDP_INNER_MAC_DST_ADDR));
}

void ipa_rc_reset_drop_pkt_stats(void)
{
	int i;

	IPADBG("Resetting drop pkt stats on IPACM restart\n");

	for (i = 0; i < MAX_RC_CLIENTS; i++) {
		ipa3_ctx->stats.rx_excp_pkts[i]
			[IPAHAL_PKT_STATUS_EXCEPTION_DROP_UL] = 0;
		ipa3_ctx->stats.rx_excp_pkts[i]
			[IPAHAL_PKT_STATUS_EXCEPTION_DROP_DL] = 0;
	}

	persistent_drop_status = IPA_HEALTH_OK;
	memset(drop_win, 0, sizeof(drop_win));
	memset(drop_win_idx, 0, sizeof(drop_win_idx));
	memset(drop_prev_cnts, 0, sizeof(drop_prev_cnts));

	IPADBG("drop pkt stats reset done\n");
}

/* IPA HM functions */
void ipa_rc_query_drop_stats(struct ipa_rc_health_monitor *ipa_state_info)
{
	int i, dir, j;
	u32 cur_cnt, delta;
	int drop_count;
	enum ipa_rc_state_err cur_status = IPA_HEALTH_OK;
	enum ipa_rc_state_err bit = IPA_HEALTH_OK;

	/* Snapshot current cumulative counters into health monitor entry for debug */
	for (i = 0; i < MAX_RC_CLIENTS; i++) {
		ipa_state_info->drop_pkt_cnts[i][0] =
			ipa3_ctx->stats.rx_excp_pkts[i][IPAHAL_PKT_STATUS_EXCEPTION_DROP_UL];
		ipa_state_info->drop_pkt_cnts[i][1] =
			ipa3_ctx->stats.rx_excp_pkts[i][IPAHAL_PKT_STATUS_EXCEPTION_DROP_DL];
	}

	if (ipa3_ctx->is_rc_log_enabled) {
		for (i = 0; i < MAX_RC_CLIENTS; i++)
			IPADBG("drop stats client=%d UL=%u DL=%u\n",
				i,
				ipa_state_info->drop_pkt_cnts[i][0],
				ipa_state_info->drop_pkt_cnts[i][1]);
	}

	for (i = 0; i < MAX_RC_CLIENTS; i++) {
		for (dir = 0; dir < DATA_DIR; dir++) {
			cur_cnt = ipa_state_info->drop_pkt_cnts[i][dir];
			delta = cur_cnt - drop_prev_cnts[i][dir];
			drop_prev_cnts[i][dir] = cur_cnt;

			/* Record whether any packet dropped in this 1-sec sample */
			drop_win[i][dir][drop_win_idx[i][dir]] = (delta > 0);
			drop_win_idx[i][dir] = (drop_win_idx[i][dir] + 1) % DROP_SAMPLE_WINDOW;

			if (ipa3_ctx->is_rc_log_enabled)
				IPADBG("drop sample client=%d dir=%d delta=%u\n",
					i, dir, delta);

			/* Only ETH and WLAN have defined status bits */
			if (i == WLAN)
				bit = (dir == 0) ? IPA_DRIVER_WLAN_AP_PKT_DROP :
						   IPA_DRIVER_WLAN_STA_PKT_DROP;
			else if (i == ETH)
				bit = IPA_DRIVER_ETH_PKT_DROP;
			else
				continue;

			if (persistent_drop_status & bit) {
				cur_status |= bit;
				continue;
			}

			/* Count positive samples in the rolling 10-sec window */
			drop_count = 0;
			for (j = 0; j < DROP_SAMPLE_WINDOW; j++) {
				if (drop_win[i][dir][j])
					drop_count++;
			}

			if (drop_count >= DROP_CONFIRM_THRESH) {
				IPADBG("drop confirmed client=%d dir=%d samples=%d/%d\n",
					i, dir, drop_count, DROP_SAMPLE_WINDOW);
				persistent_drop_status |= bit;
				cur_status |= bit;
			}
		}
	}

	ipa_state_info->status_code |= cur_status;
}

void ipa_rc_query_chan(enum ipa_client_type clnt, int chan, struct chan_param_monitor* chan_params)
{
	int ee;

	ee = ipa3_get_ee_by_client(clnt);
	if (ee < 0) {
		IPADBG("Failed to get EE for client %d\n", clnt);
		return;
	}
	chan_params->client = clnt;
	chan_params->ch_id = chan;

	IPA_ACTIVE_CLIENTS_INC_EP(clnt);
	gsi_dump_ch_info(chan, ee, chan_params);
	IPA_ACTIVE_CLIENTS_DEC_EP(clnt);

	return;
}

enum ipa_rc_state_err ipa_rc_detect_chan_stall(enum ipa_client_type client,
			struct chan_param_monitor* chan_params)
{
	uint32_t rp, wp;
	uint32_t prev_rp, prev_wp;
	uint32_t desc_size;
	uint32_t ring_base, ring_len;
	uint32_t next_rp, prev_next_rp;
	bool is_no_buff, was_no_buff;
	enum ipa_rc_state_err cur_status = IPA_HEALTH_OK;
	int cons_num;

	if(!chan_params) {
		IPADBG("chan param NULL\n");
		return cur_status;
	}

	if (client < 0 || client >= IPA_CLIENT_MAX) {
		IPADBG("invalid client type %d\n", client);
		return cur_status;
	}

	if(ipa3_ctx->is_rc_log_enabled) {
		IPADBG("ch_state %d :\n", chan_params->ch_state);
		IPADBG("ch_id %u :\n", chan_params->ch_id);
		IPADBG("ring_base 0x%x :\n", chan_params->ring_base);
		IPADBG("rp_ptr 0x%x :\n", chan_params->rp_ptr);
		IPADBG("wp_ptr 0x%x :\n", chan_params->wp_ptr);
		IPADBG("desc_size %u :\n", chan_params->re_size);
		IPADBG("ring_len %u :\n", chan_params->ring_len);
	}

	cons_num = (client - 1)>>1;

	mutex_lock(&ipa3_ctx->lock);
	chan_info[cons_num][PREV] =  chan_info[cons_num][CUR];
	chan_info[cons_num][CUR] = *chan_params;
	mutex_unlock(&ipa3_ctx->lock);

	if(chan_params->ch_state != GSI_CHAN_STATE_STARTED) {
		if(IPA_CLIENT_IS_ETH_CONS(client)) {
			cur_status |= IPA_CHANNEL_ETH_NOT_STARTED;
		}
		else if(IPA_CLIENT_IS_WLAN_CONS(client)){
			cur_status |= IPA_CHANNEL_WLAN_NOT_STARTED;
		}
		return cur_status;
	}

	rp = chan_info[cons_num][CUR].rp_ptr;
	wp = chan_info[cons_num][CUR].wp_ptr;
	prev_rp = chan_info[cons_num][PREV].rp_ptr;
	prev_wp = chan_info[cons_num][PREV].wp_ptr;
	desc_size = chan_params->re_size;
	ring_base = chan_params->ring_base;
	ring_len = chan_params->ring_len;

	if (ipa3_ctx->ipa_hw_type == IPA_HW_v6_0 &&
		chan_params->prot == GSI_CHAN_PROT_NTN) {
		if (!ring_len) {
			IPADBG("invalid ring_len %u\n", ring_len);
			return cur_status;
		}

		ring_base &= 0xFFFF;
		next_rp = ring_base +
			((rp - ring_base + desc_size) % ring_len);
		is_no_buff = (next_rp == wp);

		prev_next_rp = ring_base +
			((prev_rp - ring_base + desc_size) % ring_len);
		was_no_buff = (prev_next_rp == prev_wp);
	} else {
		is_no_buff = (rp == wp);
		was_no_buff = (prev_rp == prev_wp);
	}

	if (is_no_buff && was_no_buff && rp == prev_rp) {
		if(IPA_CLIENT_IS_ETH_CONS(client))
			cur_status |= IPA_CHANNEL_ETH_NO_BUFF;
		else if(IPA_CLIENT_IS_WLAN_CONS(client))
			cur_status |= IPA_CHANNEL_WLAN_NO_BUFF;
		else if(IPA_CLIENT_IS_APPS_CONS(client))
			cur_status |= IPA_CHANNEL_APPS_EMB_NO_BUFF;
		else if(IPA_CLIENT_IS_Q6_CONS(client))
			cur_status |= IPA_CHANNEL_Q6_NO_BUFF;
		else
			IPADBG("Unsupported client\n");
	}

	return cur_status;
}

static void ipa3_save_rc_chan_snapshot(u32 res)
{
	struct ipa_debug_ctx *dbg = ipa3_ctx->debug_log;
	struct ipa_rc_chan_snapshot *snap;
	int i;

	if (!dbg)
		return;

	mutex_lock(&dbg->snap_lock);

	if (!ipa3_ctx->log_max_snapshots)
		goto unlock;

	snap = &dbg->rc_chan_snaps[dbg->curr_rc_chan_idx];
	snap->timestamp = sched_clock();
	snap->res = res;
	for (i = 0; i < MAX_NUM_CONS_CLIENT; i++)
		snap->chan_params[i] = chan_info[i][CUR];

	dbg->curr_rc_chan_idx = (dbg->curr_rc_chan_idx + 1) % ipa3_ctx->log_max_snapshots;

unlock:
	mutex_unlock(&dbg->snap_lock);
}

void ipa_rc_query_detect_chan_n(struct ipa_rc_health_monitor *ipa_state_info)
{
	int chan, i, idx;
	enum ipa_rc_state_err status = IPA_HEALTH_OK;
	struct chan_param_monitor chan_params;

	for (i = 1; i < IPA_CLIENT_MAX; i+=2) {
		idx = ipa3_get_ep_mapping(i);
		if (idx == IPA_EP_NOT_ALLOCATED)
			continue;

		if(ipa3_ctx->is_rc_log_enabled)
			IPADBG("for client : %s :\n", ipa_clients_strings[i]);

		if(IPA_CLIENT_IS_ETH_CONS(i) ||
			IPA_CLIENT_IS_WLAN_CONS(i)) {
			if(ipa3_find_intf_by_client(i) != 0) {
				if(ipa3_ctx->is_rc_log_enabled)
					IPADBG("ep %d not configured\n", idx);
				continue;
			}
		}
		else if(!IPA_CLIENT_IS_Q6_CONS(i) && !ipa3_ctx->ep[idx].valid) {
			if(ipa3_ctx->is_rc_log_enabled)
				IPADBG("ep %d not configured\n", idx);
			continue;
		}

		if(IPA_CLIENT_IS_ETH_CONS(i) ||
			IPA_CLIENT_IS_WLAN_CONS(i) ||
			IPA_CLIENT_IS_APPS_CONS(i) ||
			IPA_CLIENT_IS_Q6_CONS(i))
		{
			chan = ipa3_get_chan_by_client(i);
			memset(&chan_params, 0, sizeof(chan_params));
			ipa_rc_query_chan(i, chan, &chan_params);
			status |= ipa_rc_detect_chan_stall(i, &chan_params);
		}
	}
	ipa_state_info->status_code |= status;

	return;
}

void ipa_rc_query_detect_chan_reg(struct ipa_rc_health_monitor *ipa_state_info)
{
	if(!ipa_state_info)
		return;

	ipa_rc_query_detect_chan_n(ipa_state_info);
	return;
}

int get_group_id(struct ipa3_flt_entry *entry, enum ipa_ip_type ip, int pipe_num)
{
	bool eq;
	u32 attrib_mask;
	int res = MAX_FLT_RULE_GRP;
	struct ipa_rule_attrib *attrib;
	struct ipa_ipfltri_rule_eq *eq_attrib;
	enum ipa_client_type client;

	if(!entry) {
		IPADBG("NULL entryl\n");
		return -EINVAL;
	}

	eq = (entry->rule.eq_attrib_type) ? true : false;
	client = ipa3_get_client_by_pipe(pipe_num);

	if(entry->rule_id >= ipahal_get_rule_id_hi_bit()) {
		modem_rule = true;
		return MODEM_FLT_RULE;
	}

	if(entry->rule.action == IPA_PASS_TO_SRC_NAT ||
		entry->rule.action == IPA_PASS_TO_DST_NAT)
		has_ul_dl_rule = true;

	if(!eq) {
		attrib = &entry->rule.attrib;
		attrib_mask = entry->rule.attrib.attrib_mask;

		/* for frg, icmp, tcp-syn etc rules */
		if((is_frg_rule(attrib) ||
			is_tcp_syn_rule(attrib)) &&
			entry->rule.action == IPA_PASS_TO_EXCEPTION) {
			return DEFAULT_FLT_RULE;
		}

		if(attrib->attrib_mask & IPA_FLT_DST_ADDR) {
			if(is_dst_multi_or_broadcast_host(attrib, ip) &&
				entry->rule.action == IPA_PASS_TO_EXCEPTION)
				return DEFAULT_FLT_RULE;

			if(is_dst_pvt_subnet(entry))
				return PVT_SUBNET_FLT_RULE;

			if(attrib->u.v4.dst_addr == 0x0u &&
				attrib->u.v4.dst_addr_mask == 0x0u) {
					if(IPA_CLIENT_IS_ETH_PROD(pipe_num)) {
						if((attrib->attrib_mask & IPA_FLT_VLAN_ID) && (entry->rule.action == IPA_PASS_TO_SRC_NAT))
							return ETH_UL_FLT_RULE;
					}
					else if(IPA_CLIENT_IS_WLAN_PROD(client)) {
						if(entry->rule.action == IPA_PASS_TO_SRC_NAT)
							return WLAN_AP_UL_FLT_RULE;
						else if(entry->rule.action == IPA_PASS_TO_DST_NAT)
							return WLAN_STA_DL_FLT_RULE;
					}
			}
		}

		if(is_lan2lan_rule(attrib)) {
			if(is_valid_ether_addr(attrib->dst_mac_addr) &&
				(entry->rule.action == IPA_PASS_TO_ROUTING)) {
					if(IPA_CLIENT_IS_ETH_PROD(pipe_num) &&
						(attrib->attrib_mask & IPA_FLT_VLAN_ID))
						return LAN2LAN_FLT_RULE;

					if(IPA_CLIENT_IS_WLAN_PROD(client) &&
						!(attrib->attrib_mask & IPA_FLT_VLAN_ID))
						return LAN2LAN_FLT_RULE;
				}
		}

		if(attrib_mask == 0x0u && entry->rule.action == IPA_PASS_TO_EXCEPTION)
			return CATCHALL_DFLT_FLT_RULE;
	}
	else {
		eq_attrib = &entry->rule.eq_attrib;
		attrib_mask = entry->rule.eq_attrib.rule_eq_bitmap;

		if(eq_attrib->num_ihl_offset_range_16 >= 1 &&
			entry->rule.action == IPA_PASS_TO_EXCEPTION)
			return MTU_FLT_RULE;
	}

	return res;
}

int is_flt_rule_ordered(int pipe_num, struct ipa3_flt_tbl *tbl,
						enum ipa_ip_type ip, uint32_t* metadata, int *has_sta_rule)
{
	int grp_id, last = -1;
	int i=0;
	struct ipa3_flt_entry *entry = NULL;

	list_for_each_entry(entry, &tbl->head_flt_rule_list, link) {
		if (entry->cookie != IPA_FLT_COOKIE)
			continue;

		i++;
		if(metadata && *metadata != entry->rule.attrib.meta_data)
			continue;

		grp_id = get_group_id(entry, ip, pipe_num);
		if(ipa3_ctx->is_rc_log_enabled) {
			IPADBG("Rule grp id:%d, idx:%d\n", grp_id, i);
		}

		if(grp_id == WLAN_STA_DL_FLT_RULE && has_sta_rule)
			*has_sta_rule = 1;

		/* To make sure, default rule always stay on top and
		then follow respective order */
		if(grp_id < 0 || grp_id == MAX_FLT_RULE_GRP)
			return IPA_BAD_STATE;

		if (grp_id < last)
			return IPA_BAD_STATE;
		if (grp_id >= last)
			last = grp_id;
	}
	return 0;
}

/* To check if Pdn0 has nat entry present */
bool is_nat_present(void)
{
	int result;
	bool entry_zeroed, entry_valid;
	char *pdn_entry;
	struct ipa3_nat_ipv6ct_common_mem *ndev = &ipa3_ctx->nat_mem.dev;
	struct ipa3_nat_mem *nm_ptr = (struct ipa3_nat_mem *) ndev;
	bool any_table_active = (nm_ptr->ddr_in_use || nm_ptr->sram_in_use);

	if (!ndev->is_dev_init || !ndev->is_hw_init || !any_table_active)
		goto last;

	if(ipa3_ctx->nat_mem.pdn_mem.base) {
		pdn_entry = ipa3_ctx->nat_mem.pdn_mem.base;

		result = ipahal_nat_is_entry_zeroed(
						IPAHAL_NAT_IPV4_PDN,
						pdn_entry, &entry_zeroed);
		if (result) {
			IPAERR("ipahal_nat_is_entry_zeroed() fail\n");
			goto last;
		}

		if(!entry_zeroed) {
			result = ipahal_nat_is_entry_valid(
						IPAHAL_NAT_IPV4_PDN,
						pdn_entry, &entry_valid);
			if (result) {
				IPAERR("Failed to determine whether the PDN entry is valid\n");
				goto last;
			}
			return entry_valid;
		}
	}
last:
	return false;
}

int is_wlan_flt_rule_ordered(int pipe_num, struct ipa3_flt_tbl *tbl, enum ipa_ip_type ip)
{
	int res = 0, ret;
	struct ipa_rc_wlan_intf_info *it;
	int has_sta_rule = 0;
	struct ipa3_flt_entry *entry = NULL;

	spin_lock_bh(&rc_ctx->rc_lock);
	list_for_each_entry(it, &ipa_rc_wlan_info.head, link) {
		list_for_each_entry(entry, &tbl->head_flt_rule_list, link) {
			if(it->metadata == entry->rule.attrib.meta_data) {
				ret = is_flt_rule_ordered(pipe_num, tbl, ip, &it->metadata, &has_sta_rule);
				if( ret < 0) {
					if(it->wlan_msg_type == WLAN_STA_CONNECT)
						res |= STA_RULE_INCORRECT;
					else if(it->wlan_msg_type == WLAN_AP_CONNECT)
						res |= AP_RULE_INCORRECT;
				}
				break;
			}
		}
	}
	spin_unlock_bh(&rc_ctx->rc_lock);

	if(!has_sta_rule && is_nat_present()) {
		IPADBG("has_sta_rule: %d\n", has_sta_rule);
		res |= STA_RULE_INCORRECT;
	}

	return res;
}

void ipa_rc_detect_flt_order(struct ipa_rc_health_monitor *ipa_state_info, enum ipa_ip_type ip)
{
	int i, res;
	struct ipa3_flt_tbl *tbl = NULL;
	enum ipa_rc_state_err status = IPA_HEALTH_OK;
	enum ipa_client_type client;

	mutex_lock(&ipa3_ctx->lock);

	for (i = 0; i < ipa3_ctx->ipa_num_pipes; i++) {
		if (!ipa_is_ep_support_flt(i))
			continue;

		tbl = &ipa3_ctx->flt_tbl[i][ip];
		if(!list_empty(&tbl->head_flt_rule_list)) {
			client = ipa3_get_client_by_pipe(i);
			if(ipa3_ctx->is_rc_log_enabled) {
				IPADBG("client: %s\n", ipa_clients_strings[client]);
			}

			if(IPA_CLIENT_IS_WLAN_PROD(client)) {
				res = is_wlan_flt_rule_ordered(i, tbl, ip);
				if(res & STA_RULE_INCORRECT)
					status |= IPA_WLAN_STA_FILTER_RULE_INCORRECT;
				if(res & AP_RULE_INCORRECT)
					status |= IPA_WLAN_AP_FILTER_RULE_INCORRECT;
			}
			else if(IPA_CLIENT_IS_ETH_PROD(i)) {
				res = is_flt_rule_ordered(i, tbl, ip, NULL, NULL);
				if(res < 0)
					status |= IPA_ETH_FILTER_RULE_INCORRECT;
			}

			if(ipa3_ctx->is_rc_log_enabled) {
				IPADBG("cur status: %d :\n", status);
			}
		}
	}

	ipa_state_info->status_code |= status;
	mutex_unlock(&ipa3_ctx->lock);

	return;
}

void ipa_rc_nat_init(struct ipa_rc_health_monitor *ipa_state_info)
{
	enum ipa_rc_state_err cur_status = IPA_HEALTH_OK;
	struct ipa3_nat_ipv6ct_common_mem *ndev;
	struct ipa3_nat_mem *nm_ptr;
	bool any_table_active;

	if(!has_ul_dl_rule && !modem_rule)
		return;

	ndev = &ipa3_ctx->nat_mem.dev;
	nm_ptr = (struct ipa3_nat_mem *) ndev;
	any_table_active = (nm_ptr->ddr_in_use || nm_ptr->sram_in_use);

	if (!ndev->is_dev_init || !ndev->is_hw_init || !any_table_active) {
		if(ipa3_ctx->is_rc_log_enabled)
			IPADBG("NAT hasn't been initialized\n");

		cur_status = IPA_NAT_NOT_INITIALIZED;
	}

	ipa_state_info->status_code |= cur_status;
	return;
}

int ipa_rc_query_detect_for_instance(void)
{
	int ret, retries = 0;
	struct ipa_rc_health_monitor *cur_state=NULL;
	enum ipa_rc_state_err *status_code = NULL;

	cur_state = kmalloc(sizeof(*cur_state), GFP_KERNEL);
	if (!cur_state) {
		IPAERR("kmalloc failed\n");
		return -ENOMEM;
	}

	memset(cur_state, 0, offsetof(struct ipa_rc_health_monitor, node));
	has_ul_dl_rule = false;
	modem_rule = false;

	status_code = &cur_state->status_code;

	ipa_rc_query_detect_chan_reg(cur_state);

	ipa_rc_query_drop_stats(cur_state);

	ipa_rc_detect_flt_order(cur_state, IPA_IP_v4);

	ipa_rc_nat_init(cur_state);

	do {
		if(rc_list_size(&rc_list) >= LIST_MAX_LEN_DEBUG) {
			if(ipa3_ctx->is_rc_log_enabled)
				IPADBG("ipa HM list full, making room\n");
			rc_list_dequeue(&rc_list);
		}

		ret = rc_list_enqueue(&rc_list, cur_state);
		if(!ret)
			goto last;

	} while(++retries < IPA_HM_MAX_RETRYCNT);

	if(retries >= IPA_HM_MAX_RETRYCNT) {
		IPAERR("failed to enqueue cur entry\n");
		kfree(cur_state);
		cur_state = NULL;
		return -ENOMEM;
	}

last:
	return *status_code;
}

int ipa_rc_monitor_health(void)
{
	int i = 0;
	struct ipa_rc_health_monitor *entry = NULL;
	enum ipa_rc_state_err health_status = IPA_HEALTH_OK;
	unsigned long flags;

	spin_lock_irqsave(&rc_list.lock, flags);

	if (rc_list.size < LIST_MAX_LEN)
		goto unlock;

	health_status = IPA_HEALTH_MAX - 1;

	list_for_each_entry(entry, &rc_list.head, node) {
		health_status &= entry->status_code;
		i++;
		if (i >= LIST_MAX_LEN)
			break;
	}

unlock:
	spin_unlock_irqrestore(&rc_list.lock, flags);
	return health_status;
}

/* IPA-RC Workqueue Handler */
static void ipa_rc_work_handler(struct work_struct *work)
{
	struct ipa_rc_wq_ctx *lcl_ctx;
	uint32_t res = 0;

	/* Retrieve the context from the work structure */
	lcl_ctx = container_of(work, struct ipa_rc_wq_ctx, dwork.work);

	res = ipa_rc_query_detect_for_instance();
	if(res != 0) {
		IPADBG("instance ipa status code: %u\n", res);
	}

	/* Reschedule work to run again with default 1000ms configurable timer */
	if (lcl_ctx->rc_wq) {
		mod_delayed_work(lcl_ctx->rc_wq, &lcl_ctx->dwork,
				msecs_to_jiffies(query_timer));
	}
}

/**
 * ipa_rc_dbg_snapshot_work_handler() - captures an on-demand debug snapshot.
 * @work: per-trigger debug snapshot work item.
 */
static void ipa_rc_dbg_snapshot_work_handler(struct work_struct *work)
{
	struct ipa_rc_dbg_work *dbg_work =
		container_of(work, struct ipa_rc_dbg_work, work);
	enum ipa_ip_type ip;

	mutex_lock(&ipa3_ctx->lock);
	for (ip = IPA_IP_v4; ip < IPA_IP_MAX; ip++) {
		ipa3_save_flt_snapshot(ip);
		ipa3_save_rt_snapshot(ip);
	}

	ipa3_save_hdr_snapshot();
	ipa3_save_proc_ctx_hdr_snapshot();
	ipa3_save_rc_chan_snapshot(dbg_work->res);
	mutex_unlock(&ipa3_ctx->lock);

	mutex_lock(&ipa3_ctx->nat_mem.dev.lock);
	ipa3_save_nat_snapshot();
	mutex_unlock(&ipa3_ctx->nat_mem.dev.lock);

	kfree(dbg_work);
}

void ipa_rc_queue_dbg_snapshot(u32 res)
{
	struct ipa_rc_dbg_work *dbg_work;

	if (!rc_ctx || !rc_ctx->rc_dbg_wq)
		return;

	dbg_work = kzalloc(sizeof(*dbg_work), GFP_KERNEL);
	if (!dbg_work) {
		IPAERR("failed to allocate debug snapshot work\n");
		return;
	}

	dbg_work->res = res;
	INIT_WORK(&dbg_work->work, ipa_rc_dbg_snapshot_work_handler);
	if (!queue_work(rc_ctx->rc_dbg_wq, &dbg_work->work))
		kfree(dbg_work);
}

static DEVICE_ATTR_RO(status);
static DEVICE_ATTR_WO(timer_val);

static struct attribute *hm_attrs[] = {
	&dev_attr_status.attr,
	&dev_attr_timer_val.attr,
	NULL
};

const struct attribute_group hm_attr_group = {
	.name		= "health_monitor",
	.attrs		= hm_attrs,
};

static struct kobject *ipa_kobj = NULL;
static bool ipa_hm_group_added = false;

int ipa_rc_init(void)
{
	int ret = -1, i;

	/* Shared with ipa_sysfs_init(); avoids a duplicate "ipa" kobject (-EEXIST). */
	ipa_kobj = ipa_get_kobj();
	if (!ipa_kobj) {
		printk(KERN_ERR "Failed to create kobject 'ipa'\n");
		return -ENOMEM;
	}

	/* Create sysfs file in /sys/kernel/ipa/health_monitor */
	ret = sysfs_create_group(ipa_kobj, &hm_attr_group);
	if (ret != 0) {
		IPAERR("Fail to create health_monitor syfs attribute\n");
		ipa_put_kobj();
		ipa_kobj = NULL;
		return ret;
	}
	ipa_hm_group_added = true;

	rc_ctx = kzalloc(sizeof(struct ipa_rc_wq_ctx), GFP_KERNEL);
	if (!rc_ctx) {
		IPAERR("failed to create rc work ctx\n");
		sysfs_remove_group(ipa_kobj, &hm_attr_group);
		ipa_hm_group_added = false;
		ipa_put_kobj();
		ipa_kobj = NULL;
		return -ENOMEM;
	}

	rc_ctx->rc_wq = alloc_workqueue("ipa_rc_wq", WQ_UNBOUND | WQ_MEM_RECLAIM | WQ_FREEZABLE, 1);
	if (!rc_ctx->rc_wq) {
		IPAERR("Fail to allocate rc WQ\n");
		kfree(rc_ctx);
		rc_ctx = NULL;
		sysfs_remove_group(ipa_kobj, &hm_attr_group);
		ipa_hm_group_added = false;
		ipa_put_kobj();
		ipa_kobj = NULL;
		return -ENOMEM;
	}

	rc_ctx->rc_dbg_wq = alloc_workqueue("rc_dbg_wq", WQ_UNBOUND | WQ_MEM_RECLAIM | WQ_FREEZABLE, 1);
	if (!rc_ctx->rc_dbg_wq) {
		IPAERR("Fail to allocate rc dbg WQ\n");
		destroy_workqueue(rc_ctx->rc_wq);
		kfree(rc_ctx);
		rc_ctx = NULL;
		sysfs_remove_group(ipa_kobj, &hm_attr_group);
		kobject_put(ipa_kobj);
		ipa_kobj = NULL;
		return -ENOMEM;
	}

	memset(chan_info, 0, sizeof(chan_info));
	INIT_DELAYED_WORK(&rc_ctx->dwork, ipa_rc_work_handler);
	rc_list_init(&rc_list);
	spin_lock_init(&rc_ctx->rc_lock);
	INIT_LIST_HEAD(&ipa_rc_wlan_info.head);
	ipa_rc_wlan_info.size = 0;

	for (i = 0; i < MAX_RC_CLIENTS; i++) {
		drop_prev_cnts[i][0] =
			ipa3_ctx->stats.rx_excp_pkts[i][IPAHAL_PKT_STATUS_EXCEPTION_DROP_UL];
		drop_prev_cnts[i][1] =
			ipa3_ctx->stats.rx_excp_pkts[i][IPAHAL_PKT_STATUS_EXCEPTION_DROP_DL];
	}

	IPADBG("ipa rc init complete\n");
	return ret;
}

void ipa_rc_deinit()
{
	struct ipa_rc_wlan_intf_info *entry, *tmp;
	struct list_head free_list;

	rc_list_clear(&rc_list);

	INIT_LIST_HEAD(&free_list);
	spin_lock_bh(&rc_ctx->rc_lock);
	list_splice_init(&ipa_rc_wlan_info.head, &free_list);
	ipa_rc_wlan_info.size = 0;
	spin_unlock_bh(&rc_ctx->rc_lock);

	list_for_each_entry_safe(entry, tmp, &free_list, link) {
		list_del_init(&entry->link);
		kfree(entry);
	}

	if (ipa_hm_group_added) {
		sysfs_remove_group(ipa_kobj, &hm_attr_group);
		ipa_hm_group_added = false;
	}

	/* Freed once ipa_sysfs releases its reference too. */
	if (ipa_kobj) {
		ipa_put_kobj();
		ipa_kobj = NULL;
	}

	if (rc_ctx) {
		cancel_delayed_work_sync(&rc_ctx->dwork);
		if (rc_ctx->rc_wq) {
			IPAERR("destroying rc wq\n");
			destroy_workqueue(rc_ctx->rc_wq);
		}
		if (rc_ctx->rc_dbg_wq) {
			IPAERR("destroying rc dbg wq\n");
			destroy_workqueue(rc_ctx->rc_dbg_wq);
		}
		kfree(rc_ctx);
		rc_ctx = NULL;
	}

	IPADBG("ipa rc deinit complete\n");
}

ssize_t status_show(struct device *dev, struct device_attribute *attr, char *ubuf)
{
	uint32_t res = 0;
	int k;

	res = ipa_rc_monitor_health();
	IPADBG("ipa cur status code = %u\n", res);
	if (ipa3_ctx->is_rc_log_enabled) {
		for (k = 0; k < ARRAY_SIZE(ipa_rc_err_names); k++) {
			if (res & ipa_rc_err_names[k].bit)
				IPAERR("%s\n", ipa_rc_err_names[k].name);
		}
	}

	if (res != 0)
		ipa_rc_queue_dbg_snapshot(res);

	return scnprintf(ubuf, PAGE_SIZE, "%u\n", res);
}

ssize_t timer_val_store(struct device *dev, struct device_attribute *attr,
			const char *ubuf, size_t count)
{
	u32 val;
	if (count >= sizeof(msg_buff))
		return -EFAULT;

	memcpy(msg_buff, ubuf, count);
	msg_buff[count] = '\0';

	if(kstrtou32(msg_buff, 0, &val))
		return -EINVAL;

	query_timer = val;
	return count;
}