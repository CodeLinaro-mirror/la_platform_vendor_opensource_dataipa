// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2012-2020, The Linux Foundation. All rights reserved.
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <linux/sched/clock.h>
#include "ipa_i.h"
#include "ipahal.h"
#include "ipahal_fltrt.h"

#define IPA_FLT_STATUS_OF_ADD_FAILED		(-1)
#define IPA_FLT_STATUS_OF_DEL_FAILED		(-1)
#define IPA_FLT_STATUS_OF_MDFY_FAILED		(-1)
#define IPA_FLT_MAX_IMM_CMD_CHAIN_LENGTH	(19)

#define IPA_FLT_GET_RULE_TYPE(__entry) \
	( \
	((__entry)->rule.hashable) ? \
	(IPA_RULE_HASHABLE):(IPA_RULE_NON_HASHABLE) \
	)

static void ipa3_save_flt_snapshot(enum ipa_ip_type ip);
/**
 * ipa3_generate_flt_hw_rule() - generates the filtering hardware rule
 * @ip: the ip address family type
 * @entry: filtering entry
 * @buf: output buffer, buf == NULL means
 *		caller wants to know the size of the rule as seen
 *		by HW so they did not pass a valid buffer, we will use a
 *		scratch buffer instead.
 *		With this scheme we are going to
 *		generate the rule twice, once to know size using scratch
 *		buffer and second to write the rule to the actual caller
 *		supplied buffer which is of required size
 *
 * Returns:	0 on success, negative on failure
 *
 * caller needs to hold any needed locks to ensure integrity
 *
 */
static int ipa3_generate_flt_hw_rule(enum ipa_ip_type ip,
		struct ipa3_flt_entry *entry, u8 *buf)
{
	struct ipahal_flt_rule_gen_params gen_params;
	int res = 0;

	memset(&gen_params, 0, sizeof(gen_params));

	if (entry->rule.hashable) {
		if (entry->rule.attrib.attrib_mask & IPA_FLT_IS_PURE_ACK
			&& !entry->rule.eq_attrib_type) {
			IPAERR_RL("PURE_ACK rule atrb used with hash rule\n");
			WARN_ON_RATELIMIT_IPA(1);
			return -EPERM;
		}
		/*
		 * tos_eq_present field has two meanings:
		 * tos equation for IPA ver < 4.5 (as the field name reveals)
		 * pure_ack equation for IPA ver >= 4.5
		 */
		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5 &&
			entry->rule.eq_attrib_type &&
			entry->rule.eq_attrib.tos_eq_present) {
			IPAERR_RL("PURE_ACK rule eq used with hash rule\n");
			return -EPERM;
		}
	}

	gen_params.ipt = ip;
	if (entry->rt_tbl && (!ipa3_check_idr_if_freed(entry->rt_tbl)))
		gen_params.rt_tbl_idx = entry->rt_tbl->idx;
	else
		gen_params.rt_tbl_idx = entry->rule.rt_tbl_idx;

	gen_params.priority = entry->prio;
	gen_params.id = entry->rule_id;
	gen_params.rule = (const struct ipa_flt_rule_i *)&entry->rule;
	gen_params.cnt_idx = entry->cnt_idx;
	gen_params.rule_type = entry->rule.rule_type;

	res = ipahal_flt_generate_hw_rule(&gen_params, &entry->hw_len, buf);
	if (res) {
		IPAERR_RL("failed to generate flt h/w rule\n");
		return res;
	}

	return 0;
}

static void __ipa_reap_sys_flt_tbls(enum ipa_ip_type ip, enum ipa_rule_type rlt)
{
	struct ipa3_flt_tbl *tbl;
	int i;

	IPADBG_LOW("reaping sys flt tbls ip=%d rlt=%d\n", ip, rlt);

	for (i = 0; i < IPA_MAX_FLT_TBLS; i++) {
		if (!ipa_is_ep_support_flt(i))
			continue;

		tbl = &ipa3_ctx->flt_tbl[i][ip];
		if (tbl->prev_mem[rlt].phys_base) {
			IPADBG_LOW("reaping flt tbl (prev) pipe=%d\n", i);
			ipahal_free_dma_mem(&tbl->prev_mem[rlt]);
		}

		if (list_empty(&tbl->head_flt_rule_list)) {
			if (tbl->curr_mem[rlt].phys_base) {
				IPADBG_LOW("reaping flt tbl (curr) pipe=%d\n",
					i);
				ipahal_free_dma_mem(&tbl->curr_mem[rlt]);
			}
		}
	}
}

/**
 * ipa_prep_flt_tbl_for_cmt() - preparing the flt table for commit
 *  assign priorities to the rules, calculate their sizes and calculate
 *  the overall table size
 * @ip: the ip address family type
 * @tbl: the flt tbl to be prepared
 * @pipe_idx: the ep pipe appropriate for the given tbl
 *
 * Return: 0 on success, negative on failure
 */
static int ipa_prep_flt_tbl_for_cmt(enum ipa_ip_type ip,
	struct ipa3_flt_tbl *tbl, int pipe_idx)
{
	struct ipa3_flt_entry *entry;
	int prio_i;
	int max_prio;
	u32 hdr_width;

	tbl->sz[IPA_RULE_HASHABLE] = 0;
	tbl->sz[IPA_RULE_NON_HASHABLE] = 0;

	max_prio = ipahal_get_rule_max_priority();

	prio_i = max_prio;
	list_for_each_entry(entry, &tbl->head_flt_rule_list, link) {

		if (entry->rule.max_prio) {
			entry->prio = entry->rule.max_prio;
		} else {
			if (ipahal_rule_decrease_priority(&prio_i)) {
				IPAERR("cannot decrease rule priority - %d\n",
					prio_i);
				return -EPERM;
			}
			entry->prio = prio_i;
		}

		if (ipa3_generate_flt_hw_rule(ip, entry, NULL)) {
			IPAERR("failed to calculate HW FLT rule size\n");
			return -EPERM;
		}
		IPADBG_LOW("pipe %d rule_id(handle) %u hw_len %d priority %u\n",
			pipe_idx, entry->rule_id, entry->hw_len, entry->prio);

		if (entry->rule.hashable)
			tbl->sz[IPA_RULE_HASHABLE] += entry->hw_len;
		else
			tbl->sz[IPA_RULE_NON_HASHABLE] += entry->hw_len;
	}

	if ((tbl->sz[IPA_RULE_HASHABLE] +
		tbl->sz[IPA_RULE_NON_HASHABLE]) == 0) {
		IPADBG_LOW("flt tbl pipe %d is with zero total size\n",
			pipe_idx);
		return 0;
	}

	hdr_width = ipahal_get_hw_tbl_hdr_width();

	/* for the header word */
	if (tbl->sz[IPA_RULE_HASHABLE])
		tbl->sz[IPA_RULE_HASHABLE] += hdr_width;
	if (tbl->sz[IPA_RULE_NON_HASHABLE])
		tbl->sz[IPA_RULE_NON_HASHABLE] += hdr_width;

	IPADBG_LOW("FLT tbl pipe idx %d hash sz %u non-hash sz %u\n", pipe_idx,
		tbl->sz[IPA_RULE_HASHABLE], tbl->sz[IPA_RULE_NON_HASHABLE]);

	return 0;
}

static struct ipa3_flt_entry dummy_rule_entry = {
	.cookie = IPA_FLT_COOKIE,
	.rule = {
		.action = IPA_PASS_TO_EXCEPTION,
		.attrib = {
			.attrib_mask = IPA_FLT_IS_PURE_ACK,
		},
		.rule_type = IPA_FLT_RULE_TYPE_NON_IP,
	},
};

/**
 * ipa_translate_flt_tbl_to_hw_fmt() - translate the flt driver structures
 *  (rules and tables) to HW format and fill it in the given buffers
 * @ip: the ip address family type
 * @rlt: the type of the rules to translate (hashable or non-hashable)
 * @base: the rules body buffer to be filled
 * @hdr: the rules header (addresses/offsets) buffer to be filled
 * @body_ofst: the offset of the rules body from the rules header at
 *  ipa sram
 *
 * Returns: 0 on success, negative on failure
 *
 * caller needs to hold any needed locks to ensure integrity
 *
 */
static int ipa_translate_flt_tbl_to_hw_fmt(enum ipa_ip_type ip,
	enum ipa_rule_type rlt, u8 *base, u8 *hdr, u32 body_ofst)
{
	u64 offset;
	u8 *body_i;
	int res;
	struct ipa3_flt_entry *entry;
	u8 *tbl_mem_buf;
	struct ipa_mem_buffer tbl_mem;
	struct ipa3_flt_tbl *tbl;
	int i;
	int hdr_idx = 0;

	body_i = base;
	for (i = 0; i < IPA_MAX_FLT_TBLS; i++) {
		if (!ipa_is_ep_support_flt(i))
			continue;
		tbl = &ipa3_ctx->flt_tbl[i][ip];
		if (tbl->sz[rlt] == 0) {
			hdr_idx++;
			continue;
		}
		if (tbl->in_sys[rlt] || tbl->force_sys[rlt]) {
			/* only body (no header) */
			tbl_mem.size = tbl->sz[rlt] -
				ipahal_get_hw_tbl_hdr_width();
			/* Add prefetech buf size. */
			tbl_mem.size +=
				ipahal_get_hw_prefetch_buf_size();
			if (ipahal_fltrt_allocate_hw_sys_tbl(&tbl_mem)) {
				IPAERR("fail to alloc sys tbl of size %d\n",
					tbl_mem.size);
				goto err;
			}

			if (ipahal_fltrt_write_addr_to_hdr(tbl_mem.phys_base,
				hdr, hdr_idx, true)) {
				IPAERR("fail to wrt sys tbl addr to hdr\n");
				goto hdr_update_fail;
			}

			tbl_mem_buf = tbl_mem.base;

			/* generate the rule-set */
			list_for_each_entry(entry, &tbl->head_flt_rule_list,
				link) {
				if (IPA_FLT_GET_RULE_TYPE(entry) != rlt)
					continue;
				res = ipa3_generate_flt_hw_rule(
					ip, entry, tbl_mem_buf);
				if (res) {
					IPAERR("failed to gen HW FLT rule\n");
					goto hdr_update_fail;
				}

				/* HW WA for QCTDD12682069:
				   If the next rule is more than 128B
				   (size of a single prefetch buffer)
				   and it will start in the last 8 bytes of a 128B chunk,
				   add a dummy 16B rule before */
				if (((tbl_mem_buf - (u8 *)tbl_mem.base) & (ipahal_get_hw_prefetch_buf_size() / 2 - 1)) >=
				    (ipahal_get_hw_prefetch_buf_size() / 2 - 8) &&
				    entry->hw_len > ipahal_get_hw_prefetch_buf_size() / 2) {
					res = ipa3_generate_flt_hw_rule(
						ip, &dummy_rule_entry, tbl_mem_buf);
					if (res) {
						IPAERR("failed to gen dummy HW FLT rule\n");
						goto hdr_update_fail;
					}
					if (tbl_mem_buf + dummy_rule_entry.hw_len + entry->hw_len >
					    tbl_mem.base + tbl_mem.size) {
						IPAERR("The table buffer is too small\n");
						goto hdr_update_fail;
					}
					tbl_mem_buf += dummy_rule_entry.hw_len;
					res = ipa3_generate_flt_hw_rule(
						ip, entry, tbl_mem_buf);
					if (res) {
						IPAERR("failed to gen HW FLT rule\n");
						goto hdr_update_fail;
					}

				}

				tbl_mem_buf += entry->hw_len;
			}

			if (tbl->curr_mem[rlt].phys_base) {
				WARN_ON(tbl->prev_mem[rlt].phys_base);
				tbl->prev_mem[rlt] = tbl->curr_mem[rlt];
			}
			tbl->curr_mem[rlt] = tbl_mem;
		} else {
			offset = body_i - base + body_ofst;

			/* update the hdr at the right index */
			if (ipahal_fltrt_write_addr_to_hdr(offset, hdr,
				hdr_idx, false)) {
				IPAERR("fail to wrt lcl tbl ofst to hdr\n");
				goto hdr_update_fail;
			}

			/* generate the rule-set */
			list_for_each_entry(entry, &tbl->head_flt_rule_list,
				link) {
				if (IPA_FLT_GET_RULE_TYPE(entry) != rlt)
					continue;
				res = ipa3_generate_flt_hw_rule(
					ip, entry, body_i);
				if (res) {
					IPAERR("failed to gen HW FLT rule\n");
					goto err;
				}
				body_i += entry->hw_len;
			}

			/**
			 * advance body_i to next table alignment as local
			 * tables are order back-to-back
			 */
			body_i += ipahal_get_lcl_tbl_addr_alignment();
			body_i = (u8 *)((uintptr_t)body_i &
				~(uintptr_t)ipahal_get_lcl_tbl_addr_alignment());
		}
		hdr_idx++;
	}

	return 0;

hdr_update_fail:
	ipahal_free_dma_mem(&tbl_mem);
err:
	return -EPERM;
}

/**
 * ipa_generate_flt_hw_tbl_img() - generates the flt hw tbls.
 *  headers and bodies are being created into buffers that will be filled into
 *  the local memory (sram)
 * @ip: the ip address family type
 * @alloc_params: In and Out parameters for the allocations of the buffers
 *  4 buffers: hdr and bdy, each hashable and non-hashable
 *
 * Return: 0 on success, negative on failure
 */
static int ipa_generate_flt_hw_tbl_img(enum ipa_ip_type ip,
	struct ipahal_fltrt_alloc_imgs_params *alloc_params)
{
	u32 hash_bdy_start_ofst, nhash_bdy_start_ofst;
	int rc = 0;

	if (ip == IPA_IP_v4) {
		nhash_bdy_start_ofst = IPA_MEM_PART(apps_v4_flt_nhash_ofst) -
			IPA_MEM_PART(v4_flt_nhash_ofst);
		hash_bdy_start_ofst = IPA_MEM_PART(apps_v4_flt_hash_ofst) -
			IPA_MEM_PART(v4_flt_hash_ofst);
		alloc_params->nhash_bdy_start_ofst =
			IPA_MEM_PART(apps_fltrt_empty_tbl_ofst) -
			IPA_MEM_PART(v4_flt_nhash_ofst);
		alloc_params->hash_bdy_start_ofst =
			IPA_MEM_PART(apps_fltrt_empty_tbl_ofst) -
			IPA_MEM_PART(v4_flt_hash_ofst);
	} else {
		nhash_bdy_start_ofst = IPA_MEM_PART(apps_v6_flt_nhash_ofst) -
			IPA_MEM_PART(v6_flt_nhash_ofst);
		hash_bdy_start_ofst = IPA_MEM_PART(apps_v6_flt_hash_ofst) -
			IPA_MEM_PART(v6_flt_hash_ofst);
		alloc_params->nhash_bdy_start_ofst =
			IPA_MEM_PART(apps_fltrt_empty_tbl_ofst) -
			IPA_MEM_PART(v6_flt_nhash_ofst);
		alloc_params->hash_bdy_start_ofst =
			IPA_MEM_PART(apps_fltrt_empty_tbl_ofst) -
			IPA_MEM_PART(v6_flt_hash_ofst);
	}

	if (ipahal_fltrt_allocate_hw_tbl_imgs(alloc_params)) {
		IPAERR_RL("fail to allocate FLT HW TBL images. IP %d\n", ip);
		rc = -ENOMEM;
		goto allocate_failed;
	}

	if (ipa_translate_flt_tbl_to_hw_fmt(ip, IPA_RULE_HASHABLE,
		alloc_params->hash_bdy.base, alloc_params->hash_hdr.base,
		hash_bdy_start_ofst)) {
		IPAERR_RL("fail to translate hashable flt tbls to hw format\n");
		rc = -EPERM;
		goto translate_fail;
	}
	if (ipa_translate_flt_tbl_to_hw_fmt(ip, IPA_RULE_NON_HASHABLE,
		alloc_params->nhash_bdy.base, alloc_params->nhash_hdr.base,
		nhash_bdy_start_ofst)) {
		IPAERR_RL("fail to translate non-hash flt tbls to hw format\n");
		rc = -EPERM;
		goto translate_fail;
	}

	return rc;

translate_fail:
	if (alloc_params->hash_hdr.size)
		ipahal_free_dma_mem(&alloc_params->hash_hdr);
	ipahal_free_dma_mem(&alloc_params->nhash_hdr);
	if (alloc_params->hash_bdy.size)
		ipahal_free_dma_mem(&alloc_params->hash_bdy);
	if (alloc_params->nhash_bdy.size)
		ipahal_free_dma_mem(&alloc_params->nhash_bdy);
allocate_failed:
	return rc;
}

/**
 * ipa_flt_valid_lcl_tbl_size() - validate if the space allocated for flt
 * tbl bodies at the sram is enough for the commit
 * @ipt: the ip address family type
 * @rlt: the rule type (hashable or non-hashable)
 * @aligned_sz_lcl_tbls: calculated required aligned size
 *
 * Return: true if enough space available or false in other cases
 */
static bool ipa_flt_valid_lcl_tbl_size(enum ipa_ip_type ipt,
	enum ipa_rule_type rlt, u32 aligned_sz_lcl_tbls)
{
	u16 avail;

	if (ipt == IPA_IP_v4)
		avail = (rlt == IPA_RULE_HASHABLE) ?
			IPA_MEM_PART(apps_v4_flt_hash_size) :
			IPA_MEM_PART(apps_v4_flt_nhash_size);
	else
		avail = (rlt == IPA_RULE_HASHABLE) ?
			IPA_MEM_PART(apps_v6_flt_hash_size) :
			IPA_MEM_PART(apps_v6_flt_nhash_size);

	if (aligned_sz_lcl_tbls <= avail)
		return true;

	IPADBG("tbl too big, needed %d avail %d ipt %d rlt %d\n",
	       aligned_sz_lcl_tbls, avail, ipt, rlt);
	return false;
}

/**
 * ipa_flt_alloc_cmd_buffers() - alloc descriptors and imm cmds
 *  payload pointers buffers for headers and bodies of flt structure
 *  as well as place for flush imm.
 * @ipt: the ip address family type
 * @entries: the number of entries
 * @desc: [OUT] descriptor buffer
 * @cmd: [OUT] imm commands payload pointers buffer
 *
 * Return: 0 on success, negative on failure
 */
static int ipa_flt_alloc_cmd_buffers(enum ipa_ip_type ip, u16 entries,
	struct ipa3_desc **desc, struct ipahal_imm_cmd_pyld ***cmd_pyld)
{
	*desc = kcalloc(entries, sizeof(**desc), GFP_ATOMIC);
	if (*desc == NULL) {
		IPAERR("fail to alloc desc blob ip %d\n", ip);
		goto fail_desc_alloc;
	}

	*cmd_pyld = kcalloc(entries, sizeof(**cmd_pyld), GFP_ATOMIC);
	if (*cmd_pyld == NULL) {
		IPAERR("fail to alloc cmd pyld blob ip %d\n", ip);
		goto fail_cmd_alloc;
	}

	return 0;

fail_cmd_alloc:
	kfree(*desc);
fail_desc_alloc:
	return -ENOMEM;
}

/**
 * ipa_flt_skip_pipe_config() - skip ep flt configuration or not?
 *  will skip according to pre-configuration or modem pipes
 * @pipe: the EP pipe index
 *
 * Return: true if to skip, false otherwize
 */
static bool ipa_flt_skip_pipe_config(int pipe)
{
	struct ipa3_ep_context *ep;

	if (ipa_is_modem_pipe(pipe)) {
		IPADBG_LOW("skip %d - modem owned pipe\n", pipe);
		return true;
	}

	if (ipa3_ctx->skip_ep_cfg_shadow[pipe]) {
		IPADBG_LOW("skip %d\n", pipe);
		return true;
	}

	ep = &ipa3_ctx->ep[pipe];

	if ((ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_PROD) == pipe
		&& ipa3_ctx->modem_cfg_emb_pipe_flt)
		&& ep->client == IPA_CLIENT_APPS_WAN_PROD) {
		IPADBG_LOW("skip %d\n", pipe);
		return true;
	}

	/* In PVM+GVM scenario, V2X pipe is setup on GVM. */
	if ((ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_V2X_PROD) == pipe
		&& ipa3_ctx->modem_cfg_emb_pipe_flt)) {
		IPADBG_LOW("skip %d\n", pipe);
		return true;
	}

	if ((ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_ETH_PROD) == pipe
		&& ipa3_ctx->modem_cfg_emb_pipe_flt)
		&& ep->client == IPA_CLIENT_APPS_WAN_ETH_PROD) {
		IPADBG_LOW("skip %d\n", pipe);
		return true;
	}

	if ((ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_LOW_LAT_DATA_PROD) == pipe
		&& ipa3_ctx->modem_cfg_emb_pipe_flt)
		&& ep->client == IPA_CLIENT_APPS_WAN_LOW_LAT_DATA_PROD) {
		IPADBG_LOW("skip %d\n", pipe);
		return true;
	}

	return false;
}

/*
 * ipa_flt_construct_hdr_run_cmd() - build one DMA_SHARED_MEM command that
 * copies a contiguous run of [run_start_idx, run_start_idx + run_len)
 * header slots in a single shot, instead of one command per slot.
 *
 * @sys_base is NOT a set of separately allocated per-pipe DDR buffers -
 * it is alloc_params.{nhash,hash}_hdr.phys_base, the physical address of
 * ONE dma_alloc_coherent() buffer sized for ALL pipes
 * (tbls_num * tbl_hdr_width bytes, see ipa_fltrt_alloc_init_tbl_hdr() in
 * ipahal_fltrt.c) and freshly allocated on every commit. Every pipe's
 * 8-byte header pointer is written into its hdr_idx slot of that single
 * buffer before this function runs, so slots are contiguous in both the
 * source (DDR) and destination (SRAM, same hdr_idx * tbl_hdr_width
 * stride) - that is what makes copying a whole run in one DMA safe.
 * This differs from a table's *body*: if a pipe's rules don't fit in
 * local SRAM (in_sys/force_sys), its body lives in its own independent
 * dma_alloc_coherent() allocation (ipahal_fltrt_allocate_hw_sys_tbl()).
 * This function never touches body memory - it only copies the pointer
 * array that tells the HW where each pipe's body currently lives.
 */
static int ipa_flt_construct_hdr_run_cmd(enum ipa_ip_type ip,
	u64 sys_base, u32 lcl_base, u32 tbl_hdr_width,
	u32 run_start_idx, u32 run_len,
	struct ipa3_desc *desc, struct ipahal_imm_cmd_pyld **cmd_pyld)
{
	struct ipahal_imm_cmd_dma_shared_mem mem_cmd = {0};

	mem_cmd.is_read = false;
	mem_cmd.skip_pipeline_clear = false;
	mem_cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
	mem_cmd.size = run_len * tbl_hdr_width;
	/* run_start_idx is an hdr_idx - contiguous slot number within the
	 * single header buffer described above, not a pipe number.
	 */
	mem_cmd.system_addr = sys_base + run_start_idx * tbl_hdr_width;
	mem_cmd.local_addr = lcl_base + run_start_idx * tbl_hdr_width;
	*cmd_pyld = ipahal_construct_imm_cmd(IPA_IMM_CMD_DMA_SHARED_MEM,
		&mem_cmd, false);
	if (!*cmd_pyld) {
		IPAERR("fail construct dma_shared_mem cmd: IP = %d\n", ip);
		return -ENOMEM;
	}
	ipa3_init_imm_cmd_desc(desc, *cmd_pyld);

	return 0;
}

/**
 * __ipa_commit_flt_v3() - commit flt tables to the hw
 *  commit the headers and the bodies if are local with internal cache flushing.
 *  The headers (and local bodies) will first be created into dma buffers and
 *  then written via IC to the SRAM
 * @ipt: the ip address family type
 *
 * Return: 0 on success, negative on failure
 */
int __ipa_commit_flt_v3(enum ipa_ip_type ip)
{
	struct ipahal_fltrt_alloc_imgs_params alloc_params;
	int rc = 0;
	struct ipa3_desc *desc, *desc_to_send;
	struct ipahal_imm_cmd_register_write reg_write_cmd = {0};
	struct ipahal_imm_cmd_dma_shared_mem mem_cmd = {0};
	struct ipahal_imm_cmd_pyld **cmd_pyld;
	int num_cmd = 0, remaining_num_cmd = 0, num_cmd_to_send = 0;
	int i;
	int hdr_idx;
	u32 lcl_hash_hdr, lcl_nhash_hdr;
	u32 lcl_hash_bdy, lcl_nhash_bdy;
	bool lcl_hash, lcl_nhash;
	struct ipahal_reg_valmask valmask;
	u32 tbl_hdr_width;
	struct ipa3_flt_tbl *tbl;
	struct ipa3_flt_tbl_nhash_lcl *lcl_tbl;
	u16 entries;
	struct ipahal_imm_cmd_register_write reg_write_coal_close;

	//Catpture the snapshot
	ipa3_save_flt_snapshot(ip);

	tbl_hdr_width = ipahal_get_hw_tbl_hdr_width();
	memset(&alloc_params, 0, sizeof(alloc_params));
	alloc_params.ipt = ip;
	alloc_params.tbls_num = ipa3_ctx->ep_flt_num;

	if (ip == IPA_IP_v4) {
		lcl_hash_hdr = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(v4_flt_hash_ofst) +
			tbl_hdr_width; /* to skip the bitmap */
		lcl_nhash_hdr = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(v4_flt_nhash_ofst) +
			tbl_hdr_width; /* to skip the bitmap */
		lcl_hash_bdy = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(apps_v4_flt_hash_ofst);
		lcl_nhash_bdy = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(apps_v4_flt_nhash_ofst);
		lcl_hash = ipa3_ctx->flt_tbl_hash_lcl[IPA_IP_v4];
		lcl_nhash = ipa3_ctx->flt_tbl_nhash_lcl[IPA_IP_v4];
	} else {
		lcl_hash_hdr = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(v6_flt_hash_ofst) +
			tbl_hdr_width; /* to skip the bitmap */
		lcl_nhash_hdr = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(v6_flt_nhash_ofst) +
			tbl_hdr_width; /* to skip the bitmap */
		lcl_hash_bdy = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(apps_v6_flt_hash_ofst);
		lcl_nhash_bdy = ipa3_ctx->smem_restricted_bytes +
			IPA_MEM_PART(apps_v6_flt_nhash_ofst);
		lcl_hash = ipa3_ctx->flt_tbl_hash_lcl[IPA_IP_v6];
		lcl_nhash = ipa3_ctx->flt_tbl_nhash_lcl[IPA_IP_v6];
	}

	for (i = 0; i < IPA_MAX_FLT_TBLS; i++) {
		if (!ipa_is_ep_support_flt(i))
			continue;
		tbl = &ipa3_ctx->flt_tbl[i][ip];
		if (ipa_prep_flt_tbl_for_cmt(ip, tbl, i)) {
			rc = -EPERM;
			goto prep_failed;
		}

		/* First try fitting tables in lcl memory if allowed */
		tbl->force_sys[IPA_RULE_NON_HASHABLE] = false;

		if (!tbl->in_sys[IPA_RULE_HASHABLE] &&
			tbl->sz[IPA_RULE_HASHABLE]) {
			alloc_params.num_lcl_hash_tbls++;
			alloc_params.total_sz_lcl_hash_tbls +=
				tbl->sz[IPA_RULE_HASHABLE];
			alloc_params.total_sz_lcl_hash_tbls -= tbl_hdr_width;

		}
		if (!tbl->in_sys[IPA_RULE_NON_HASHABLE] &&
			tbl->sz[IPA_RULE_NON_HASHABLE]) {
			alloc_params.num_lcl_nhash_tbls++;
			alloc_params.total_sz_lcl_nhash_tbls +=
				tbl->sz[IPA_RULE_NON_HASHABLE];
			alloc_params.total_sz_lcl_nhash_tbls -= tbl_hdr_width;
		}
	}

	if (!ipa_flt_valid_lcl_tbl_size(ip, IPA_RULE_HASHABLE,
		ipa_fltrt_get_aligned_lcl_bdy_size(alloc_params.num_lcl_hash_tbls,
			alloc_params.total_sz_lcl_hash_tbls))) {
		IPAERR_RL("Hash filter table for IP:%d too big to fit in lcl memory\n",
			ip);
		rc = -EFAULT;
		goto fail_size_valid;
	}

	/* Check Non-Hash filter tables fits in SRAM, if it is not - move some tables to DDR */
	list_for_each_entry(lcl_tbl, &ipa3_ctx->flt_tbl_nhash_lcl_list[ip], link) {
		if (ipa_flt_valid_lcl_tbl_size(ip, IPA_RULE_NON_HASHABLE,
			ipa_fltrt_get_aligned_lcl_bdy_size(alloc_params.num_lcl_nhash_tbls,
				alloc_params.total_sz_lcl_nhash_tbls)) ||
			alloc_params.num_lcl_nhash_tbls == 0)
			break;

		IPADBG("SRAM partition is too small, move one non-hash table in DDR. "
			"IP:%d alloc_params.total_sz_lcl_nhash_tbls = %u\n",
			ip, alloc_params.total_sz_lcl_nhash_tbls);
		IPADBG("Filter table size = %d\n", lcl_tbl->tbl->sz[IPA_RULE_NON_HASHABLE]);
		if(!lcl_tbl->tbl->in_sys[IPA_RULE_NON_HASHABLE] &&
			lcl_tbl->tbl->sz[IPA_RULE_NON_HASHABLE]) {
			/* Move lowest priority Eth client to DDR */
			lcl_tbl->tbl->force_sys[IPA_RULE_NON_HASHABLE] = true;

			alloc_params.num_lcl_nhash_tbls--;
			alloc_params.total_sz_lcl_nhash_tbls -= lcl_tbl->tbl->sz[IPA_RULE_NON_HASHABLE];
			alloc_params.total_sz_lcl_nhash_tbls += tbl_hdr_width;
		}

	}

	if (ipa_generate_flt_hw_tbl_img(ip, &alloc_params)) {
		IPAERR_RL("fail to generate FLT HW TBL image. IP %d\n", ip);
		rc = -EFAULT;
		goto prep_failed;
	}

	/* +4: 2 for bodies (hashable and non-hashable), 1 for flushing and 1
	 * for closing the colaescing frame
	 */
	entries = (ipa3_ctx->ep_flt_num) * 2 + 4;

	if (ipa_flt_alloc_cmd_buffers(ip, entries, &desc, &cmd_pyld)) {
		rc = -ENOMEM;
		goto fail_size_valid;
	}

	/* IC to close the coal frame before HPS Clear if coal is enabled */
	if (ipa_get_ep_mapping(IPA_CLIENT_APPS_WAN_COAL_CONS) != -1
		&& !ipa3_ctx->ulso_wa) {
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
		cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_REGISTER_WRITE,
			&reg_write_coal_close, false);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("failed to construct coal close IC\n");
			rc = -ENOMEM;
			goto fail_reg_write_construct;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	/*
	 * SRAM memory not allocated to hash tables. Sending
	 * command to hash tables(filer/routing) operation not supported.
	 */
	if (!ipa3_ctx->ipa_fltrt_not_hashable) {
		/* flushing ipa internal hashable flt rules cache */
		if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0) {
			struct ipahal_reg_fltrt_cache_flush flush_cache;

			memset(&flush_cache, 0, sizeof(flush_cache));
			flush_cache.flt = true;
			ipahal_get_fltrt_cache_flush_valmask(
				&flush_cache, &valmask);
			reg_write_cmd.offset = ipahal_get_reg_ofst(
				IPA_FILT_ROUT_CACHE_FLUSH);
		} else {
			struct ipahal_reg_fltrt_hash_flush flush_hash;

			memset(&flush_hash, 0, sizeof(flush_hash));
			if (ip == IPA_IP_v4)
				flush_hash.v4_flt = true;
			else
				flush_hash.v6_flt = true;
			ipahal_get_fltrt_hash_flush_valmask(
				&flush_hash, &valmask);
			reg_write_cmd.offset = ipahal_get_reg_ofst(
				IPA_FILT_ROUT_HASH_FLUSH);
		}
		reg_write_cmd.skip_pipeline_clear = false;
		reg_write_cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
		reg_write_cmd.value = valmask.val;
		reg_write_cmd.value_mask = valmask.mask;
		cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
				IPA_IMM_CMD_REGISTER_WRITE, &reg_write_cmd,
							false);
		if (!cmd_pyld[num_cmd]) {
			IPAERR(
			"fail construct register_write imm cmd: IP %d\n", ip);
			rc = -EFAULT;
			goto fail_imm_cmd_construct;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	/*
	 * Build the header-pointer DMA command(s).
	 *
	 * hdr_idx walks the header buffer's slot number - it only advances
	 * for pipes that actually get a slot (ipa_is_ep_support_flt() ==
	 * true), matching how ipahal_flt_generate_empty_img()/
	 * ipa_fltrt_alloc_init_tbl_hdr() populated that same buffer:
	 * slot 0 is the first flt-supporting pipe, slot 1 the next, etc,
	 * with no slot reserved for a non-supporting pipe. So hdr_idx is
	 * NOT the same number as the pipe/EP index "i".
	 *
	 * We used to issue one DMA_SHARED_MEM command per hdr_idx (i.e.
	 * per pipe). That is correct but wasteful: with ~20 flt-capable
	 * pipes this alone could produce ~20 commands just for headers,
	 * which combined with the 2 body commands below could exceed
	 * IPA_FLT_MAX_IMM_CMD_CHAIN_LENGTH and force this commit to split
	 * across two separate ipa3_send_cmd() batches - reopening a race
	 * where hardware could process the header batch and start using
	 * the new header pointer before the second batch (with the actual
	 * body content that pointer refers to) has landed.
	 *
	 * Fix: since adjacent hdr_idx values are contiguous slots in the
	 * very same header buffer (see ipa_flt_construct_hdr_run_cmd()
	 * above), we can copy a whole run of consecutive, non-skipped
	 * hdr_idx values with ONE DMA_SHARED_MEM command instead of one
	 * per slot. This loop just detects those runs and flushes each
	 * one as soon as it's interrupted by a skipped pipe.
	 */
	hdr_idx = 0;
	{
		/* True while we're in the middle of a run of contiguous,
		 * non-skipped hdr_idx values not yet flushed to a command.
		 */
		bool run_active = false;
		bool skip;
		u32 run_start_hdr_idx = 0;
		int run_start_pipe = -1;
		int run_end_pipe = -1;
		u32 run_len = 0;

		/*
		 * Sentinel iteration: loop one extra time past the last
		 * pipe index (i == IPA_MAX_FLT_TBLS) purely so a run still
		 * open at the last real pipe gets flushed by the same
		 * "skip" handling below, instead of duplicating the flush
		 * code after the loop.
		 */
		for (i = 0; i <= IPA_MAX_FLT_TBLS; i++) {
			if (i < IPA_MAX_FLT_TBLS && !ipa_is_ep_support_flt(i)) {
				/* This pipe never got a header slot at all -
				 * hdr_idx must NOT advance for it.
				 */
				IPADBG_LOW("skip %d - not filtering pipe\n", i);
				continue;
			}

			/* This pipe has a header slot (hdr_idx will advance
			 * for it below), but its content wasn't rebuilt this
			 * commit (e.g. Q6-owned table, or config says skip),
			 * so it must NOT be folded into the current run - it
			 * would DMA in stale/unintended slot content.
			 */
			skip = i == IPA_MAX_FLT_TBLS ||
				(i < ipa3_ctx->ipa_num_pipes &&
				 ipa_flt_skip_pipe_config(i)) ||
				(ipa3_ctx->ipa_hw_type < IPA_HW_v7_0 &&
				 i >= IPA6_Q6_NXT_FLT_TBL_START &&
				 i <= IPA6_Q6_NXT_FLT_TBL_END);

			if (skip) {
				/* Flush whatever run we'd accumulated up to
				 * (but not including) this skipped slot.
				 */
				if (run_active) {
					if (num_cmd + 1 >= entries) {
						IPAERR("number of commands is out of range: IP = %d\n",
							ip);
						rc = -ENOBUFS;
						goto fail_imm_cmd_construct;
					}

					IPADBG("flt commit IP=%d: hdr run covers %u pipe(s) [pipe %d..%d], hdr_idx [%u..%u)\n",
						ip, run_len, run_start_pipe,
						run_end_pipe, run_start_hdr_idx,
						run_start_hdr_idx + run_len);

					/* One command copies this whole run's
					 * slots into the non-hash header table.
					 */
					if (ipa_flt_construct_hdr_run_cmd(ip,
						alloc_params.nhash_hdr.phys_base,
						lcl_nhash_hdr, tbl_hdr_width,
						run_start_hdr_idx, run_len,
						&desc[num_cmd],
						&cmd_pyld[num_cmd])) {
						rc = -ENOMEM;
						goto fail_imm_cmd_construct;
					}
					++num_cmd;

					/* Same run, same slot numbers, but
					 * into the separate hash header table
					 * (hash and non-hash tables mirror the
					 * same per-pipe slot layout).
					 */
					if (!ipa3_ctx->ipa_fltrt_not_hashable) {
						if (ipa_flt_construct_hdr_run_cmd(ip,
							alloc_params.hash_hdr.phys_base,
							lcl_hash_hdr, tbl_hdr_width,
							run_start_hdr_idx, run_len,
							&desc[num_cmd],
							&cmd_pyld[num_cmd])) {
							rc = -ENOMEM;
							goto fail_imm_cmd_construct;
						}
						++num_cmd;
					}

					run_active = false;
				}
				/* A skipped pipe (other than the sentinel)
				 * still owns a header slot, so hdr_idx must
				 * advance past it even though we didn't DMA
				 * it - otherwise every later pipe's hdr_idx,
				 * and hence its DMA offset, would be wrong.
				 */
				if (i < IPA_MAX_FLT_TBLS)
					hdr_idx++;
				continue;
			}

			/* Not skipped: extend the current run, or start a
			 * new one if none is active.
			 */
			if (!run_active) {
				run_active = true;
				run_start_hdr_idx = hdr_idx;
				run_start_pipe = i;
				run_len = 0;
			}
			run_end_pipe = i;
			run_len++;
			hdr_idx++;
		}
	}

	if (lcl_nhash && alloc_params.num_lcl_nhash_tbls > 0) {
		if (num_cmd >= entries) {
			IPAERR("number of commands is out of range: IP = %d\n",
				ip);
			rc = -ENOBUFS;
			goto fail_imm_cmd_construct;
		}

		mem_cmd.is_read = false;
		mem_cmd.skip_pipeline_clear = false;
		mem_cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
		mem_cmd.size = alloc_params.nhash_bdy.size;
		mem_cmd.system_addr = alloc_params.nhash_bdy.phys_base;
		mem_cmd.local_addr = lcl_nhash_bdy;
		cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_DMA_SHARED_MEM, &mem_cmd, false);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("fail construct dma_shared_mem cmd: IP = %d\n",
				ip);
			rc = -ENOMEM;
			goto fail_imm_cmd_construct;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}
	if (lcl_hash) {
		if (num_cmd >= entries) {
			IPAERR("number of commands is out of range: IP = %d\n",
				ip);
			rc = -ENOBUFS;
			goto fail_imm_cmd_construct;
		}

		mem_cmd.is_read = false;
		mem_cmd.skip_pipeline_clear = false;
		mem_cmd.pipeline_clear_options = IPAHAL_HPS_CLEAR;
		mem_cmd.size = alloc_params.hash_bdy.size;
		mem_cmd.system_addr = alloc_params.hash_bdy.phys_base;
		mem_cmd.local_addr = lcl_hash_bdy;
		cmd_pyld[num_cmd] = ipahal_construct_imm_cmd(
			IPA_IMM_CMD_DMA_SHARED_MEM, &mem_cmd, false);
		if (!cmd_pyld[num_cmd]) {
			IPAERR("fail construct dma_shared_mem cmd: IP = %d\n",
				ip);
			rc = -ENOMEM;
			goto fail_imm_cmd_construct;
		}
		ipa3_init_imm_cmd_desc(&desc[num_cmd], cmd_pyld[num_cmd]);
		++num_cmd;
	}

	remaining_num_cmd = num_cmd;
	desc_to_send = desc;

	/*
	 * Avoid sending longs chain that may surpass number of TLVs available
	 * for the system pipe.
	 */
	while (remaining_num_cmd > 0) {
		num_cmd_to_send =
			remaining_num_cmd > IPA_FLT_MAX_IMM_CMD_CHAIN_LENGTH ?
			IPA_FLT_MAX_IMM_CMD_CHAIN_LENGTH : remaining_num_cmd;
		remaining_num_cmd -= num_cmd_to_send;

		if (ipa3_send_cmd(num_cmd_to_send, desc_to_send)) {
			IPAERR("fail to send immediate command batch\n");
			rc = -EFAULT;
			goto fail_imm_cmd_construct;
		}
		desc_to_send += num_cmd_to_send;
	}

	IPADBG_LOW("Hashable HEAD\n");
	IPA_DUMP_BUFF(alloc_params.hash_hdr.base,
		alloc_params.hash_hdr.phys_base, alloc_params.hash_hdr.size);

	IPADBG_LOW("Non-Hashable HEAD\n");
	IPA_DUMP_BUFF(alloc_params.nhash_hdr.base,
		alloc_params.nhash_hdr.phys_base, alloc_params.nhash_hdr.size);

	if (alloc_params.hash_bdy.size) {
		IPADBG_LOW("Hashable BODY\n");
		IPA_DUMP_BUFF(alloc_params.hash_bdy.base,
			alloc_params.hash_bdy.phys_base,
			alloc_params.hash_bdy.size);
	}

	if (alloc_params.nhash_bdy.size) {
		IPADBG_LOW("Non-Hashable BODY\n");
		IPA_DUMP_BUFF(alloc_params.nhash_bdy.base,
			alloc_params.nhash_bdy.phys_base,
			alloc_params.nhash_bdy.size);
	}

	__ipa_reap_sys_flt_tbls(ip, IPA_RULE_HASHABLE);
	__ipa_reap_sys_flt_tbls(ip, IPA_RULE_NON_HASHABLE);

fail_imm_cmd_construct:
	for (i = 0 ; i < num_cmd ; i++)
		ipahal_destroy_imm_cmd(cmd_pyld[i]);
fail_reg_write_construct:
	kfree(desc);
	kfree(cmd_pyld);
fail_size_valid:
	if (alloc_params.hash_hdr.size)
		ipahal_free_dma_mem(&alloc_params.hash_hdr);
	ipahal_free_dma_mem(&alloc_params.nhash_hdr);
	if (alloc_params.hash_bdy.size)
		ipahal_free_dma_mem(&alloc_params.hash_bdy);
	if (alloc_params.nhash_bdy.size)
		ipahal_free_dma_mem(&alloc_params.nhash_bdy);
prep_failed:
	return rc;
}

static void __ipa_promote_flt_rule_type_for_eth(enum ipa_client_type client,
						struct ipa_flt_rule_i *rule)
{
	/*
	 * IPA_FLT_RULE_TYPE_MAX is the sentinel meaning "not yet decided".
	 * Any non-MAX value means the caller already decided — leave
	 * it untouched.
	 */
	WARN_ONCE(rule->rule_type == IPA_FLT_RULE_TYPE_IP &&
		  ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0 &&
		  ipa3_get_ep_traffic_mode(client) == IPA_NON_DMA_ETHERNET,
		  "rule_type zero-initialized; ETH_IP promotion silently skipped");
	if (rule->rule_type != IPA_FLT_RULE_TYPE_MAX)
		return;

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0 &&
	    ipa3_get_ep_traffic_mode(client) == IPA_NON_DMA_ETHERNET)
		rule->rule_type = IPA_FLT_RULE_TYPE_ETH_IP;
	else
		rule->rule_type = IPA_FLT_RULE_TYPE_IP;
}

/*
 * On IPAv7.0+, filtering uses cnt_idx_v2 as a full replacement for cnt_idx;
 * routing instead extends cnt_idx with cnt_idx2 as its high byte.
 */
static u16 flt_eff_cnt_idx(const struct ipa_flt_rule_i *rule)
{
	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v7_0 && rule->cnt_idx_v2)
		return rule->cnt_idx_v2;
	return rule->cnt_idx;
}

static int __ipa_validate_flt_rule(const struct ipa_flt_rule_i *rule,
		struct ipa3_rt_tbl **rt_tbl, enum ipa_ip_type ip)
{
	int index;
#ifdef CONFIG_IPA_IPSEC
	struct ipa3_rt_tbl *encap_rt_tbl = NULL;
#endif

	if (ipa3_ctx->ipa_tiering_value & IPA_TIERING_DISABLE_NAT) {
		if (rule->action == IPA_PASS_TO_SRC_NAT || rule->action == IPA_PASS_TO_DST_NAT) {
			IPADBG("rules with NAT action are disabled by IPA Tiering\n");
			goto error;
		}
	}

	if (rule->action != IPA_PASS_TO_EXCEPTION) {
		if (!rule->eq_attrib_type) {
			if (!rule->rt_tbl_hdl) {
				IPAERR_RL("invalid RT tbl\n");
				goto error;
			}

			*rt_tbl = ipa3_id_find(rule->rt_tbl_hdl);
			if (*rt_tbl == NULL) {
				IPAERR_RL("RT tbl not found\n");
				goto error;
			}

			if ((*rt_tbl)->cookie != IPA_RT_TBL_COOKIE) {
				IPAERR_RL("RT table cookie is invalid\n");
				goto error;
			}
		} else {
#ifdef CONFIG_IPA_IPSEC
			/* eq_attrib_type rules are valid, if point to a modem RT table
			   or IPsec encap RT table */
			if (ipa_ipsec_initialized()) {
				encap_rt_tbl = ipa3_id_find(ipa3_ctx->ipsec->encap_rt[ip]);
				IPADBG_LOW("Encap RT tbl. idx = %d\n",
					encap_rt_tbl ? encap_rt_tbl->idx : -1);
			}
			if (encap_rt_tbl && rule->rt_tbl_idx == encap_rt_tbl->idx)
				*rt_tbl = encap_rt_tbl;
			else if (rule->rt_tbl_idx > ((ip == IPA_IP_v4) ?
#else
			if (rule->rt_tbl_idx > ((ip == IPA_IP_v4) ?
#endif
				IPA_MEM_PART(v4_modem_rt_index_hi) :
				IPA_MEM_PART(v6_modem_rt_index_hi))) {
				if (rule->rt_tbl_hdl) {
					if (rule->rt_tbl_idx > ((ip == IPA_IP_v4) ?
						IPA_MEM_PART(v4_apps_rt_index_hi) :
						IPA_MEM_PART(v6_apps_rt_index_hi))) {
							IPAERR_RL("invalid RT tbl. idx = %d\n",
								rule->rt_tbl_idx);
							goto error;
					}
				} else {
					IPAERR_RL("invalid RT tbl. idx = %d\n", rule->rt_tbl_idx);
					goto error;
				}
			}
		}
	} else {
		if (rule->rt_tbl_idx > 0) {
			IPAERR_RL("invalid RT tbl\n");
			goto error;
		}
	}

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_0) {
		if (rule->pdn_idx) {
			if (rule->action == IPA_PASS_TO_EXCEPTION ||
				rule->action == IPA_PASS_TO_ROUTING) {
				IPAERR_RL(
					"PDN index should be 0 when action is not pass to NAT\n");
				goto error;
			} else {
				if (rule->pdn_idx >= ipa3_get_max_pdn()) {
					IPAERR_RL("PDN index %d is too large\n",
						rule->pdn_idx);
					goto error;
				}
			}
		}
	}
	/* Dst mac based rule have fixed rule id as 1 so ignore if passed by ipacm */
	if (rule->rule_id) {
		if (((rule->rule_id < ipa3_ctx->filter_start_id) &&
		     (rule->rule_id != 1)) ||
		    (rule->rule_id >= ((IPA_Q6_FLT_START_ID) << 1) - 1)) {
			IPAERR_RL("invalid rule_id provided 0x%x\n"
				  "rule_id with bit 0x%x are auto generated\n",
				  rule->rule_id, ipa3_ctx->filter_start_id);
			goto error;
		}
	}

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v4_5) {
		u16 eff = flt_eff_cnt_idx(rule);
		u16 max_cnt = ipa3_get_max_flt_rt_rule_cnt_index();

		if (rule->enable_stats && eff) {
			if (!ipahal_is_rule_cnt_id_valid(eff, max_cnt)) {
				IPAERR_RL(
					"invalid cnt_idx %u out of range\n",
					eff);
				goto error;
			}
			/*
			 * used_hw[] only tracks the auto-alloc pool
			 * (<= IPA_FLT_RT_HW_COUNTER); explicit v7 indices
			 * above it are caller-managed, so skip the pool
			 * check to avoid an OOB access.
			 */
			if (eff <= IPA_FLT_RT_HW_COUNTER) {
				index = eff - 1;
				if (!ipa3_ctx->flt_rt_counters.used_hw[index]) {
					IPAERR_RL(
						"invalid cnt_idx %u not alloc by driver\n",
						eff);
					goto error;
				}
			}
		}
	} else {
		if (rule->enable_stats) {
			IPAERR_RL(
				"enable_stats won't support on ipa_hw_type %d\n",
				ipa3_ctx->ipa_hw_type);
			goto error;
		}
	}
	return 0;

error:
	return -EPERM;
}

static int __ipa_create_flt_entry(struct ipa3_flt_entry **entry,
		const struct ipa_flt_rule_i *rule, struct ipa3_rt_tbl *rt_tbl,
		struct ipa3_flt_tbl *tbl, bool user, enum flt_rule_category rule_category,
		enum rule_sub_category rule_sub_category)
{
	int id;
	enum ipa_client_type client = IPA_CLIENT_MAX;
	u32 tbl_idx;

	*entry = kmem_cache_zalloc(ipa3_ctx->flt_rule_cache, GFP_KERNEL);
	if (!*entry)
		goto error;
	INIT_LIST_HEAD(&((*entry)->link));
	(*entry)->rule = *rule;
	(*entry)->cookie = IPA_FLT_COOKIE;
	(*entry)->rt_tbl = rt_tbl;
	(*entry)->tbl = tbl;

	tbl_idx = (u32)(tbl - &ipa3_ctx->flt_tbl[0][0]) / IPA_IP_MAX;

	if (tbl_idx < ipa3_ctx->ipa_num_pipes && ipa_is_ep_support_flt(tbl_idx))
		client = ipa3_ctx->ep[tbl_idx].client;

	/* Promote rule type for Ethernet clients */
	if (client < IPA_CLIENT_MAX)
		__ipa_promote_flt_rule_type_for_eth(client, &(*entry)->rule);

	if ((*entry)->rule.rule_id) {
		id = (*entry)->rule.rule_id;
	} else {
		id = ipa3_alloc_rule_id(tbl->rule_ids);
		if (id < 0) {
			IPAERR_RL("failed to allocate rule id\n");
			WARN_ON_RATELIMIT_IPA(1);
			goto rule_id_fail;
		}
	}
	(*entry)->rule_id = id;
	(*entry)->ipacm_installed = user;
	(*entry)->cat = rule_category;
	(*entry)->sub_cat = rule_sub_category;
	if ((*entry)->rule.enable_stats)
		(*entry)->cnt_idx = flt_eff_cnt_idx(&(*entry)->rule);
	else
		(*entry)->cnt_idx = 0;
	return 0;

rule_id_fail:
	kmem_cache_free(ipa3_ctx->flt_rule_cache, *entry);
error:
	return -EPERM;
}

static int __ipa_finish_flt_rule_add(struct ipa3_flt_tbl *tbl,
		struct ipa3_flt_entry *entry, u32 *rule_hdl)
{
	int id;

	if (tbl->rule_cnt < IPA_RULE_CNT_MAX)
		tbl->rule_cnt++;
	else
		return -EINVAL;

	if (entry->rt_tbl)
		entry->rt_tbl->ref_cnt++;
	id = ipa3_id_alloc(entry);
	if (id < 0) {
		IPAERR_RL("failed to add to tree\n");
		WARN_ON_RATELIMIT_IPA(1);
		goto ipa_insert_failed;
	}
	*rule_hdl = id;
	entry->id = id;
	IPADBG_LOW("add flt rule rule_cnt=%d\n", tbl->rule_cnt);

	return 0;
ipa_insert_failed:
	if (entry->rt_tbl)
		entry->rt_tbl->ref_cnt--;
	tbl->rule_cnt--;
	return -EPERM;
}

static int __ipa_add_flt_rule(struct ipa3_flt_tbl *tbl, enum ipa_ip_type ip,
			      const struct ipa_flt_rule_i *rule, u8 add_rear,
			      u32 *rule_hdl, bool user, enum flt_rule_category rule_category,
			      enum rule_sub_category rule_sub_category)
{
	struct ipa3_flt_entry *entry;
	struct ipa3_rt_tbl *rt_tbl = NULL;

	if (__ipa_validate_flt_rule(rule, &rt_tbl, ip))
		goto error;

	if (__ipa_create_flt_entry(&entry, rule, rt_tbl, tbl, user,
				   rule_category, rule_sub_category))
		goto error;

	/*
	 * Add the rules in the order of rule_category.
	 * The lowest priority rules go at the rear.
	 */
	if (entry->cat)
	{
		IPADBG("add flt rule rule category =%d\n", entry->cat);
		struct ipa3_flt_entry *curr = NULL;
		bool added = false;

		list_for_each_entry(curr, &tbl->head_flt_rule_list, link) {
			if (curr->cat == 0)
			{
				list_add(&entry->link, curr->link.prev);
				added = true;
				break;
			}

			if (entry->cat < curr->cat) {
				/* Add entry before the current one */
				list_add(&entry->link, curr->link.prev);
				added = true;
				break;
			}
			if (entry->cat == curr->cat) {
				if (add_rear)
					continue;

				if (curr->sub_cat == IPA_RULE_SUB_CAT_NONE ||
				    entry->sub_cat < curr->sub_cat) {
					/* Add entry before the current one */
					list_add(&entry->link, curr->link.prev);
					added = true;
					break;
				}
			}
		}

		if (!added) {
			if (tbl->sticky_rear)
				list_add_tail(&entry->link,
					      tbl->head_flt_rule_list.prev);
			else
				list_add_tail(&entry->link,
					      &tbl->head_flt_rule_list);
		}
	} else {
		if (add_rear) {
			if (tbl->sticky_rear)
				list_add_tail(&entry->link,
					      tbl->head_flt_rule_list.prev);
			else
				list_add_tail(&entry->link,
					      &tbl->head_flt_rule_list);
		} else {
			list_add(&entry->link, &tbl->head_flt_rule_list);
		}
	}

	if (__ipa_finish_flt_rule_add(tbl, entry, rule_hdl))
		goto ipa_insert_failed;

	return 0;
ipa_insert_failed:
	list_del(&entry->link);
	/* if rule id was allocated from idr, remove it */
	if ((entry->rule_id < ipa3_ctx->filter_start_id) &&
		(entry->rule_id >= ipahal_get_low_rule_id()))
		idr_remove(entry->tbl->rule_ids, entry->rule_id);
	kmem_cache_free(ipa3_ctx->flt_rule_cache, entry);

error:
	return -EPERM;
}

static int __ipa_add_flt_rule_after(struct ipa3_flt_tbl *tbl,
				const struct ipa_flt_rule_i *rule,
				u32 *rule_hdl,
				enum ipa_ip_type ip,
				struct ipa3_flt_entry **add_after_entry)
{
	struct ipa3_flt_entry *entry;
	struct ipa3_rt_tbl *rt_tbl = NULL;

	if (!*add_after_entry)
		goto error;

	if (rule == NULL || rule_hdl == NULL) {
		IPAERR_RL("bad parms rule=%pK rule_hdl=%pK\n", rule,
				rule_hdl);
		goto error;
	}

	if (__ipa_validate_flt_rule(rule, &rt_tbl, ip))
		goto error;

	if (__ipa_create_flt_entry(&entry, rule, rt_tbl, tbl, true, 0, 0))
		goto error;

	list_add(&entry->link, &((*add_after_entry)->link));

	if (__ipa_finish_flt_rule_add(tbl, entry, rule_hdl))
		goto ipa_insert_failed;

	/*
	 * prepare for next insertion
	 */
	*add_after_entry = entry;

	return 0;

ipa_insert_failed:
	list_del(&entry->link);
	/* if rule id was allocated from idr, remove it */
	if ((entry->rule_id < ipa3_ctx->filter_start_id) &&
		(entry->rule_id >= ipahal_get_low_rule_id()))
		idr_remove(entry->tbl->rule_ids, entry->rule_id);
	kmem_cache_free(ipa3_ctx->flt_rule_cache, entry);

error:
	*add_after_entry = NULL;
	return -EPERM;
}

int __ipa_del_flt_rule(u32 rule_hdl)
{
	struct ipa3_flt_entry *entry;
	int id;

	entry = ipa3_id_find(rule_hdl);
	if (entry == NULL) {
		IPAERR_RL("lookup failed\n");
		return -EINVAL;
	}

	if (entry->cookie != IPA_FLT_COOKIE) {
		IPAERR_RL("bad params\n");
		return -EINVAL;
	}
	id = entry->id;

	list_del(&entry->link);
	entry->tbl->rule_cnt--;
	if (entry->rt_tbl && !ipa3_check_idr_if_freed(entry->rt_tbl))
		entry->rt_tbl->ref_cnt--;
	IPADBG("del flt rule rule_cnt=%d rule_id=%d\n",
		entry->tbl->rule_cnt, entry->rule_id);
	entry->cookie = 0;
	/* if rule id was allocated from idr, remove it */
	if ((entry->rule_id < ipa3_ctx->filter_start_id) &&
		(entry->rule_id >= ipahal_get_low_rule_id()))
		idr_remove(entry->tbl->rule_ids, entry->rule_id);

	kmem_cache_free(ipa3_ctx->flt_rule_cache, entry);

	/* remove the handle from the database */
	ipa3_id_remove(id);

	return 0;
}

static int __ipa_mdfy_flt_rule(struct ipa_flt_rule_mdfy_i *frule,
		enum ipa_ip_type ip)
{
	struct ipa3_flt_entry *entry;
	struct ipa3_rt_tbl *rt_tbl = NULL;

	entry = ipa3_id_find(frule->rule_hdl);
	if (entry == NULL) {
		IPAERR_RL("lookup failed\n");
		goto error;
	}

	if (entry->cookie != IPA_FLT_COOKIE) {
		IPAERR_RL("bad params\n");
		goto error;
	}

	if (__ipa_validate_flt_rule(&frule->rule, &rt_tbl, ip))
		goto error;

	if (entry->rt_tbl)
		entry->rt_tbl->ref_cnt--;

	entry->rule = frule->rule;
	entry->rt_tbl = rt_tbl;
	if (entry->rt_tbl)
		entry->rt_tbl->ref_cnt++;
	entry->hw_len = 0;
	entry->prio = 0;
	if (frule->rule.enable_stats)
		entry->cnt_idx = flt_eff_cnt_idx(&frule->rule);
	else
		entry->cnt_idx = 0;

	return 0;

error:
	return -EPERM;
}

static int __ipa_add_flt_get_ep_idx(enum ipa_client_type ep, int *ipa_ep_idx)
{
	*ipa_ep_idx = ipa_get_ep_mapping(ep);
	if (*ipa_ep_idx < 0 || *ipa_ep_idx >= ipa3_get_max_num_pipes()) {
		IPAERR_RL("ep not valid ep=%d\n", ep);
		return -EINVAL;
	}
	if (ipa3_ctx->ep[*ipa_ep_idx].valid == 0) {
		IPAERR_RL("ep not connected ep_idx=%d\n", *ipa_ep_idx);
		return -EINVAL;
	}

	if (!ipa_is_ep_support_flt(*ipa_ep_idx)) {
		IPAERR_RL("ep do not support filtering ep=%d\n", ep);
		return -EINVAL;
	}

	return 0;
}

static int __ipa_add_ep_flt_rule(enum ipa_ip_type ip, enum ipa_client_type ep,
				 struct ipa_flt_rule_i *rule, u8 add_rear,
				 u32 *rule_hdl, bool user, enum flt_rule_category rule_category,
				 enum rule_sub_category rule_sub_category)
{
	struct ipa3_flt_tbl *tbl;
	int ipa_ep_idx;

	if (rule == NULL || rule_hdl == NULL || ep >= IPA_CLIENT_MAX) {
		IPAERR_RL("bad parms rule=%pK rule_hdl=%pK ep=%d\n", rule,
				rule_hdl, ep);
		return -EINVAL;
	}

	if (__ipa_add_flt_get_ep_idx(ep, &ipa_ep_idx))
		return -EINVAL;

	if (ipa_ep_idx >= ipa3_get_max_num_pipes()) {
		IPAERR_RL("invalid ipa_ep_idx=%d\n", ipa_ep_idx);
		return -EINVAL;
	}

	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][ip];
	IPADBG_LOW("add ep flt rule ip=%d ep=%d\n", ip, ep);

	return __ipa_add_flt_rule(tbl, ip, rule, add_rear, rule_hdl, user,
				  rule_category, rule_sub_category);
}

int ipa_flt_get_nxt_rnd_idx(u32 tbl_id)
{
	int tbl_idx;

	if (tbl_id < IPA_CLIENT_MAX)
		return ipa_get_ep_mapping(tbl_id);

	tbl_idx = tbl_id - IPA_CLIENT_MAX + IPA6_NXT_FLT_TBL_START;
	if (tbl_idx > IPA6_NXT_FLT_TBL_END) {
		IPAERR_RL("bad param tbl_id=%d\n", tbl_id);
		return -EINVAL;
	}

	return tbl_idx;
}

static int __ipa_add_nxt_rnd_flt_rule(enum ipa_ip_type ip, u32 tbl_id,
				 const struct ipa_flt_rule_i *rule, u8 add_rear,
				 u32 *rule_hdl, bool user)
{
	struct ipa3_flt_tbl *tbl;
	int tbl_idx;

	if (rule == NULL || rule_hdl == NULL || tbl_id < IPA_CLIENT_MAX) {
		IPAERR_RL("bad parms rule=%pK rule_hdl=%pK tbl_id=%d\n", rule, rule_hdl, tbl_id);
		return -EINVAL;
	}

	tbl_idx = ipa_flt_get_nxt_rnd_idx(tbl_id);
	if (tbl_idx <= 0)
		return -EINVAL;


	tbl = &ipa3_ctx->flt_tbl[tbl_idx][ip];
	IPADBG_LOW("add next round flt rule ip=%d ep=%d\n", ip, tbl_id);

	return __ipa_add_flt_rule(tbl, ip, rule, add_rear, rule_hdl, user, 0, 0);
}

static void __ipa_convert_flt_rule_in(struct ipa_flt_rule rule_in,
	struct ipa_flt_rule_i *rule_out)
{
	if (unlikely(sizeof(struct ipa_flt_rule) >
			sizeof(struct ipa_flt_rule_i))) {
		IPAERR_RL("invalid size in:%lu size out:%lu\n",
			sizeof(struct ipa_flt_rule_i),
			sizeof(struct ipa_flt_rule));
		return;
	}
	memset(rule_out, 0, sizeof(struct ipa_flt_rule_i));
	memcpy(rule_out, &rule_in, sizeof(struct ipa_flt_rule));
}

static void __ipa_convert_flt_rule_out(struct ipa_flt_rule_i rule_in,
	struct ipa_flt_rule *rule_out)
{
	if (unlikely(sizeof(struct ipa_flt_rule) >
			sizeof(struct ipa_flt_rule_i))) {
		IPAERR_RL("invalid size in:%lu size out:%lu\n",
			sizeof(struct ipa_flt_rule_i),
			sizeof(struct ipa_flt_rule));
		return;
	}
	memset(rule_out, 0, sizeof(struct ipa_flt_rule));
	memcpy(rule_out, &rule_in, sizeof(struct ipa_flt_rule));
}

static void __ipa_convert_flt_mdfy_in(struct ipa_flt_rule_mdfy rule_in,
	struct ipa_flt_rule_mdfy_i *rule_out)
{
	if (unlikely(sizeof(struct ipa_flt_rule_mdfy) >
			sizeof(struct ipa_flt_rule_mdfy_i))) {
		IPAERR_RL("invalid size in:%lu size out:%lu\n",
			sizeof(struct ipa_flt_rule_mdfy),
			sizeof(struct ipa_flt_rule_mdfy_i));
		return;
	}
	memset(rule_out, 0, sizeof(struct ipa_flt_rule_mdfy_i));
	memcpy(&rule_out->rule, &rule_in.rule,
		sizeof(struct ipa_flt_rule));
	rule_out->rule_hdl = rule_in.rule_hdl;
	rule_out->status = rule_in.status;
}

static void __ipa_convert_flt_mdfy_out(struct ipa_flt_rule_mdfy_i rule_in,
	struct ipa_flt_rule_mdfy *rule_out)
{
	if (unlikely(sizeof(struct ipa_flt_rule_mdfy) >
			sizeof(struct ipa_flt_rule_mdfy_i))) {
		IPAERR_RL("invalid size in:%lu size out:%lu\n",
			sizeof(struct ipa_flt_rule_mdfy),
			sizeof(struct ipa_flt_rule_mdfy_i));
		return;
	}
	memset(rule_out, 0, sizeof(struct ipa_flt_rule_mdfy));
	memcpy(&rule_out->rule, &rule_in.rule,
		sizeof(struct ipa_flt_rule));
	rule_out->rule_hdl = rule_in.rule_hdl;
	rule_out->status = rule_in.status;
}

/**
 * ipa3_add_flt_rule() - Add the specified filtering rules to SW and optionally
 * commit to IPA HW
 * @rules:	[inout] set of filtering rules to add
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_add_flt_rule(struct ipa_ioc_add_flt_rule *rules)
{
	return ipa3_add_flt_rule_usr(rules, false);
}

/**
 * ipa3_add_flt_rule_v2() - Add the specified filtering rules to
 * SW and optionally commit to IPA HW
 * @rules:	[inout] set of filtering rules to add
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_add_flt_rule_v2(struct ipa_ioc_add_flt_rule_v2 *rules)
{
	return ipa3_add_flt_rule_usr_v2(rules, false);
}


/**
 * ipa3_add_flt_rule_usr() - Add the specified filtering rules to
 * SW and optionally commit to IPA HW
 * @rules:	[inout] set of filtering rules to add
 * @user_only:	[in] indicate rules installed by userspace
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_add_flt_rule_usr(struct ipa_ioc_add_flt_rule *rules, bool user_only)
{
	int i;
	int result;
	struct ipa_flt_rule_i rule;

	if (rules == NULL || rules->num_rules == 0 ||
			rules->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);
	for (i = 0; i < rules->num_rules; i++) {
		if (!rules->global) {
			/* if hashing not supported, all table entry
			 * are non-hash tables
			 */
			if (ipa3_ctx->ipa_fltrt_not_hashable)
				rules->rules[i].rule.hashable = false;
			__ipa_convert_flt_rule_in(
				rules->rules[i].rule, &rule);
			/*
			 * ipa_flt_rule (v1) has no rule_type field; the
			 * convert zeroes it to IPA_FLT_RULE_TYPE_IP (==0).
			 * Set MAX so __ipa_promote_flt_rule_type_for_eth
			 * decides the concrete type based on endpoint.
			 */
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			result = __ipa_add_ep_flt_rule(rules->ip,
					rules->ep,
					&rule,
					rules->rules[i].at_rear,
					&rules->rules[i].flt_rule_hdl,
					user_only,
					rules->rules[i].flt_rule_category,
					rules->rules[i].rule_sub_category);
			__ipa_convert_flt_rule_out(rule,
				&rules->rules[i].rule);
		} else
			result = -1;
		if (result) {
			IPAERR_RL("failed to add flt rule %d\n", i);
			rules->rules[i].status = IPA_FLT_STATUS_OF_ADD_FAILED;
		} else {
			rules->rules[i].status = 0;
		}
	}

	if (rules->global) {
		IPAERR_RL("no support for global filter rules\n");
		result = -EPERM;
		goto bail;
	}

	if (rules->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(rules->ip)) {
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_add_flt_rule_usr_v2() - Add the specified filtering
 * rules to SW and optionally commit to IPA HW
 * @rules:	[inout] set of filtering rules to add
 * @user_only:	[in] indicate rules installed by userspace
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_add_flt_rule_usr_v2(struct ipa_ioc_add_flt_rule_v2
	*rules, bool user_only)
{
	int i;
	int result;
	struct ipa_flt_rule_add_v2 *rule_entry;

	/*
	 * ipa_flt_rule_v2 is cast directly to ipa_flt_rule_i (below and in
	 * the modify path); enforce that cnt_idx_v2 stays at the same
	 * offset/width in both so the wide index survives the cast.
	 */
	BUILD_BUG_ON(offsetof(struct ipa_flt_rule_i, cnt_idx_v2) !=
		offsetof(struct ipa_flt_rule_v2, cnt_idx_v2));
	BUILD_BUG_ON(sizeof(((struct ipa_flt_rule_i *)0)->cnt_idx_v2) !=
		sizeof(((struct ipa_flt_rule_v2 *)0)->cnt_idx_v2));

	if (rules == NULL || rules->num_rules == 0 ||
			rules->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);
	for (i = 0; i < rules->num_rules; i++) {
		if (i >= rules->num_rules || rules->flt_rule_size == 0)
		{
		 	IPAERR_RL("Invalid rule index or size\n");
			break;
		}

		rule_entry = (struct ipa_flt_rule_add_v2 *)
			((uint8_t *)(uintptr_t)rules->rules +
			 i * rules->flt_rule_size);

		if (!rules->global) {
			/* if hashing not supported, all table entry
			 * are non-hash tables
			 */
			if (ipa3_ctx->ipa_fltrt_not_hashable)
				rule_entry->rule.hashable = false;
			if (rules->ep < IPA_CLIENT_MAX) {
				result = __ipa_add_ep_flt_rule(rules->ip,
						rules->ep,
						(struct ipa_flt_rule_i *)
						&rule_entry->rule,
						rule_entry->at_rear,
						&rule_entry->flt_rule_hdl,
						user_only,
						rule_entry->flt_rule_category,
						rule_entry->rule_sub_category);
			} else {
				result = __ipa_add_nxt_rnd_flt_rule(rules->ip,
						rules->ep,
						(struct ipa_flt_rule_i *)
						&rule_entry->rule,
						rule_entry->at_rear,
						&rule_entry->flt_rule_hdl,
						user_only);
			}
		} else
			result = -1;

		if (result) {
			IPAERR_RL("failed to add flt rule %d\n", i);
			rule_entry->status = IPA_FLT_STATUS_OF_ADD_FAILED;
		} else {
			rule_entry->status = 0;
		}
	}

	if (rules->global) {
		IPAERR_RL("no support for global filter rules\n");
		result = -EPERM;
		goto bail;
	}

	if (rules->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(rules->ip)) {
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_add_flt_rule_after() - Add the specified filtering rules to SW after
 *  the rule which its handle is given and optionally commit to IPA HW
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_add_flt_rule_after(struct ipa_ioc_add_flt_rule_after *rules)
{
	int i;
	int result;
	struct ipa3_flt_tbl *tbl;
	int ipa_ep_idx;
	struct ipa3_flt_entry *entry;
	struct ipa_flt_rule_i rule;

	if (rules == NULL || rules->num_rules == 0 ||
			rules->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	if (rules->ep >= IPA_CLIENT_MAX) {
		IPAERR_RL("bad parms ep=%d\n", rules->ep);
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);

	if (__ipa_add_flt_get_ep_idx(rules->ep, &ipa_ep_idx)) {
		result = -EINVAL;
		goto bail;
	}

	if (ipa_ep_idx >= ipa3_get_max_num_pipes() || ipa_ep_idx < 0) {
		IPAERR_RL("invalid ipa_ep_idx=%u\n", ipa_ep_idx);
		result = -EINVAL;
		goto bail;
	}

	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][rules->ip];

	entry = ipa3_id_find(rules->add_after_hdl);
	if (entry == NULL) {
		IPAERR_RL("lookup failed\n");
		result = -EINVAL;
		goto bail;
	}

	if (entry->cookie != IPA_FLT_COOKIE) {
		IPAERR_RL("Invalid cookie value =  %u flt hdl id = %d\n",
			entry->cookie, rules->add_after_hdl);
		result = -EINVAL;
		goto bail;
	}

	if (entry->tbl != tbl) {
		IPAERR_RL("given entry does not match the table\n");
		result = -EINVAL;
		goto bail;
	}

	if (tbl->sticky_rear)
		if (&entry->link == tbl->head_flt_rule_list.prev) {
			IPAERR_RL("cannot add rule at end of a sticky table");
			result = -EINVAL;
			goto bail;
		}

	IPADBG("add ep flt rule ip=%d ep=%d after hdl %d\n",
			rules->ip, rules->ep, rules->add_after_hdl);

	/*
	 * we add all rules one after the other, if one insertion fails, it cuts
	 * the chain (all following will receive fail status) following calls to
	 * __ipa_add_flt_rule_after will fail (entry == NULL)
	 */

	for (i = 0; i < rules->num_rules; i++) {
		/* if hashing not supported, all tables are non-hash tables*/
		if (ipa3_ctx->ipa_fltrt_not_hashable)
			rules->rules[i].rule.hashable = false;

		__ipa_convert_flt_rule_in(
				rules->rules[i].rule, &rule);
		/*
		 * ipa_flt_rule (v1) has no rule_type field; the
		 * convert zeroes it to IPA_FLT_RULE_TYPE_IP (==0).
		 * Set MAX so __ipa_promote_flt_rule_type_for_eth
		 * decides the concrete type based on endpoint.
		 */
		rule.rule_type = IPA_FLT_RULE_TYPE_MAX;

		result = __ipa_add_flt_rule_after(tbl,
				&rule,
				&rules->rules[i].flt_rule_hdl,
				rules->ip,
				&entry);

		__ipa_convert_flt_rule_out(rule,
				&rules->rules[i].rule);

		if (result) {
			IPAERR_RL("failed to add flt rule %d\n", i);
			rules->rules[i].status = IPA_FLT_STATUS_OF_ADD_FAILED;
		} else {
			rules->rules[i].status = 0;
		}
	}

	if (rules->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(rules->ip)) {
			IPAERR("failed to commit flt rules\n");
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_add_flt_rule_after_v2() - Add the specified filtering
 *  rules to SW after the rule which its handle is given and
 *  optionally commit to IPA HW
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_add_flt_rule_after_v2(struct ipa_ioc_add_flt_rule_after_v2
	*rules)
{
	int i;
	int result;
	struct ipa3_flt_tbl *tbl;
	int ipa_ep_idx;
	struct ipa3_flt_entry *entry;

	if (rules == NULL || rules->num_rules == 0 ||
			rules->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	if (rules->ep >= IPA_CLIENT_MAX) {
		IPAERR_RL("bad parms ep=%d\n", rules->ep);
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);

	if (__ipa_add_flt_get_ep_idx(rules->ep, &ipa_ep_idx)) {
		result = -EINVAL;
		goto bail;
	}

	if (ipa_ep_idx >= ipa3_get_max_num_pipes() ||
		ipa_ep_idx < 0) {
		IPAERR_RL("invalid ipa_ep_idx=%u\n", ipa_ep_idx);
		result = -EINVAL;
		goto bail;
	}

	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][rules->ip];

	entry = ipa3_id_find(rules->add_after_hdl);
	if (entry == NULL) {
		IPAERR_RL("lookup failed\n");
		result = -EINVAL;
		goto bail;
	}

	if (entry->cookie != IPA_FLT_COOKIE) {
		IPAERR_RL("Invalid cookie value =  %u flt hdl id = %d\n",
			entry->cookie, rules->add_after_hdl);
		result = -EINVAL;
		goto bail;
	}

	if (entry->tbl != tbl) {
		IPAERR_RL("given entry does not match the table\n");
		result = -EINVAL;
		goto bail;
	}

	if (tbl->sticky_rear)
		if (&entry->link == tbl->head_flt_rule_list.prev) {
			IPAERR_RL("cannot add rule at end of a sticky table");
			result = -EINVAL;
			goto bail;
		}

	IPADBG("add ep flt rule ip=%d ep=%d after hdl %d\n",
			rules->ip, rules->ep, rules->add_after_hdl);

	/*
	 * we add all rules one after the other, if one insertion fails, it cuts
	 * the chain (all following will receive fail status) following calls to
	 * __ipa_add_flt_rule_after will fail (entry == NULL)
	 */

	for (i = 0; i < rules->num_rules; i++) {
		/* if hashing not supported, all tables are non-hash tables*/
		if (ipa3_ctx->ipa_fltrt_not_hashable)
			((struct ipa_flt_rule_add_i *)
			rules->rules)[i].rule.hashable = false;

		result = __ipa_add_flt_rule_after(tbl,
				&(((struct ipa_flt_rule_add_i *)
				rules->rules)[i].rule),
				&(((struct ipa_flt_rule_add_i *)
				rules->rules)[i].flt_rule_hdl),
				rules->ip,
				&entry);
		if (result) {
			IPAERR_RL("failed to add flt rule %d\n", i);
			((struct ipa_flt_rule_add_i *)
			rules->rules)[i].status = IPA_FLT_STATUS_OF_ADD_FAILED;
		} else {
			((struct ipa_flt_rule_add_i *)
			rules->rules)[i].status = 0;
		}
	}

	if (rules->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(rules->ip)) {
			IPAERR("failed to commit flt rules\n");
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_del_flt_rule() - Remove the specified filtering rules from SW and
 * optionally commit to IPA HW
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_del_flt_rule(struct ipa_ioc_del_flt_rule *hdls)
{
	int i;
	int result;

	if (hdls == NULL || hdls->num_hdls == 0 || hdls->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad param\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);
	for (i = 0; i < hdls->num_hdls; i++) {
		if (__ipa_del_flt_rule(hdls->hdl[i].hdl)) {
			IPAERR_RL("failed to del flt rule %i\n", i);
			hdls->hdl[i].status = IPA_FLT_STATUS_OF_DEL_FAILED;
		} else {
			hdls->hdl[i].status = 0;
		}
	}

	if (hdls->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(hdls->ip)) {
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_mdfy_flt_rule() - Modify the specified filtering rules in SW and
 * optionally commit to IPA HW
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_mdfy_flt_rule(struct ipa_ioc_mdfy_flt_rule *hdls)
{
	int i;
	int result;
	struct ipa_flt_rule_mdfy_i rule;

	if (hdls == NULL || hdls->num_rules == 0 || hdls->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);

	for (i = 0; i < hdls->num_rules; i++) {
		/* if hashing not supported, all tables are non-hash tables*/
		if (ipa3_ctx->ipa_fltrt_not_hashable)
			hdls->rules[i].rule.hashable = false;

		__ipa_convert_flt_mdfy_in(hdls->rules[i], &rule);

		result = __ipa_mdfy_flt_rule(&rule, hdls->ip);

		__ipa_convert_flt_mdfy_out(rule, &hdls->rules[i]);

		if (result) {
			IPAERR_RL("failed to mdfy flt rule %d\n", i);
			hdls->rules[i].status = IPA_FLT_STATUS_OF_MDFY_FAILED;
		} else {
			hdls->rules[i].status = 0;
		}
	}

	if (hdls->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(hdls->ip)) {
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_mdfy_flt_rule_v2() - Modify the specified filtering
 * rules in SW and optionally commit to IPA HW
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_mdfy_flt_rule_v2(struct ipa_ioc_mdfy_flt_rule_v2 *hdls)
{
	int i;
	int result;

	if (hdls == NULL || hdls->num_rules == 0 || hdls->ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);
	for (i = 0; i < hdls->num_rules; i++) {
		/* if hashing not supported, all tables are non-hash tables*/
		if (ipa3_ctx->ipa_fltrt_not_hashable)
			((struct ipa_flt_rule_mdfy_i *)
			hdls->rules)[i].rule.hashable = false;
		if (__ipa_mdfy_flt_rule(&(((struct ipa_flt_rule_mdfy_i *)
			hdls->rules)[i]), hdls->ip)) {
			IPAERR_RL("failed to mdfy flt rule %i\n", i);
			((struct ipa_flt_rule_mdfy_i *)
			hdls->rules)[i].status = IPA_FLT_STATUS_OF_MDFY_FAILED;
		} else {
			((struct ipa_flt_rule_mdfy_i *)
			hdls->rules)[i].status = 0;
		}
	}

	if (hdls->commit)
		if (ipa3_ctx->ctrl->ipa3_commit_flt(hdls->ip)) {
			result = -EPERM;
			goto bail;
		}
	result = 0;
bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_save_flt_snapshot() - saves a snapshot of the current filtering rules.
 * @ip: IP address family type (IPv4 or IPv6).
 *
 * This function is used for debugging purposes. It iterates through all
 * filtering tables for a given IP type and saves the current state of
 * filtering rules into a snapshot buffer.
 */
static void ipa3_save_flt_snapshot(enum ipa_ip_type ip)
{
	struct ipa_debug_ctx *dbg ;
	struct ipa_flt_snapshot *snap;
	struct ipa3_flt_tbl *tbl;
	struct ipa3_flt_entry *entry;
	struct ipa_ep_flt_data *data;
	struct ipa3_flt_entry *new_flt_rules;
	int i;
	u32 flt_idx;
	u32 num_rules;

	dbg = ipa3_ctx->debug_log;
	if (!dbg)
		return;

	if(ip == IPA_IP_v4)
		flt_idx = dbg->curr_v4_flt_idx;
	else
		flt_idx = dbg->curr_v6_flt_idx;

	snap = &dbg->flt_snaps[flt_idx];

	snap->timestamp[ip] = sched_clock();

	for (i = 0; i < IPA_MAX_FLT_TBLS; i++) {
		if (ipa_is_ep_support_flt(i)) {
			tbl = &ipa3_ctx->flt_tbl[i][ip];
			data = &snap->ep_flt_data[ip][i];

			num_rules = tbl->rule_cnt;
			if (!num_rules)
				continue;

			new_flt_rules = kvzalloc(num_rules * sizeof(struct ipa3_flt_entry), GFP_KERNEL);
			if (!new_flt_rules)
				continue;

			if(data->rules)
				kvfree(data->rules);

			data->rules = new_flt_rules;
			data->count = 0;

			list_for_each_entry(entry, &tbl->head_flt_rule_list, link) {
				if (data->count >= num_rules) break;
				if (entry->cookie != IPA_FLT_COOKIE) continue;

				data->rules[data->count] = *entry;

				data->count++;
			}
			IPADBG_LOW("ipa3_save_flt_snapshot: %d rules in table %d\n", data->count, i);

		}
	}

	flt_idx = (flt_idx + 1) % IPA_LOG_MAX_SNAPSHOTS;
	if(ip == IPA_IP_v4)
		dbg->curr_v4_flt_idx = flt_idx;
	else
		dbg->curr_v6_flt_idx = flt_idx;
}

/**
 * ipa3_commit_flt() - Commit the current SW filtering table of specified type
 * to IPA HW
 * @ip:	[in] the family of routing tables
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_commit_flt(enum ipa_ip_type ip)
{
	int result;

	if (ip >= IPA_IP_MAX) {
		IPAERR_RL("bad param\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);

	if (ipa3_ctx->ctrl->ipa3_commit_flt(ip)) {
		result = -EPERM;
		goto bail;
	}
	result = 0;

bail:
	mutex_unlock(&ipa3_ctx->lock);

	return result;
}

/**
 * ipa3_reset_flt() - Reset the current SW filtering table of specified type
 * (does not commit to HW)
 * @ip:	[in] the family of routing tables
 * @user_only:	[in] indicate rules deleted by userspace
 *
 * Returns:	0 on success, negative on failure
 *
 * Note:	Should not be called from atomic context
 */
int ipa3_reset_flt(enum ipa_ip_type ip, bool user_only)
{
	struct ipa3_flt_tbl *tbl;
	struct ipa3_flt_entry *entry;
	struct ipa3_flt_entry *next;
	int i;
	int id;
	int rule_id;

	if (ip >= IPA_IP_MAX) {
		IPAERR_RL("bad parm\n");
		return -EINVAL;
	}

	mutex_lock(&ipa3_ctx->lock);
	for (i = 0; i < IPA_MAX_FLT_TBLS; i++) {
		if (!ipa_is_ep_support_flt(i))
			continue;

		tbl = &ipa3_ctx->flt_tbl[i][ip];
		list_for_each_entry_safe(entry, next, &tbl->head_flt_rule_list,
				link) {
			if (ipa3_id_find(entry->id) == NULL) {
				WARN_ON_RATELIMIT_IPA(1);
				mutex_unlock(&ipa3_ctx->lock);
				return -EFAULT;
			}

			if (!user_only ||
					entry->ipacm_installed) {
				list_del(&entry->link);
				entry->tbl->rule_cnt--;
				if (entry->rt_tbl &&
					(!ipa3_check_idr_if_freed(
						entry->rt_tbl)))
					entry->rt_tbl->ref_cnt--;
				/* if rule id was allocated from idr, remove */
				rule_id = entry->rule_id;
				id = entry->id;
				if ((rule_id < ipa3_ctx->filter_start_id) &&
					(rule_id >= ipahal_get_low_rule_id()))
					idr_remove(entry->tbl->rule_ids,
						rule_id);
				entry->cookie = 0;
				kmem_cache_free(ipa3_ctx->flt_rule_cache,
								entry);

				/* remove the handle from the database */
				ipa3_id_remove(id);
			}
		}
	}

	/* commit the change to IPA-HW */
	if (ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4) ||
		ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6)) {
		IPAERR("fail to commit flt-rule\n");
		WARN_ON_RATELIMIT_IPA(1);
		mutex_unlock(&ipa3_ctx->lock);
		return -EPERM;
	}
	mutex_unlock(&ipa3_ctx->lock);
	return 0;
}

void ipa3_install_dflt_flt_rules(u32 ipa_ep_idx)
{
	struct ipa3_flt_tbl *tbl;
	struct ipa3_ep_context *ep;
	struct ipa_flt_rule_i rule;

	if (ipa_ep_idx >= ipa3_get_max_num_pipes()) {
		IPAERR("invalid ipa_ep_idx=%u\n", ipa_ep_idx);
		ipa_assert();
		return;
	}

	ep = &ipa3_ctx->ep[ipa_ep_idx];

	if (!ipa_is_ep_support_flt(ipa_ep_idx)) {
		IPADBG("cannot add flt rules to non filtering pipe num %d\n",
			ipa_ep_idx);
		return;
	}

	memset(&rule, 0, sizeof(rule));
	/*
	 * memset zeroes rule_type to IPA_FLT_RULE_TYPE_IP (==0), which would
	 * bypass the promote logic under the new MAX sentinel contract.
	 * Set MAX explicitly so __ipa_promote_flt_rule_type_for_eth decides
	 * the concrete type (ETH_IP for Ethernet endpoints, IP otherwise).
	 */
	rule.rule_type = IPA_FLT_RULE_TYPE_MAX;

	mutex_lock(&ipa3_ctx->lock);
	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v4];
	rule.action = IPA_PASS_TO_EXCEPTION;
	__ipa_add_flt_rule(tbl, IPA_IP_v4, &rule, true,
			&ep->dflt_flt4_rule_hdl, false, 0, 0);
	ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4);
	tbl->sticky_rear = true;

	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v6];
	rule.action = IPA_PASS_TO_EXCEPTION;
	__ipa_add_flt_rule(tbl, IPA_IP_v6, &rule, true,
			&ep->dflt_flt6_rule_hdl, false, 0, 0);
	ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6);
	tbl->sticky_rear = true;

	/*
	 * If ipa_sw is already set when this EP comes up, install a CAT_SW
	 * PASS_TO_EXCEPTION catch-all so higher-category rules (LAN2LAN,
	 * PRIVATE_SUBNET, MTU, ...) don't outrank it and bypass the SW
	 * path. Roll back atomically so v4 and v6 never diverge per EP.
	 */
	if (ipa3_ctx->ipa_sw) {
		struct ipa3_init_flt_rule_hdl *n4 = NULL, *n6 = NULL;
		struct ipa_flt_rule_i sw_rule;
		int res4 = 0, res6 = 0;

		if (!ep->sw_routing_flt4_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt4_hdl_list);
		if (!ep->sw_routing_flt6_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt6_hdl_list);

		memset(&sw_rule, 0, sizeof(sw_rule));
		sw_rule.action = IPA_PASS_TO_EXCEPTION;
		sw_rule.hashable = true;
		sw_rule.rule_type = IPA_FLT_RULE_TYPE_MAX;

		n4 = kzalloc(sizeof(*n4), GFP_KERNEL);
		n6 = kzalloc(sizeof(*n6), GFP_KERNEL);
		if (!n4 || !n6) {
			IPAERR("SW-divert alloc failed on ep %u\n", ipa_ep_idx);
			goto sw_divert_rollback;
		}

		res4 = __ipa_add_flt_rule(&ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v4],
				IPA_IP_v4, &sw_rule, false, &n4->hdl, false,
				IPA_FLT_RULE_CAT_SW, 0);
		if (res4) {
			IPAERR("SW-divert v4 add failed on ep %u: %d\n",
				ipa_ep_idx, res4);
			goto sw_divert_rollback;
		}
		res6 = __ipa_add_flt_rule(&ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v6],
				IPA_IP_v6, &sw_rule, false, &n6->hdl, false,
				IPA_FLT_RULE_CAT_SW, 0);
		if (res6) {
			IPAERR("SW-divert v6 add failed on ep %u: %d\n",
				ipa_ep_idx, res6);
			__ipa_del_flt_rule(n4->hdl);
			goto sw_divert_rollback;
		}

		list_add_tail(&n4->link, &ep->sw_routing_flt4_hdl_list);
		list_add_tail(&n6->link, &ep->sw_routing_flt6_hdl_list);

		if (ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4))
			IPAERR("SW-divert v4 commit failed on ep %u\n", ipa_ep_idx);
		if (ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6))
			IPAERR("SW-divert v6 commit failed on ep %u\n", ipa_ep_idx);
		IPADBG("SW-divert installed on new ep %u v4=0x%x v6=0x%x\n",
			ipa_ep_idx, n4->hdl, n6->hdl);
		goto sw_divert_done;

sw_divert_rollback:
		kfree(n4);
		kfree(n6);
sw_divert_done:
		;
	}

	mutex_unlock(&ipa3_ctx->lock);
}

void ipa3_delete_dflt_flt_rules(u32 ipa_ep_idx)
{
	struct ipa3_ep_context *ep;
	struct ipa3_flt_tbl *tbl;
	struct ipa3_init_flt_rule_hdl *node, *tmp;

	if (ipa_ep_idx >= IPA_MAX_FLT_TBLS) {
		IPAERR("invalid filter table index=%u\n", ipa_ep_idx);
		return;
	}

	ep = &ipa3_ctx->ep[ipa_ep_idx];
	mutex_lock(&ipa3_ctx->lock);
	if (ep->dflt_flt4_rule_hdl) {
		tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v4];
		/* Drop any live SW-divert rules on this EP before we tear down
		 * the default filter, so their handles don't outlive the pipe.
		 */
		if (!ep->sw_routing_flt4_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt4_hdl_list);
		list_for_each_entry_safe(node, tmp,
				&ep->sw_routing_flt4_hdl_list, link) {
			if (node->hdl)
				__ipa_del_flt_rule(node->hdl);
			list_del(&node->link);
			kfree(node);
		}
		__ipa_del_flt_rule(ep->dflt_flt4_rule_hdl);
		ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4);
		/* Reset the sticky flag. */
		tbl->sticky_rear = false;
		ep->dflt_flt4_rule_hdl = 0;
	}
	if (ep->dflt_flt6_rule_hdl) {
		tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v6];
		/* Same rationale as v4. */
		if (!ep->sw_routing_flt6_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt6_hdl_list);
		list_for_each_entry_safe(node, tmp,
				&ep->sw_routing_flt6_hdl_list, link) {
			if (node->hdl)
				__ipa_del_flt_rule(node->hdl);
			list_del(&node->link);
			kfree(node);
		}
		__ipa_del_flt_rule(ep->dflt_flt6_rule_hdl);
		ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6);
		/* Reset the sticky flag. */
		tbl->sticky_rear = false;
		ep->dflt_flt6_rule_hdl = 0;
	}
	mutex_unlock(&ipa3_ctx->lock);
}

/**
 * ipa3_init_flt_rule() - Initialize comprehensive default filtering rules
 * @ipa_ep_idx: [in] endpoint index
 * @iptype: [in] IP type (IPv4 or IPv6)
 * @eogre_enabled: [in] whether EoGRE is enabled (skips frag/mcast/bcast rules)
 *
 * Install comprehensive default filtering rules similar to IPACM init_fl_rule including:
 * - Fragment exception rules
 * - Multicast exception rules (IPv4 and IPv6)
 * - Broadcast exception rules (IPv4 only)
 * - Link-scoped unicast rules (IPv6 only - fe80::/10)
 * - Reserved IETF rules (IPv6 only - fec0::/10)
 * - Unique local address rules (IPv6 only - fd00::/8)
 * - TCP control packet rules (SYN/FIN/RST for IPv6)
 *
 * Note: Should not be called from atomic context
 */
void ipa3_init_flt_rule(u32 ipa_ep_idx, enum ipa_ip_type iptype, bool eogre_enabled)
{
	struct ipa3_ep_context *ep = &ipa3_ctx->ep[ipa_ep_idx];
	struct ipa3_flt_tbl *tbl;
	struct ipa_flt_rule_i rule;
	int res = 0;
	int cnt = 0;

	if (ipa_ep_idx >= ipa3_get_max_num_pipes()) {
		IPAERR("invalid ipa_ep_idx=%u\n", ipa_ep_idx);
		return;
	}

	if (iptype >= IPA_IP_MAX) {
		IPAERR("invalid ip type=%d\n", iptype);
		return;
	}

	if (!ipa_is_ep_support_flt(ipa_ep_idx)) {
		IPADBG("cannot add flt rules to non filtering pipe num %d\n",
			ipa_ep_idx);
		return;
	}

	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][iptype];

	mutex_lock(&ipa3_ctx->lock);

	if (iptype == IPA_IP_v4) {
		/* IPv4 Rules */
		INIT_LIST_HEAD(&ep->init_flt4_rule_hdl_list);

		if (!eogre_enabled) {
			struct ipa3_init_flt_rule_hdl *node;

			/* Fragment filtering rule */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = false;
			rule.attrib.attrib_mask = IPA_FLT_FRAGMENT;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv4 fragment rule\n");
				goto bail;
			}
			IPADBG("IPv4 fragment rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt4_rule_hdl_list);
			cnt++;

			/* Set TCP SYN filter */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = false;
			rule.attrib.attrib_mask = IPA_FLT_TCP_SYN | IPA_FLT_PROTOCOL;
			rule.attrib.u.v4.protocol = IPPROTO_TCP;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv4 TCP SYN rule\n");
				goto bail;
			}
			IPADBG("IPv4 TCP SYN installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt4_rule_hdl_list);
			cnt++;

			/* Set ICMP protocol filter */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.close_aggr_irq_mod = true;
			rule.attrib.attrib_mask = IPA_FLT_PROTOCOL;
			rule.attrib.u.v4.protocol = IPPROTO_ICMP;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, IPA_IP_v4, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv4 ICMP protocol rule rule\n");
				goto bail;
			}
			IPADBG("IPv4 ICMP protocol rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt4_rule_hdl_list);
			cnt++;

			/* Multicast filtering rule (224.0.0.0/4) */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
			rule.attrib.u.v4.dst_addr_mask = 0xF0000000;
			rule.attrib.u.v4.dst_addr = 0xE0000000;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv4 multicast rule\n");
				goto bail;
			}
			IPADBG("IPv4 multicast rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt4_rule_hdl_list);
			cnt++;

			/* Broadcast filtering rule (255.255.255.255) */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
			rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;
			rule.attrib.u.v4.dst_addr = 0xFFFFFFFF;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv4 broadcast rule\n");
				goto bail;
			}
			IPADBG("IPv4 broadcast rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt4_rule_hdl_list);
			cnt++;
		}

	} else {
		/* IPv6 Rules */
		INIT_LIST_HEAD(&ep->init_flt6_rule_hdl_list);

		if (!eogre_enabled) {
			struct ipa3_init_flt_rule_hdl *node;

			/* Fragment filtering rule */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = false;
			rule.attrib.attrib_mask = IPA_FLT_FRAGMENT;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 fragment rule\n");
				goto bail;
			}
			IPADBG("IPv6 fragment rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;

			/* Install IPv6 TCP SYN filter rule */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v6];
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.hashable = false;
			/* For IPv6, use equation attributes to match TCP protocol and SYN flag */
			rule.eq_attrib_type = 1;
			rule.eq_attrib.rule_eq_bitmap = 0;
			/* Match next header = TCP (6) at offset 6 */
			rule.eq_attrib.rule_eq_bitmap |= (0x20 << rule.eq_attrib.num_offset_meq_32);
			rule.eq_attrib.offset_meq_32[rule.eq_attrib.num_offset_meq_32].offset = 6;
			rule.eq_attrib.offset_meq_32[rule.eq_attrib.num_offset_meq_32].mask = 0xFF000000;
			rule.eq_attrib.offset_meq_32[rule.eq_attrib.num_offset_meq_32].value = 6 << 24;
			rule.eq_attrib.num_offset_meq_32++;
			/* Match TCP SYN flag at IHL offset 12 */
			rule.eq_attrib.rule_eq_bitmap |= (1 << 8);
			rule.eq_attrib.num_ihl_offset_meq_32 = 1;
			rule.eq_attrib.ihl_offset_meq_32[0].offset = 12;
			rule.eq_attrib.ihl_offset_meq_32[0].value = (1 << 17); /* TCP_SYN_SHIFT = 17 */
			rule.eq_attrib.ihl_offset_meq_32[0].mask = (1 << 17);

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, IPA_IP_v6, &rule, true,
					&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 TCP SYN rule\n");
				goto bail;
			}
			IPADBG("IPv6 TCP SYN installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;

			/* Install IPv6 ICMPv6 filter rule */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][IPA_IP_v6];
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.close_aggr_irq_mod = true;
			rule.attrib.attrib_mask = IPA_FLT_NEXT_HDR;
			rule.attrib.u.v6.next_hdr = IPPROTO_ICMPV6;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, IPA_IP_v6, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 ICMPv6 filter rule\n");
				goto bail;
			}
			IPADBG("IPv6 ICMPv6 filter rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;

			/* Multicast filtering rule (ff00::/8) */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
			rule.attrib.u.v6.dst_addr_mask[0] = 0xFF000000;
			rule.attrib.u.v6.dst_addr_mask[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[3] = 0x00000000;
			rule.attrib.u.v6.dst_addr[0] = 0xFF000000;
			rule.attrib.u.v6.dst_addr[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr[3] = 0x00000000;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 multicast rule\n");
				goto bail;
			}
			IPADBG("IPv6 multicast rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;

			/* Link-scoped unicast filtering rule (fe80::/10) */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
			rule.attrib.u.v6.dst_addr_mask[0] = 0xFFC00000;
			rule.attrib.u.v6.dst_addr_mask[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[3] = 0x00000000;
			rule.attrib.u.v6.dst_addr[0] = 0xFE800000;
			rule.attrib.u.v6.dst_addr[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr[3] = 0x00000000;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 link-scoped rule\n");
				goto bail;
			}
			IPADBG("IPv6 link-scoped rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;

			/* Reserved by IETF filtering rule (fec0::/10) */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
			rule.attrib.u.v6.dst_addr_mask[0] = 0xFFC00000;
			rule.attrib.u.v6.dst_addr_mask[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[3] = 0x00000000;
			rule.attrib.u.v6.dst_addr[0] = 0xFEC00000;
			rule.attrib.u.v6.dst_addr[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr[3] = 0x00000000;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 IETF reserved rule\n");
				goto bail;
			}
			IPADBG("IPv6 IETF reserved rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;

			/* Unique local IPv6 address filtering rule (fd00::/8) */
			memset(&rule, 0, sizeof(rule));
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 1;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
			rule.attrib.u.v6.dst_addr_mask[0] = 0xFF000000;
			rule.attrib.u.v6.dst_addr_mask[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr_mask[3] = 0x00000000;
			rule.attrib.u.v6.dst_addr[0] = 0xFD000000;
			rule.attrib.u.v6.dst_addr[1] = 0x00000000;
			rule.attrib.u.v6.dst_addr[2] = 0x00000000;
			rule.attrib.u.v6.dst_addr[3] = 0x00000000;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) { res = -ENOMEM; goto bail; }
			res = __ipa_add_flt_rule(tbl, iptype, &rule, true,
						&node->hdl, false, IPA_FLT_RULE_CAT_DEFAULT, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 unique local rule\n");
				goto bail;
			}
			IPADBG("IPv6 unique local rule installed, hdl=0x%x\n", node->hdl);
			list_add_tail(&node->link, &ep->init_flt6_rule_hdl_list);
			cnt++;
		}
	}

	/* Commit the rules */
	res = ipa3_ctx->ctrl->ipa3_commit_flt(iptype);
	if (res) {
		IPAERR("failed to commit flt rules\n");
		goto bail;
	}

	if (!eogre_enabled) {
		tbl->sticky_rear = true;
	}

	IPADBG("Successfully installed %d default %s filtering rules for ep %d\n",
		cnt, (iptype == IPA_IP_v4) ? "IPv4" : "IPv6", ipa_ep_idx);

bail:
	mutex_unlock(&ipa3_ctx->lock);
	return;
}

/**
 * ipa3_delete_init_flt_rule() - Delete comprehensive default filtering rules
 * @ipa_ep_idx: [in] endpoint index
 * @iptype: [in] IP type (IPv4 or IPv6)
 *
 * Delete previously installed comprehensive default filtering rules.
 * This function deletes all non-user installed rules from the filtering table.
 *
 * Note: Should not be called from atomic context
 */
void ipa3_delete_init_flt_rule(u32 ipa_ep_idx, enum ipa_ip_type iptype)
{
	struct ipa3_ep_context *ep = &ipa3_ctx->ep[ipa_ep_idx];
	struct ipa3_flt_tbl *tbl;

	if (ipa_ep_idx >= ipa3_get_max_num_pipes()) {
		IPAERR("invalid ipa_ep_idx=%u\n", ipa_ep_idx);
		return;
	}

	if (iptype >= IPA_IP_MAX) {
		IPAERR("invalid iptype=%d\n", iptype);
		return;
	}

	if (!ipa_is_ep_support_flt(ipa_ep_idx)) {
		IPADBG("cannot delete flt rules from non filtering pipe num %d\n",
			ipa_ep_idx);
		return;
	}

	tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][iptype];

	mutex_lock(&ipa3_ctx->lock);

	if (iptype == IPA_IP_v4) {
		/* Delete all IPv4 init filter rules */
		struct ipa3_init_flt_rule_hdl *node, *tmp;

		/* list may be uninitialized if ipa3_init_flt_rule was never called */
		if (!ep->init_flt4_rule_hdl_list.next)
			goto done;

		list_for_each_entry_safe(node, tmp,
					 &ep->init_flt4_rule_hdl_list, link) {
			if (node->hdl)
				__ipa_del_flt_rule(node->hdl);
			list_del(&node->link);
			kfree(node);
		}
	} else {
		/* Delete all IPv6 init filter rules */
		struct ipa3_init_flt_rule_hdl *node, *tmp;

		/* list may be uninitialized if ipa3_init_flt_rule was never called */
		if (!ep->init_flt6_rule_hdl_list.next)
			goto done;

		list_for_each_entry_safe(node, tmp,
					 &ep->init_flt6_rule_hdl_list, link) {
			if (node->hdl)
				__ipa_del_flt_rule(node->hdl);
			list_del(&node->link);
			kfree(node);
		}
	}

done:
	/* Commit the changes */
	ipa3_ctx->ctrl->ipa3_commit_flt(iptype);

	/* Reset the sticky flag */
	tbl->sticky_rear = false;

	IPADBG("Deleted default %s filtering rules for ep %d\n",
		(iptype == IPA_IP_v4) ? "IPv4" : "IPv6", ipa_ep_idx);

	mutex_unlock(&ipa3_ctx->lock);
}

/**
 * ipa3_set_flt_tuple_mask() - Sets the flt tuple masking for the given pipe
 *  Pipe must be for AP EP (not modem) and support filtering
 *  updates the the filtering masking values without changing the rt ones.
 *
 * @pipe_idx: filter pipe index to configure the tuple masking
 * @tuple: the tuple members masking
 * Returns:	0 on success, negative on failure
 *
 */
int ipa3_set_flt_tuple_mask(int pipe_idx, struct ipahal_reg_hash_tuple *tuple)
{
	if (!tuple) {
		IPAERR_RL("bad tuple\n");
		return -EINVAL;
	}

	if (pipe_idx >= ipa3_ctx->ipa_num_pipes || pipe_idx < 0) {
		IPAERR("bad pipe index!\n");
		return -EINVAL;
	}

	if (!ipa_is_ep_support_flt(pipe_idx)) {
		IPAERR("pipe %d not filtering pipe\n", pipe_idx);
		return -EINVAL;
	}

	if (ipa_is_modem_pipe(pipe_idx)) {
		IPAERR("modem pipe tuple is not configured by AP\n");
		return -EINVAL;
	}

	if (ipa3_ctx->ipa_hw_type >= IPA_HW_v5_0) {
		struct ipahal_reg_fltrt_cache_tuple cache_tuple;

		ipahal_read_reg_n_fields(IPA_FILTER_CACHE_CFG_n,
			pipe_idx, &cache_tuple);
		cache_tuple.tuple = *tuple;
		ipahal_write_reg_n_fields(IPA_FILTER_CACHE_CFG_n,
			pipe_idx, &cache_tuple);
	} else {
		struct ipahal_reg_fltrt_hash_tuple hash_tuple;

		ipahal_read_reg_n_fields(IPA_ENDP_FILTER_ROUTER_HSH_CFG_n,
			pipe_idx, &hash_tuple);
		hash_tuple.flt = *tuple;
		ipahal_write_reg_n_fields(IPA_ENDP_FILTER_ROUTER_HSH_CFG_n,
			pipe_idx, &hash_tuple);
	}

	return 0;
}

/**
 * ipa3_flt_read_tbl_from_hw() -Read filtering table from IPA HW
 * @pipe_idx: IPA endpoint index
 * @ip_type: IPv4 or IPv6 table
 * @hashable: hashable or non-hashable table
 * @entry: array to fill the table entries
 * @num_entry: number of entries in entry array. set by the caller to indicate
 *  entry array size. Then set by this function as an output parameter to
 *  indicate the number of entries in the array
 *
 * This function reads the filtering table from IPA SRAM and prepares an array
 * of entries. This function is mainly used for debugging purposes.
 *
 * If empty table or Modem Apps table, zero entries will be returned.
 *
 * Returns:	0 on success, negative on failure
 */
int ipa3_flt_read_tbl_from_hw(u32 pipe_idx, enum ipa_ip_type ip_type,
	bool hashable, struct ipahal_flt_rule_entry entry[], int *num_entry)
{
	void *ipa_sram_mmio;
	u64 hdr_base_ofst;
	int tbl_entry_idx;
	int i;
	int res = 0;
	u64 tbl_addr;
	bool is_sys;
	u8 *rule_addr;
	struct ipa_mem_buffer *sys_tbl_mem;
	int rule_idx;
	struct ipa3_flt_tbl *flt_tbl_ptr;
	u32 curr_size = ipahal_get_hw_tbl_hdr_width(), table_size;

	IPADBG("pipe_idx=%d ip=%d hashable=%d entry=0x%pK num_entry=0x%pK\n",
		pipe_idx, ip_type, hashable, entry, num_entry);

	/*
	 * SRAM memory not allocated to hash tables. Reading of hash table
	 * rules operation not supported
	 */
	if (hashable && ipa3_ctx->ipa_fltrt_not_hashable) {
		IPAERR_RL("Reading hashable rules not supported\n");
		*num_entry = 0;
		return 0;
	}

	if (pipe_idx >= IPA_MAX_FLT_TBLS || ip_type >= IPA_IP_MAX || !entry || !num_entry) {
		IPAERR_RL("Invalid pipe_idx=%u\n", pipe_idx);
		return -EFAULT;
	}

	if (!ipa_is_ep_support_flt(pipe_idx)) {
		IPAERR_RL("pipe %d does not support filtering\n", pipe_idx);
		return -EINVAL;
	}

	flt_tbl_ptr = &ipa3_ctx->flt_tbl[pipe_idx][ip_type];
	/* map IPA SRAM */
	ipa_sram_mmio = ioremap(ipa3_ctx->ipa_wrapper_base +
		ipa3_ctx->ctrl->ipa_reg_base_ofst +
		ipahal_get_reg_n_ofst(IPA_SW_AREA_RAM_DIRECT_ACCESS_n,
			ipa3_ctx->smem_restricted_bytes / 4),
		ipa3_ctx->smem_sz);
	if (!ipa_sram_mmio) {
		IPAERR("fail to ioremap IPA SRAM\n");
		return -ENOMEM;
	}

	memset(entry, 0, sizeof(*entry) * (*num_entry));
	if (hashable) {
		if (ip_type == IPA_IP_v4)
			hdr_base_ofst =
				IPA_MEM_PART(v4_flt_hash_ofst);
		else
			hdr_base_ofst =
				IPA_MEM_PART(v6_flt_hash_ofst);
	} else {
		if (ip_type == IPA_IP_v4)
			hdr_base_ofst =
				IPA_MEM_PART(v4_flt_nhash_ofst);
		else
			hdr_base_ofst =
				IPA_MEM_PART(v6_flt_nhash_ofst);
	}

	/* calculate the index of the tbl entry */
	tbl_entry_idx = 1; /* skip the bitmap */
	for (i = 0; i < pipe_idx; i++)
		if (ipa3_ctx->ep_flt_bitmap & (1ULL << i))
			tbl_entry_idx++;

	IPADBG("hdr_base_ofst=0x%llx tbl_entry_idx=%d\n",
		hdr_base_ofst, tbl_entry_idx);

	res = ipahal_fltrt_read_addr_from_hdr(ipa_sram_mmio + hdr_base_ofst,
		tbl_entry_idx, &tbl_addr, &is_sys);
	if (res) {
		IPAERR("failed to read table address from header structure\n");
		goto bail;
	}
	IPADBG("flt tbl ep=%d: tbl_addr=0x%llx is_sys=%d\n",
		pipe_idx, tbl_addr, is_sys);
	if (!tbl_addr) {
		IPAERR("invalid flt tbl addr\n");
		res = -EFAULT;
		goto bail;
	}

	/* for tables resides in DDR access it from the virtual memory */
	if (is_sys) {
		sys_tbl_mem =
			&flt_tbl_ptr->curr_mem[hashable ? IPA_RULE_HASHABLE :
			IPA_RULE_NON_HASHABLE];
		if (sys_tbl_mem->phys_base &&
			sys_tbl_mem->phys_base != tbl_addr) {
			IPAERR("mismatch addr: parsed=%llx sw=%pad\n",
				tbl_addr, &sys_tbl_mem->phys_base);
		}
		if (sys_tbl_mem->phys_base)
			rule_addr = sys_tbl_mem->base;
		else
			rule_addr = NULL;
	} else {
		rule_addr = ipa_sram_mmio + hdr_base_ofst + tbl_addr;
	}

	IPADBG("First rule addr 0x%pK\n", rule_addr);

	if (!rule_addr) {
		/* Modem table in system memory or empty table */
		*num_entry = 0;
		goto bail;
	}

	rule_idx = 0;
	if (hashable) {
		table_size = flt_tbl_ptr->sz[IPA_RULE_HASHABLE];
	} else if (IPA_RULE_TYPE_MAX == 2) {
		table_size = flt_tbl_ptr->sz[IPA_RULE_NON_HASHABLE];
	} else {
		IPAERR("hashable bool flaged used when there are more than 2 rule types\n");
		goto bail;
	}
	IPADBG("table_size=%u\n", table_size);

	while (rule_idx < *num_entry && curr_size < table_size) {
		res = ipahal_flt_parse_hw_rule(rule_addr, &entry[rule_idx]);
		if (res) {
			IPAERR("failed parsing flt rule\n");
			goto bail;
		}

		IPADBG("rule_size=%d\n", entry[rule_idx].rule_size);
		if (!entry[rule_idx].rule_size)
			break;

		rule_addr += entry[rule_idx].rule_size;
		curr_size += entry[rule_idx].rule_size;
		rule_idx++;
	}
	*num_entry = rule_idx;
bail:
	iounmap(ipa_sram_mmio);
	return res;
}

int ipa_flt_sram_set_client_prio_high(enum ipa_client_type client)
{
	int ipa_ep_idx = IPA_EP_NOT_ALLOCATED;
	enum ipa_ip_type ip;

	/* allow setting high priority only to ETH clients */
	if (!IPA_CLIENT_IS_ETH_PROD(client)) {
		IPAERR("Operation not permitted for non ETH clients\n");
		return -EINVAL;
	}

	ipa_ep_idx = ipa_get_ep_mapping(client);
	if (ipa_ep_idx == IPA_EP_NOT_ALLOCATED)
		return -EINVAL;

	if (!ipa_is_ep_support_flt(ipa_ep_idx))
		return -EINVAL;

	mutex_lock(&ipa3_ctx->lock);
	for (ip = IPA_IP_v4; ip < IPA_IP_MAX; ip++) {
		struct ipa3_flt_tbl_nhash_lcl *lcl_tbl, *tmp;
		struct ipa3_flt_tbl *flt_tbl = &ipa3_ctx->flt_tbl[ipa_ep_idx][ip];
		/* Position filtering table last in the list so, it will have first SRAM priority */
		list_for_each_entry_safe(
			lcl_tbl, tmp, &ipa3_ctx->flt_tbl_nhash_lcl_list[ip], link) {
			if (lcl_tbl->tbl == flt_tbl) {
				list_del(&lcl_tbl->link);
				list_add_tail(&lcl_tbl->link,
					&ipa3_ctx->flt_tbl_nhash_lcl_list[ip]);
				break;
			}
		}
	}
	mutex_unlock(&ipa3_ctx->lock);

	return 0;
}
/*
 * ipa3_sw_routing_enable() - full analog of IPACM IPA_SW_ROUTING_ENABLE.
 *
 * LAN/UL — APPS-connected producers (gated on dflt_flt*_rule_hdl):
 *   Prepends a catch-all PASS_TO_EXCEPTION rule, mirroring
 *   IPACM_Iface::handle_software_routing_enable().
 *
 * WAN/DL — handled entirely by install_wan_filtering_rule() called after
 *   this function returns.  That path replaces Q6's per-flow filter section
 *   with a single catch-all PASS_TO_ROUTING rule pointing to the DOWNLINK
 *   routing table (which routes to the correct DL consumer for the interface).
 *   No AP-section rules are added for WAN DL pipes: Q6's section always
 *   has higher priority, so any AP-section rule for those pipes is dead code.
 *
 * On failure, everything added in this call is rolled back and ipa_sw
 * stays false — callers never observe partial state.
 */
int ipa3_sw_routing_enable(void)
{
	int i;
	struct ipa3_ep_context *ep;
	struct ipa_flt_rule_i rule;
	int res = 0;
	struct ipa3_init_flt_rule_hdl *node, *tmp;

	IPADBG("SW routing enable requested\n");
	mutex_lock(&ipa3_ctx->lock);

	if (ipa3_ctx->ipa_sw) {
		IPADBG("SW routing already enabled\n");
		mutex_unlock(&ipa3_ctx->lock);
		return 0;
	}

	/*
	 * ep context resets (memset to 0) clobber the list heads; re-init any
	 * that were zeroed before we try to list_add_tail into them.
	 */
	for (i = 0; i < min_t(u32, ipa3_ctx->ipa_num_pipes, IPA_MAX_FLT_TBLS); i++) {
		if (!ipa3_ctx->ep[i].sw_routing_flt4_hdl_list.next)
			INIT_LIST_HEAD(&ipa3_ctx->ep[i].sw_routing_flt4_hdl_list);
		if (!ipa3_ctx->ep[i].sw_routing_flt6_hdl_list.next)
			INIT_LIST_HEAD(&ipa3_ctx->ep[i].sw_routing_flt6_hdl_list);
	}

	for (i = 0; i < min_t(u32, ipa3_ctx->ipa_num_pipes, IPA_MAX_FLT_TBLS); i++) {
		ep = &ipa3_ctx->ep[i];

		/* LAN/UL: APPS-connected producers — PASS_TO_EXCEPTION */
		if (ep->dflt_flt4_rule_hdl) {
			memset(&rule, 0, sizeof(rule));
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 0;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) {
				res = -ENOMEM;
				goto rollback;
			}
			res = __ipa_add_flt_rule(&ipa3_ctx->flt_tbl[i][IPA_IP_v4],
				IPA_IP_v4, &rule, false, &node->hdl, false,
				IPA_FLT_RULE_CAT_SW, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv4 SW-divert rule for ep %d\n", i);
				goto rollback;
			}
			IPADBG("IPv4 SW-divert (exception) installed for ep %d, hdl=0x%x\n",
				i, node->hdl);
			list_add_tail(&node->link, &ep->sw_routing_flt4_hdl_list);
		}

		if (ep->dflt_flt6_rule_hdl) {
			memset(&rule, 0, sizeof(rule));
			rule.action = IPA_PASS_TO_EXCEPTION;
			rule.retain_hdr = 0;
			rule.to_uc = 0;
			rule.eq_attrib_type = 0;
			rule.hashable = true;
			rule.rule_type = IPA_FLT_RULE_TYPE_MAX;

			node = kzalloc(sizeof(*node), GFP_KERNEL);
			if (!node) {
				res = -ENOMEM;
				goto rollback;
			}
			res = __ipa_add_flt_rule(&ipa3_ctx->flt_tbl[i][IPA_IP_v6],
				IPA_IP_v6, &rule, false, &node->hdl, false,
				IPA_FLT_RULE_CAT_SW, 0);
			if (res) {
				kfree(node);
				IPAERR("failed to add IPv6 SW-divert rule for ep %d\n", i);
				goto rollback;
			}
			IPADBG("IPv6 SW-divert (exception) installed for ep %d, hdl=0x%x\n",
				i, node->hdl);
			list_add_tail(&node->link, &ep->sw_routing_flt6_hdl_list);
		}
	}

	res = ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4);
	if (res) {
		IPAERR("failed to commit IPv4 flt rules\n");
		goto rollback;
	}
	res = ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6);
	if (res) {
		IPAERR("failed to commit IPv6 flt rules\n");
		goto rollback;
	}

	WRITE_ONCE(ipa3_ctx->ipa_sw, true);
	mutex_unlock(&ipa3_ctx->lock);
	return 0;

rollback:
	for (i = 0; i < min_t(u32, ipa3_ctx->ipa_num_pipes, IPA_MAX_FLT_TBLS); i++) {
		ep = &ipa3_ctx->ep[i];

		if (!ep->sw_routing_flt4_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt4_hdl_list);
		list_for_each_entry_safe(node, tmp,
				&ep->sw_routing_flt4_hdl_list, link) {
			if (node->hdl)
				__ipa_del_flt_rule(node->hdl);
			list_del(&node->link);
			kfree(node);
		}
		if (!ep->sw_routing_flt6_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt6_hdl_list);
		list_for_each_entry_safe(node, tmp,
				&ep->sw_routing_flt6_hdl_list, link) {
			if (node->hdl)
				__ipa_del_flt_rule(node->hdl);
			list_del(&node->link);
			kfree(node);
		}
	}
	{
		int rb4 = ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4);
		int rb6 = ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6);

		if (rb4 || rb6)
			IPAERR("SW routing rollback commit failed (v4=%d v6=%d) — HW/SW may be inconsistent\n",
				rb4, rb6);
	}
	WRITE_ONCE(ipa3_ctx->ipa_sw, false);
	mutex_unlock(&ipa3_ctx->lock);
	return res;
}

/* ipa3_sw_routing_disable() - undo ipa3_sw_routing_enable(). */
int ipa3_sw_routing_disable(void)
{
	int i;
	struct ipa3_ep_context *ep;
	struct ipa3_init_flt_rule_hdl *node, *tmp;
	int res;

	IPADBG("SW routing disable requested\n");
	mutex_lock(&ipa3_ctx->lock);

	if (!ipa3_ctx->ipa_sw) {
		IPADBG("SW routing not enabled\n");
		mutex_unlock(&ipa3_ctx->lock);
		return 0;
	}

	for (i = 0; i < min_t(u32, ipa3_ctx->ipa_num_pipes, IPA_MAX_FLT_TBLS); i++) {
		ep = &ipa3_ctx->ep[i];

		if (!ep->sw_routing_flt4_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt4_hdl_list);
		list_for_each_entry_safe(node, tmp,
				&ep->sw_routing_flt4_hdl_list, link) {
			if (node->hdl) {
				__ipa_del_flt_rule(node->hdl);
				IPADBG("IPv4 SW-divert rule deleted for ep %d, hdl=0x%x\n",
					i, node->hdl);
			}
			list_del(&node->link);
			kfree(node);
		}
		if (!ep->sw_routing_flt6_hdl_list.next)
			INIT_LIST_HEAD(&ep->sw_routing_flt6_hdl_list);
		list_for_each_entry_safe(node, tmp,
				&ep->sw_routing_flt6_hdl_list, link) {
			if (node->hdl) {
				__ipa_del_flt_rule(node->hdl);
				IPADBG("IPv6 SW-divert rule deleted for ep %d, hdl=0x%x\n",
					i, node->hdl);
			}
			list_del(&node->link);
			kfree(node);
		}
	}

	{
		int res4 = ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v4);
		int res6 = ipa3_ctx->ctrl->ipa3_commit_flt(IPA_IP_v6);

		if (res4)
			IPAERR("failed to commit IPv4 flt rules\n");
		if (res6)
			IPAERR("failed to commit IPv6 flt rules\n");
		res = res4 ? res4 : res6;
	}

	/* Only clear ipa_sw if both commits succeeded — otherwise HW may
	 * still hold SW-divert rules and clearing the flag would let callers
	 * observe a disable that never fully happened.
	 */
	if (!res)
		WRITE_ONCE(ipa3_ctx->ipa_sw, false);
	mutex_unlock(&ipa3_ctx->lock);
	return res;
}
