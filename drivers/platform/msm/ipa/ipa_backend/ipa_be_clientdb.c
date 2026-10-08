// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */


#include <linux/jhash.h>
#include <linux/msm_ipa.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/netdevice.h>
#include <linux/vmalloc.h>
#include <linux/delay.h>
#include <linux/list.h>
#include <linux/wait.h>
#include "ipa_api.h"
#include "ipa_be.h"
#include "ipa_be_clientdb.h"
#include "ipa_i.h"
#include <linux/ipa_wdi3.h>


#define ETH_IFACE_INDEX_LEN 10

static char *ipa_ip_to_str(const uint32_t *addr, char *buf, size_t len)
{
	if (IPA_IP_ADDR_HAS_NONZERO_LOWER(addr))
		snprintf(buf, len, "%pI6n", addr);
	else
		snprintf(buf, len, IPA_IP_ADDR_DOT_FMT, IPA_IP_ADDR_TO_DOT(addr));
	return buf;
}

/*
 * Random seed used during hash calculations
 */
uint32_t ipa_db_jhash_rnd __read_mostly;

ProcCtx *hash_table_ipa[TABLE_SIZE];
Hdr *hash_table_hdr[TABLE_SIZE];

/*
 * Mapping hash table
 */
#define IPA_DB_MAPPING_HASH_SLOTS 4096

static struct ipa_clientdb_mapping_instance **ipa_db_mapping_table;
static int *ipa_db_mapping_table_lengths;

/* MAC-based hash table for MAC + VLAN lookups */
static struct ipa_clientdb_mapping_instance **ipa_db_mapping_mac_table;

static atomic_t ipa_client_db_mapping_count = ATOMIC_INIT(0);

/*
 * Global list.
 * All instances are inserted into global list - this allows easy iteration of all instances of a particular type.
 * The list is doubly linked for fast removal.  The list is in no particular order.
 */
struct ipa_clientdb_mapping_instance *ipa_db_mappings = NULL;

/*
 * Per-(pdn_iface, ip) catch-all route state for eth backhaul. One rule is
 * installed per WAN interface in WANRTBLv4 (v4) / COMRTBLv6 (v6); refcount
 * tracks flows.
 * Keyed per-iface so multi-WAN backhauls each get their own lifecycle.
 */
struct ipa_be_wan_catchall_state {
	struct list_head node;
	int pdn_iface;
	enum ipa_ip_type ip;
	bool installed;
	bool deleting;
	bool installing;
	uint32_t rt_hdl;
	int hdr_hdl;		/* WAN L2 header, valid while installed */
	uint32_t refcount;
};
static LIST_HEAD(ipa_be_wan_catchall_list);
static DEFINE_MUTEX(ipa_be_wan_catchall_lock);
static DECLARE_WAIT_QUEUE_HEAD(ipa_be_wan_catchall_wq);

/* Caller must hold ipa_be_wan_catchall_lock. */
static struct ipa_be_wan_catchall_state *ipa_be_wan_catchall_find(
	int pdn_iface, enum ipa_ip_type ip)
{
	struct ipa_be_wan_catchall_state *entry;

	list_for_each_entry(entry, &ipa_be_wan_catchall_list, node) {
		if (entry->pdn_iface == pdn_iface && entry->ip == ip)
			return entry;
	}
	return NULL;
}

/* wait_event predicate: re-locks and re-walks to avoid stale pointer on free. */
static bool ipa_be_wan_catchall_settled(int pdn_iface, enum ipa_ip_type ip)
{
	struct ipa_be_wan_catchall_state *entry;
	bool settled;

	mutex_lock(&ipa_be_wan_catchall_lock);
	entry = ipa_be_wan_catchall_find(pdn_iface, ip);
	settled = !entry || !(entry->installing || entry->deleting);
	mutex_unlock(&ipa_be_wan_catchall_lock);
	return settled;
}

int ipa_be_wan_catchall_acquire(int pdn_iface, enum ipa_ip_type ip)
{
	struct ipa_be_wan_catchall_state *entry;

	if (ip != IPA_IP_v4 && ip != IPA_IP_v6)
		return -EINVAL;

	mutex_lock(&ipa_be_wan_catchall_lock);
	for (;;) {
		entry = ipa_be_wan_catchall_find(pdn_iface, ip);
		/* Wait for any in-flight install/delete; waitqueue replaces msleep() poll. */
		if (!entry || !(entry->installing || entry->deleting))
			break;
		mutex_unlock(&ipa_be_wan_catchall_lock);
		wait_event(ipa_be_wan_catchall_wq,
			   ipa_be_wan_catchall_settled(pdn_iface, ip));
		mutex_lock(&ipa_be_wan_catchall_lock);
	}

	if (entry && entry->installed) {
		entry->refcount++;
		mutex_unlock(&ipa_be_wan_catchall_lock);
		return 0;
	}

	if (!entry) {
		entry = kzalloc(sizeof(*entry), GFP_KERNEL);
		if (!entry) {
			mutex_unlock(&ipa_be_wan_catchall_lock);
			return -ENOMEM;
		}
		entry->pdn_iface = pdn_iface;
		entry->ip = ip;
		list_add(&entry->node, &ipa_be_wan_catchall_list);
	}
	entry->installing = true;
	mutex_unlock(&ipa_be_wan_catchall_lock);
	return 1;
}

void ipa_be_wan_catchall_install_done(int pdn_iface, enum ipa_ip_type ip,
				      uint32_t rt_hdl, int hdr_hdl)
{
	struct ipa_be_wan_catchall_state *entry;
	bool installed = false;

	if (ip != IPA_IP_v4 && ip != IPA_IP_v6)
		return;

	mutex_lock(&ipa_be_wan_catchall_lock);
	entry = ipa_be_wan_catchall_find(pdn_iface, ip);
	if (entry) {
		entry->rt_hdl     = rt_hdl;
		entry->hdr_hdl    = hdr_hdl;
		entry->installed  = true;
		entry->refcount   = 1;
		entry->installing = false;
		installed = true;
	}
	mutex_unlock(&ipa_be_wan_catchall_lock);
	wake_up_all(&ipa_be_wan_catchall_wq);

	/* Uplink QoS filters waiting for this backhaul can install now. */
	if (installed)
		ipa_be_qos_ul_backhaul_up(pdn_iface, ip);
}

int ipa_be_wan_catchall_get_active(enum ipa_ip_type ip,
				   struct ipa_be_wan_bh *out, int max)
{
	struct ipa_be_wan_catchall_state *entry;
	int n = 0;

	mutex_lock(&ipa_be_wan_catchall_lock);
	list_for_each_entry(entry, &ipa_be_wan_catchall_list, node) {
		if (n >= max)
			break;
		if (entry->ip != ip || !entry->installed || entry->deleting)
			continue;
		out[n].pdn_iface = entry->pdn_iface;
		out[n].hdr_hdl   = entry->hdr_hdl;
		n++;
	}
	mutex_unlock(&ipa_be_wan_catchall_lock);
	return n;
}

bool ipa_be_wan_catchall_get_hdr(int pdn_iface, enum ipa_ip_type ip,
				 int *hdr_hdl)
{
	struct ipa_be_wan_catchall_state *entry;
	bool found = false;

	mutex_lock(&ipa_be_wan_catchall_lock);
	entry = ipa_be_wan_catchall_find(pdn_iface, ip);
	if (entry && entry->installed && !entry->deleting) {
		*hdr_hdl = entry->hdr_hdl;
		found = true;
	}
	mutex_unlock(&ipa_be_wan_catchall_lock);
	return found;
}

void ipa_be_wan_catchall_install_failed(int pdn_iface, enum ipa_ip_type ip)
{
	struct ipa_be_wan_catchall_state *entry;

	if (ip != IPA_IP_v4 && ip != IPA_IP_v6)
		return;

	mutex_lock(&ipa_be_wan_catchall_lock);
	entry = ipa_be_wan_catchall_find(pdn_iface, ip);
	if (entry) {
		entry->installing = false;
		if (!entry->installed && entry->refcount == 0) {
			list_del(&entry->node);
			kfree(entry);
		}
	}
	mutex_unlock(&ipa_be_wan_catchall_lock);
	wake_up_all(&ipa_be_wan_catchall_wq);
}

/*
 * ipa_be_wan_catchall_release - Release a reference for (pdn_iface, ip). When
 * the count drops to zero, deletes the underlying HW rule and frees the state.
 */
int ipa_be_wan_catchall_release(int pdn_iface, enum ipa_ip_type ip)
{
	struct ipa_be_wan_catchall_state *entry;
	uint32_t rt_hdl = 0;
	bool do_delete = false;

	if (ip != IPA_IP_v4 && ip != IPA_IP_v6)
		return -EINVAL;

	mutex_lock(&ipa_be_wan_catchall_lock);
	entry = ipa_be_wan_catchall_find(pdn_iface, ip);
	if (!entry || entry->refcount == 0) {
		mutex_unlock(&ipa_be_wan_catchall_lock);
		return 0;
	}
	entry->refcount--;
	if (entry->refcount == 0 && entry->installed) {
		rt_hdl = entry->rt_hdl;
		entry->installed = false;
		entry->rt_hdl = 0;
		entry->deleting = true;
		do_delete = true;
	}
	mutex_unlock(&ipa_be_wan_catchall_lock);

	if (do_delete) {
		/* Uplink QoS rules sit on this backhaul's header and table;
		 * remove them first. */
		ipa_be_qos_ul_backhaul_down(pdn_iface, ip);
		/* HW delete is conditional on rt_hdl; state clear and wake are not —
		 * skipping them would permanently block any waiting acquirer. */
		if (rt_hdl)
			ipa_delete_route_rule(false, (int)rt_hdl, ip);
		mutex_lock(&ipa_be_wan_catchall_lock);
		entry = ipa_be_wan_catchall_find(pdn_iface, ip);
		if (entry) {
			entry->deleting = false;
			if (entry->refcount == 0 && !entry->installed) {
				list_del(&entry->node);
				kfree(entry);
			}
		}
		mutex_unlock(&ipa_be_wan_catchall_lock);
		wake_up_all(&ipa_be_wan_catchall_wq);
	}
	return 0;
}

/*
 * Locking of the database - concurrency control
 *
 * Lock Hierarchy: Always acquire ipa_client_db_lock before ipa_hash_table_lock if both are needed.
 *
 * Both locks use mutexes to:
 * 1. Support sleeping operations (memory allocation with GFP_KERNEL, IPA API calls)
 * 2. Provide consistent locking primitive throughout the module
 * 3. Enable proper integration with kernel scheduling
 */
DEFINE_MUTEX(ipa_client_db_lock);					/* Protect the table from SMP access. */

/*
 * ClientDB Hash Table Lock - Protect hash_table_ipa and hash_table_hdr from concurrent access
 * Uses mutex to support sleeping operations in deletion functions (kzalloc with GFP_KERNEL, IPA API calls)
 */
static DEFINE_MUTEX(ipa_hash_table_lock);

static inline bool is_ip_addr_equal(const ip_addr_t a, const ip_addr_t b)
{
	return memcmp(a, b, sizeof(ip_addr_t)) == 0;
}

/*
 * ipa_be_is_zero_mac()
 *      Check if the mac address is all zero
 */
static inline bool ipa_be_is_zero_mac(const u8 *addr)
{
	return !(addr[0] | addr[1] | addr[2] | addr[3] | addr[4] | addr[5]);
}

/*
 * ipa_clientdb_mapping_alloc()
 *	Allocate a mapping instance
 */
static struct ipa_clientdb_mapping_instance *
ipa_clientdb_mapping_alloc(void)
{
	struct ipa_clientdb_mapping_instance *mi = NULL;

	mi = (struct ipa_clientdb_mapping_instance *)kzalloc(sizeof(struct ipa_clientdb_mapping_instance), GFP_ATOMIC | __GFP_NOWARN);
	if (!mi) {
		IPA_BE_ERR("Alloc failed\n");
		return NULL;
	}

	atomic_inc(&ipa_client_db_mapping_count);
	IPA_BE_DBG("Mapping created %px\n", mi);
	return mi;
}

/*
 * ipa_db_mapping_generate_hash_index()
 * 	Calculate the hash index.
 */
static inline ipa_db_mapping_hash_t ipa_db_mapping_generate_hash_index(ip_addr_t address, uint32_t vlan)
{
	uint32_t tuple = 0;
	uint32_t hash_val = 0;

	IPA_IP_ADDR_HASH(tuple, address);
	IPA_BE_DBG("tuple: %d\n", tuple);
	hash_val = (uint32_t)jhash_1word(tuple, ipa_db_jhash_rnd);

	IPA_BE_DBG("hash_val: %d\n", hash_val);
	return (ipa_db_mapping_hash_t)(hash_val & (IPA_DB_MAPPING_HASH_SLOTS - 1));
}

/*
 * ipa_db_mapping_generate_mac_hash_index()
 * 	Calculate the hash index for MAC + VLAN.
 */
static inline ipa_db_mapping_hash_t ipa_db_mapping_generate_mac_hash_index(mac_addr_t mac, uint32_t vlan)
{
	uint32_t hash_val;
	uint32_t mac_hash = 0;
	int i;

	/* Create hash from MAC address */
	for (i = 0; i < IPA_MAC_ADDR_SIZE; i++) {
		mac_hash = (mac_hash << 8) | mac[i];
	}

	/* Combine MAC hash with VLAN tag using jhash */
	hash_val = jhash_2words(mac_hash, vlan, ipa_db_jhash_rnd);

	return (ipa_db_mapping_hash_t)(hash_val & (IPA_DB_MAPPING_HASH_SLOTS - 1));
}

/*
 * ipa_db_mapping_generate_hash_index()
 * 	Calculate the hash index.
 */
static inline ipa_db_mapping_hash_t ipa_proc_ctx_generate_hash_index(char* name)
{
	uint32_t tuple;
	uint32_t hash_val;

	if (!name) {
		IPA_BE_ERR("Invalid name parameter\n");
		return 0;
	}

	IPA_IP_STRING_HASH(tuple, name);
	hash_val = (uint32_t)jhash_1word(tuple, ipa_db_jhash_rnd);
	return (ipa_db_mapping_hash_t)(hash_val & (TABLE_SIZE - 1));
}

/*
 * ipa_be_clientdb_find_and_ref() - Find a mapping and increment its ref count.
 *
 * This function correctly handles hash collisions by iterating through the chain.
 */
bool ipa_be_clientdb_find_and_ref(ip_addr_t address, int vlan_id, bool lan2lan)
{
	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;

	hash_index = ipa_db_mapping_generate_hash_index(address, vlan_id);

	mutex_lock(&ipa_client_db_lock);
	/* Iterate through the hash chain to find the correct entry */
	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		if (is_ip_addr_equal(mi->address, address) && mi->vlan_id == vlan_id) {
			/* Found the correct mapping, increment ref count */
			if (lan2lan) {
				atomic_inc(&mi->lan2lan_info.ref_count);
			} else {
				atomic_inc(&mi->lan2wan_info.ref_count);
			}
			IPA_BE_DBG("Found existing mapping, ref_count now l2l: %d, l2w: %d\n",
				   atomic_read(&mi->lan2lan_info.ref_count), atomic_read(&mi->lan2wan_info.ref_count));
			mutex_unlock(&ipa_client_db_lock);
			return true;
		}
	}
	mutex_unlock(&ipa_client_db_lock);

	return false; /* Not found */
}
EXPORT_SYMBOL(ipa_be_clientdb_find_and_ref);

/*
 * ipa_be_clientdb_get_mapping_by_mac() - Get mapping instance by MAC + VLAN.
 * @mac: MAC address to search for
 * @vlan_id: VLAN ID to search for
 *
 * Returns pointer to mapping instance if found, NULL otherwise.
 * Uses MAC-based hash table for O(1) lookup performance.
 */
struct ipa_clientdb_mapping_instance *ipa_be_clientdb_get_mapping_by_mac(mac_addr_t mac, int vlan_id)
{
	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;

	hash_index = ipa_db_mapping_generate_mac_hash_index(mac, vlan_id);

	mutex_lock(&ipa_client_db_lock);
	/* Iterate through the MAC hash chain to find the correct entry */
	for (mi = ipa_db_mapping_mac_table[hash_index]; mi != NULL; mi = mi->mac_hash_next) {
		if (memcmp(mi->mac_addr_t, mac, IPA_MAC_ADDR_SIZE) == 0 && mi->vlan_id == vlan_id) {
			IPA_BE_DBG("Found mapping by MAC %pM VLAN %d at %px\n", mac, vlan_id, mi);
			mutex_unlock(&ipa_client_db_lock);
			return mi;
		}
	}
	mutex_unlock(&ipa_client_db_lock);

	IPA_BE_DBG("No mapping found for MAC %pM VLAN %d\n", mac, vlan_id);
	return NULL;
}
EXPORT_SYMBOL(ipa_be_clientdb_get_mapping_by_mac);

/*
 * ipa_be_clientdb_get_mapping_by_mac_locked() - Lookup mapping by MAC + VLAN.
 * @mac: MAC address to search for
 * @vlan_id: VLAN ID to search for
 *
 * Same as ipa_be_clientdb_get_mapping_by_mac() but requires the caller to hold
 * ipa_client_db_lock.  The returned pointer is valid only while the lock is held —
 * callers must snapshot any needed fields before releasing it.
 */
struct ipa_clientdb_mapping_instance *ipa_be_clientdb_get_mapping_by_mac_locked(
	mac_addr_t mac, int vlan_id)
{
	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;

	hash_index = ipa_db_mapping_generate_mac_hash_index(mac, vlan_id);

	for (mi = ipa_db_mapping_mac_table[hash_index]; mi != NULL; mi = mi->mac_hash_next) {
		if (memcmp(mi->mac_addr_t, mac, IPA_MAC_ADDR_SIZE) == 0 && mi->vlan_id == vlan_id) {
			IPA_BE_DBG("Found mapping (locked) by MAC %pM VLAN %d at %px\n",
				   mac, vlan_id, mi);
			return mi;
		}
	}

	IPA_BE_DBG("No mapping found (locked) for MAC %pM VLAN %d\n", mac, vlan_id);
	return NULL;
}
EXPORT_SYMBOL(ipa_be_clientdb_get_mapping_by_mac_locked);

/*
 * ipa_be_clientdb_get_mapping_by_ip_locked() - Lookup mapping by IP address.
 * @addr: IP address to search for (v4 in addr[0]; v6 across all 4 words)
 *
 * Same locking contract as ipa_be_clientdb_get_mapping_by_mac_locked(): caller
 * must hold ipa_client_db_lock, and the returned pointer (including its
 * iface_name) is valid only while the lock is held.
 */
struct ipa_clientdb_mapping_instance *ipa_be_clientdb_get_mapping_by_ip_locked(
	ip_addr_t addr)
{
	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;

	hash_index = ipa_db_mapping_generate_hash_index(addr, 0);

	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		if (is_ip_addr_equal(mi->address, addr)) {
			IPA_BE_DBG("Found mapping (locked) by IP at %px iface %s\n",
				   mi, mi->iface_name);
			return mi;
		}
	}

	IPA_BE_DBG("No mapping found (locked) for IP\n");
	return NULL;
}
EXPORT_SYMBOL(ipa_be_clientdb_get_mapping_by_ip_locked);

/*
 * ipa_db_mapping_add()
 *	Add a mapping instance into the database
 *
 * NOTE: The mapping will take a reference to the host instance.
 * Inserts into both IP-based and MAC-based hash tables for dual indexing.
 */
int ipa_client_db_mapping_add(struct ipa_clientdb_mapping_instance *mi, int vlan_id, ip_addr_t address,
						ipa_db_mapping_final_callback_t final, void *arg)
{
	ipa_db_mapping_hash_t hash_index, mac_hash_index;
	char addr_str[IPA_IP_STR_BUFLEN], mi_addr_str[IPA_IP_STR_BUFLEN];

	if (!mi) {
		IPA_BE_ERR("Invalid mi parameters\n");
		return -EINVAL;
	}

	/*
	 * Compute hash table position for insertion (IP-based)
	 */
	hash_index = ipa_db_mapping_generate_hash_index(address, vlan_id);
	mi->hash_index = hash_index;
	memcpy(mi->address, address, sizeof(ip_addr_t));
	IPA_BE_DBG("Adding to hash_index %d addr=%s mi addr=%s\n",
		hash_index,
		ipa_ip_to_str(address, addr_str, sizeof(addr_str)),
		ipa_ip_to_str((uint32_t *)mi->address, mi_addr_str, sizeof(mi_addr_str)));

	/*
	 * Save vlan id
	 */
	mi->vlan_id = vlan_id;

	/* Compute MAC-based hash index if MAC address is available */
	if (!ipa_be_is_zero_mac(mi->mac_addr_t)) {
		mac_hash_index = ipa_db_mapping_generate_mac_hash_index(mi->mac_addr_t, vlan_id);
		IPA_BE_DBG("Also adding to MAC hash table at index %d for MAC %pM\n",
			   mac_hash_index, mi->mac_addr_t);
	}

	mutex_lock(&ipa_client_db_lock);

	/*
	 * Add into the global list
	 */
	mi->prev = NULL;
	mi->next = ipa_db_mappings;
	if (ipa_db_mappings) {
		ipa_db_mappings->prev = mi;
	}
	ipa_db_mappings = mi;

	/*
	 * Insert mapping into the IP-based mappings hash table
	 */
	mi->hash_prev = NULL;
	mi->hash_next = ipa_db_mapping_table[hash_index];
	if (ipa_db_mapping_table[hash_index]) {
		ipa_db_mapping_table[hash_index]->hash_prev = mi;
	}
	ipa_db_mapping_table[hash_index] = mi;

	ipa_db_mapping_table_lengths[hash_index]++;
	IPA_BE_DBG(" table len %d, hash_index %d val %p\n",
		ipa_db_mapping_table_lengths[hash_index], hash_index, ipa_db_mapping_table[hash_index]);

	/*
	 * Insert mapping into the MAC-based hash table if MAC is available
	 */
	if (!ipa_be_is_zero_mac(mi->mac_addr_t)) {
		mi->mac_hash_prev = NULL;
		mi->mac_hash_next = ipa_db_mapping_mac_table[mac_hash_index];
		if (ipa_db_mapping_mac_table[mac_hash_index]) {
			ipa_db_mapping_mac_table[mac_hash_index]->mac_hash_prev = mi;
		}
		ipa_db_mapping_mac_table[mac_hash_index] = mi;
		IPA_BE_DBG("Inserted into MAC hash table at index %d\n", mac_hash_index);
	}

	mutex_unlock(&ipa_client_db_lock);

	return 0;
}
EXPORT_SYMBOL(ipa_client_db_mapping_add);

/*
 * ipa_clientdb_mapping_init()
 */
bool ipa_clientdb_mapping_init(void)
{
	size_t size = sizeof(struct ipa_clientdb_mapping_instance *) *
			  IPA_DB_MAPPING_HASH_SLOTS;

	ipa_db_mapping_table = vzalloc(size);
	if (!ipa_db_mapping_table) {
		IPA_BE_ERR("Failed to allocate ipa_db_mapping_table\n");
		return false;
	}

	size = sizeof(int) * IPA_DB_MAPPING_HASH_SLOTS;
	ipa_db_mapping_table_lengths = vzalloc(size);
	if (!ipa_db_mapping_table_lengths) {
		IPA_BE_ERR("Failed to allocate ipa_db_mapping_table_lengths\n");
		vfree(ipa_db_mapping_table);
		ipa_db_mapping_table = NULL;
		return false;
	}

	/* Allocate MAC-based hash table */
	size = sizeof(struct ipa_clientdb_mapping_instance *) *
			  IPA_DB_MAPPING_HASH_SLOTS;
	ipa_db_mapping_mac_table = vzalloc(size);
	if (!ipa_db_mapping_mac_table) {
		IPA_BE_ERR("Failed to allocate ipa_db_mapping_mac_table\n");
		vfree(ipa_db_mapping_table_lengths);
		vfree(ipa_db_mapping_table);
		ipa_db_mapping_table = NULL;
		ipa_db_mapping_table_lengths = NULL;
		return false;
	}

	IPA_BE_DBG("Client DB mapping initialized (IP and MAC hash tables)\n");
	return true;
}

/**
 * ipa_be_lookup_handle() - Looks up a handle by name in the proc context hash table.
 * @name: The name of the proc context to look up.
 *
 * Return: The handle if found, otherwise -1.
 */
int ipa_be_lookup_handle(char *name) {
	unsigned int index = ipa_proc_ctx_generate_hash_index(name);
	ProcCtx *entry = NULL;
	int handle = -1;

	mutex_lock(&ipa_hash_table_lock);
	entry = hash_table_ipa[index];
	while (entry) {
		if (strcmp(entry->name, name) == 0) {
			handle = entry->handle;
			break;
		}
		entry = entry->next;
	}
	mutex_unlock(&ipa_hash_table_lock);

	return handle;
}

/**
 * ipa_be_lookup_ref_count() - Looks up the reference count by name.
 * @name: The name of the proc context to look up.
 *
 * Return: The reference count if found, otherwise -1.
 */
int ipa_be_lookup_ref_count(char *name) {
	unsigned int index = ipa_proc_ctx_generate_hash_index(name);
	ProcCtx *entry = NULL;
	int ref_count = -1;

	mutex_lock(&ipa_hash_table_lock);
	entry = hash_table_ipa[index];
	while (entry) {
		if (strcmp(entry->name, name) == 0) {
			ref_count = atomic_read(&entry->ref_count);
			break;
		}
		entry = entry->next;
	}
	mutex_unlock(&ipa_hash_table_lock);

	return ref_count;
}

/**
 * ipa_be_insert_proc_ctx() - Inserts or updates a proc context.
 * @name: The name of the proc context.
 * @handle: The handle to associate with the proc context.
 *
 * This function inserts a new proc context or increments the reference count
 * of an existing one.
 */
void ipa_be_insert_proc_ctx(char *name, int handle) {
	unsigned int index = ipa_proc_ctx_generate_hash_index(name);
	ProcCtx *entry = NULL;
	ProcCtx *new_ctx = NULL;

	mutex_lock(&ipa_hash_table_lock);

	entry = hash_table_ipa[index];
	// Check if the entry already exists
	while (entry) {
		if (strcmp(entry->name, name) == 0) {
			// If it exists, increment the ref_count
			atomic_inc(&entry->ref_count);
			mutex_unlock(&ipa_hash_table_lock);
			return;
		}
		entry = entry->next;
	}

	// If not found, create a new entry with ref_count = 1
	new_ctx = kzalloc(sizeof(ProcCtx), GFP_KERNEL);
	if (!new_ctx) {
		mutex_unlock(&ipa_hash_table_lock);
		return;
	}
	memcpy(new_ctx->name, name, 32);
	new_ctx->handle = handle;
	atomic_set(&new_ctx->ref_count, 1);
	new_ctx->next = hash_table_ipa[index];
	hash_table_ipa[index] = new_ctx;

	mutex_unlock(&ipa_hash_table_lock);
}

/**
 * ipa_hdr_generate_hash_index() - Generate hash index for header lookup
 * @mac: MAC address
 * @vlan_tag: VLAN tag
 *
 * Return: Hash index
 */
static inline unsigned int ipa_hdr_generate_hash_index(mac_addr_t mac, uint32_t vlan_tag)
{
	uint32_t hash_val;
	uint32_t mac_hash = 0;
	int i;

	/* Create hash from MAC address */
	for (i = 0; i < IPA_MAC_ADDR_SIZE; i++) {
		mac_hash = (mac_hash << 8) | mac[i];
	}

	/* Combine MAC hash with VLAN tag */
	hash_val = jhash_2words(mac_hash, vlan_tag, ipa_db_jhash_rnd);
	return (unsigned int)(hash_val & (TABLE_SIZE - 1));
}

/**
 * ipa_be_lookup_hdr_handle() - Looks up a header handle by MAC and VLAN
 * @mac: MAC address
 * @vlan_tag: VLAN tag
 *
 * Return: The handle if found, otherwise -1
 */
static int ipa_be_lookup_hdr_handle(mac_addr_t mac, uint32_t vlan_tag, enum ipa_ip_type ip_type)
{
	unsigned int index = ipa_hdr_generate_hash_index(mac, vlan_tag);
	Hdr *entry = NULL;
	int handle = -1;

	mutex_lock(&ipa_hash_table_lock);
	entry = hash_table_hdr[index];
	while (entry) {
		if (memcmp(entry->mac, mac, IPA_MAC_ADDR_SIZE) == 0 &&
		    entry->vlan_tag == vlan_tag &&
		    entry->ip_type == ip_type) {
			handle = entry->handle;
			break;
		}
		entry = entry->next;
	}
	mutex_unlock(&ipa_hash_table_lock);

	return handle;
}

/**
 * ipa_be_insert_hdr() - Inserts or updates a header context
 * @mac: MAC address
 * @vlan_tag: VLAN tag
 * @handle: The handle to associate with the header
 *
 * This function inserts a new header context or increments the reference count
 * of an existing one.
 */
static void ipa_be_insert_hdr(mac_addr_t mac, uint32_t vlan_tag, enum ipa_ip_type ip_type, int handle)
{
	unsigned int index = ipa_hdr_generate_hash_index(mac, vlan_tag);
	Hdr *entry = NULL;
	Hdr *new_hdr = NULL;

	mutex_lock(&ipa_hash_table_lock);

	entry = hash_table_hdr[index];
	/* Check if the entry already exists */
	while (entry) {
		if (memcmp(entry->mac, mac, IPA_MAC_ADDR_SIZE) == 0 &&
		    entry->vlan_tag == vlan_tag &&
		    entry->ip_type == ip_type) {
			/* If it exists, increment the ref_count */
			atomic_inc(&entry->ref_count);
			IPA_BE_DBG("Incremented hdr ref_count for MAC %pM VLAN 0x%x ip_type %d to %d\n",
				   mac, vlan_tag, ip_type, atomic_read(&entry->ref_count));
			mutex_unlock(&ipa_hash_table_lock);
			return;
		}
		entry = entry->next;
	}

	/* If not found, create a new entry with ref_count = 1 */
	new_hdr = kzalloc(sizeof(Hdr), GFP_KERNEL);
	if (!new_hdr) {
		IPA_BE_ERR("Failed to allocate Hdr\n");
		mutex_unlock(&ipa_hash_table_lock);
		return;
	}

	memcpy(new_hdr->mac, mac, IPA_MAC_ADDR_SIZE);
	new_hdr->vlan_tag = vlan_tag;
	new_hdr->ip_type = ip_type;
	new_hdr->handle = handle;
	atomic_set(&new_hdr->ref_count, 1);
	new_hdr->next = hash_table_hdr[index];
	hash_table_hdr[index] = new_hdr;

	IPA_BE_DBG("Inserted new hdr for MAC %pM VLAN 0x%x ip_type %d handle %d\n",
		   mac, vlan_tag, ip_type, handle);

	mutex_unlock(&ipa_hash_table_lock);
}

/**
 * ipa_be_delete_hdr_by_handle() - Decrements reference count and deletes header if needed
 * @hdr_hdl: Header handle
 *
 * This function decrements the reference count of a header entry by searching
 * for it using the header handle. If the reference count reaches 0, it deletes
 * the header from IPA and removes the entry from the hash table.
 *
 * This allows deletion without needing the MAC address or VLAN tag.
 *
 * Return: 0 on success, negative errno on failure
 */
int ipa_be_delete_hdr_by_handle(int hdr_hdl)
{
	unsigned int index;
	Hdr *entry = NULL;
	Hdr *prev = NULL;
	int ret = 0;

	if (hdr_hdl <= 0) {
		IPA_BE_DBG("Invalid header handle %d\n", hdr_hdl);
		return 0; /* Not an error, just nothing to delete */
	}

	mutex_lock(&ipa_hash_table_lock);

	/* Search all hash table entries to find the one with matching handle */
	for (index = 0; index < TABLE_SIZE; index++) {
		prev = NULL;
		entry = hash_table_hdr[index];

		while (entry) {
			if (entry->handle == hdr_hdl) {
				/* Found the entry, decrement reference count */
				atomic_dec(&entry->ref_count);
				IPA_BE_DBG("Decremented hdr ref_count for handle %d (MAC %pM VLAN 0x%x) to %d\n",
					   hdr_hdl, entry->mac, entry->vlan_tag, atomic_read(&entry->ref_count));

				/* If reference count reaches 0, delete the header */
				if (atomic_read(&entry->ref_count) <= 0) {
					/* Delete header from IPA */
					ret = ipa_be_delete_hdr_handle(entry->handle);

					/* Remove from hash table */
					if (prev) {
						prev->next = entry->next;
					} else {
						hash_table_hdr[index] = entry->next;
					}

					IPA_BE_DBG("Removed hdr entry for handle %d (MAC %pM VLAN 0x%x) from hash table\n",
						   hdr_hdl, entry->mac, entry->vlan_tag);
					kfree(entry);
				}
				mutex_unlock(&ipa_hash_table_lock);
				return ret;
			}
			prev = entry;
			entry = entry->next;
		}
	}

	mutex_unlock(&ipa_hash_table_lock);
	IPA_BE_DBG("Hdr entry with handle %d not found\n", hdr_hdl);
	return -ENOENT;
}

struct ipa_clientdb_mapping_instance *ipa_be_client_mapping_add_or_ref(
	ip_addr_t addr, int vlan_id, int lan2lan, mac_addr_t mac)
{
	struct ipa_clientdb_mapping_instance *nmi = NULL;
	struct ipa_clientdb_mapping_instance *mi;
	ipa_db_mapping_hash_t hash_index;
	char addr_str[IPA_IP_STR_BUFLEN];

	IPA_BE_DBG("Establish mapping for addr=%s vlan=%d MAC %pM\n",
		   ipa_ip_to_str(addr, addr_str, sizeof(addr_str)), vlan_id, mac);

	/*
	 * A single mapping instance is shared between the lan2lan and lan2wan
	 * directions (each tracked by its own ref_count). The "already
	 * installed" decision must therefore be made per-direction: if a
	 * mapping for this IP exists but was created by the *other* direction
	 * only, this direction's rules have not been installed yet, so we must
	 * return the existing mapping (non-NULL) to let the caller install
	 * them (route + filter rules). We only treat it as "already installed"
	 * (and skip) when this direction's ref_count is already non-zero.
	 *
	 * On a first-time install for this direction (ref_count == 0) the
	 * 0->1 increment is done here, under the lock, before returning to
	 * the caller. This prevents a concurrent caller for the same IP +
	 * direction from installing duplicate HW rules. If the caller's
	 * rule-install fails, the failed_ret path's paired
	 * ipa_be_mapping_deref_and_delete() decrements this back to 0.
	 */
	hash_index = ipa_db_mapping_generate_hash_index(addr, vlan_id);

	mutex_lock(&ipa_client_db_lock);
	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		if (is_ip_addr_equal(mi->address, addr) && mi->vlan_id == vlan_id) {
			uint32_t dir_ref = lan2lan ? atomic_read(&mi->lan2lan_info.ref_count)
						   : atomic_read(&mi->lan2wan_info.ref_count);

			if (dir_ref > 0) {
				/* Rules for this direction already installed:
				 * just bump the direction ref_count and skip.
				 */
				if (lan2lan)
					atomic_inc(&mi->lan2lan_info.ref_count);
				else
					atomic_inc(&mi->lan2wan_info.ref_count);
				mutex_unlock(&ipa_client_db_lock);
				IPA_BE_DBG("Client dst ip already exists for %s, increase ref (l2l: %d, l2w: %d)\n",
					   lan2lan ? "lan2lan" : "lan2wan",
					   atomic_read(&mi->lan2lan_info.ref_count),
					   atomic_read(&mi->lan2wan_info.ref_count));
				return NULL;
			}

			/* Mapping exists for the other direction only - this
			 * direction's rules are not yet installed. Bump the
			 * per-direction ref_count (0->1) atomically under the
			 * lock so that a concurrent caller for the same IP +
			 * direction takes the dir_ref > 0 fast path above and
			 * does not install duplicate HW rules. If the caller's
			 * rule-install fails, the failed_ret path's paired
			 * ipa_be_mapping_deref_and_delete() decrements this
			 * back to 0.
			 */
			if (lan2lan)
				atomic_inc(&mi->lan2lan_info.ref_count);
			else
				atomic_inc(&mi->lan2wan_info.ref_count);
			mutex_unlock(&ipa_client_db_lock);
			IPA_BE_DBG("Mapping exists but %s rules not installed yet, installing (l2l: %d, l2w: %d)\n",
				   lan2lan ? "lan2lan" : "lan2wan",
				   atomic_read(&mi->lan2lan_info.ref_count),
				   atomic_read(&mi->lan2wan_info.ref_count));
			return mi;
		}
	}
	mutex_unlock(&ipa_client_db_lock);

	/*
	 * Create mapping instance and add a new entry
	 */
	nmi = ipa_clientdb_mapping_alloc();
	if (!nmi) {
		IPA_BE_ERR("Failed to establish mapping done\n");
		return ERR_PTR(-ENOMEM);
	}

	/* Store address, VLAN, and MAC address in struct before adding */
	memcpy(nmi->address, addr, sizeof(ip_addr_t));
	nmi->vlan_id = vlan_id;

	/* Pre-set the per-direction ref_count to 1 before publishing the
	 * mapping. nmi is still local here, so no lock is needed for this
	 * initialization. Once ipa_client_db_mapping_add() inserts nmi into
	 * the hash tables, a concurrent caller for the same IP + direction
	 * will take the dir_ref > 0 fast path above. If the caller's
	 * rule-install fails, the failed_ret path's paired
	 * ipa_be_mapping_deref_and_delete() decrements this back to 0 and
	 * frees the mapping.
	 */
	if (lan2lan)
		atomic_set(&nmi->lan2lan_info.ref_count, 1);
	else
		atomic_set(&nmi->lan2wan_info.ref_count, 1);

	/* Copy MAC address if provided */
	if (mac) {
		memcpy(nmi->mac_addr_t, mac, IPA_MAC_ADDR_SIZE);
		IPA_BE_DBG("Stored MAC address %pM in mapping instance\n",
			   nmi->mac_addr_t);
	}

	ipa_client_db_mapping_add(nmi, vlan_id, addr, NULL, NULL);

	IPA_BE_DBG("%px: mapping established addr=%s vlan=%d MAC %pM\n",
		   nmi, ipa_ip_to_str((uint32_t *)nmi->address, addr_str, sizeof(addr_str)),
		   vlan_id, nmi->mac_addr_t);
	return nmi;
}

int ipa_be_mapping_deref_and_delete(ip_addr_t addr, bool lan2lan, int *out_rt_hdl)
{
	ipa_db_mapping_hash_t hash_index, mac_hash_index;
	struct ipa_clientdb_mapping_instance *mi;
	int ref_count = -1;
	char addr_str[IPA_IP_STR_BUFLEN];

	if (out_rt_hdl)
		*out_rt_hdl = -1;

	IPA_BE_DBG("Deleting mapping for addr=%s\n", ipa_ip_to_str(addr, addr_str, sizeof(addr_str)));
	hash_index = ipa_db_mapping_generate_hash_index(addr, 0);

	mutex_lock(&ipa_client_db_lock);

	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		if (is_ip_addr_equal(mi->address, addr)) {
			if (lan2lan) {
				if (atomic_read(&mi->lan2lan_info.ref_count) > 0)
					atomic_dec(&mi->lan2lan_info.ref_count);
			}
			else {
				if (atomic_read(&mi->lan2wan_info.ref_count) > 0)
				atomic_dec(&mi->lan2wan_info.ref_count);
			}

			IPA_BE_DBG("Ref count now l2l: %d, l2w: %d\n", atomic_read(&mi->lan2lan_info.ref_count), atomic_read(&mi->lan2wan_info.ref_count));
			ref_count = atomic_read(&mi->lan2lan_info.ref_count) + atomic_read(&mi->lan2wan_info.ref_count);

			if (ref_count == 0) {
				if (out_rt_hdl)
					*out_rt_hdl = lan2lan ? mi->lan2lan_info.rt_hdl : mi->lan2wan_info.rt_hdl;
				// Remove from IP-based hash table
				if (mi->hash_prev)
					mi->hash_prev->hash_next = mi->hash_next;
				else
					ipa_db_mapping_table[hash_index] = mi->hash_next;

				if (mi->hash_next)
					mi->hash_next->hash_prev = mi->hash_prev;

				ipa_db_mapping_table_lengths[hash_index]--;

				// Remove from MAC-based hash table if MAC is available
				if (!ipa_be_is_zero_mac(mi->mac_addr_t)) {
					mac_hash_index = ipa_db_mapping_generate_mac_hash_index(mi->mac_addr_t, mi->vlan_id);

					if (mi->mac_hash_prev)
						mi->mac_hash_prev->mac_hash_next = mi->mac_hash_next;
					else
						ipa_db_mapping_mac_table[mac_hash_index] = mi->mac_hash_next;

					if (mi->mac_hash_next)
						mi->mac_hash_next->mac_hash_prev = mi->mac_hash_prev;

					IPA_BE_DBG("Removed from MAC hash table at index %d\n", mac_hash_index);
				}

				// Remove from global list
				if (mi->prev)
					mi->prev->next = mi->next;
				else
					ipa_db_mappings = mi->next;

				if (mi->next)
					mi->next->prev = mi->prev;

				kfree(mi);
				atomic_dec(&ipa_client_db_mapping_count);

				IPA_BE_DBG("Deleted Client Db at hash index %d mapping count %d now\n", hash_index, atomic_read(&ipa_client_db_mapping_count));
				ref_count = 0;
			}

			break;
		}
	}

	mutex_unlock(&ipa_client_db_lock);
	return ref_count;
}

/*
 * Atomically reads rt_hdl, hdr_hdl, and proc_ctx_name from the mapping entry
 * and decrements the ref count, all under ipa_client_db_lock.
 *
 * Splitting these two operations leaves a window where a concurrent destroy
 * can free the entry and a new connection for the same IP can reuse it.
 * The late deref would then spuriously decrement the new entry's ref count,
 * potentially triggering a premature cleanup of its IPA handles.
 *
 * Returns the ref count after decrement, or -1 if the entry was not found.
 * Output handles are initialised to -1 / '\0' so callers see safe defaults
 * even when the entry is not found.
 */
int ipa_be_mapping_deref_and_get_handles(ip_addr_t addr, bool lan2lan,
					  int *rt_hdl_out, int *hdr_hdl_out,
					  char *proc_ctx_name_out)
{
	ipa_db_mapping_hash_t hash_index, mac_hash_index;
	struct ipa_clientdb_mapping_instance *mi;
	int ref_count = -1;

	if (rt_hdl_out)
		*rt_hdl_out = -1;
	if (hdr_hdl_out)
		*hdr_hdl_out = -1;
	if (proc_ctx_name_out)
		proc_ctx_name_out[0] = '\0';

	hash_index = ipa_db_mapping_generate_hash_index(addr, 0);

	mutex_lock(&ipa_client_db_lock);

	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		if (!is_ip_addr_equal(mi->address, addr))
			continue;

		/* Read handles while the entry is still live and the lock is held. */
		if (lan2lan) {
			if (rt_hdl_out)
				*rt_hdl_out = mi->lan2lan_info.rt_hdl;
			if (hdr_hdl_out)
				*hdr_hdl_out = mi->lan2lan_info.hdr_hdl;
			if (proc_ctx_name_out && mi->lan2lan_info.proc_ctx_name[0] != '\0')
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
				strscpy(proc_ctx_name_out, mi->lan2lan_info.proc_ctx_name, 32);
#else
				strlcpy(proc_ctx_name_out, mi->lan2lan_info.proc_ctx_name, 32);
#endif
		} else {
			if (rt_hdl_out)
				*rt_hdl_out = mi->lan2wan_info.rt_hdl;
			if (hdr_hdl_out)
				*hdr_hdl_out = mi->lan2wan_info.hdr_hdl;
			if (proc_ctx_name_out && mi->lan2wan_info.proc_ctx_name[0] != '\0')
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
				strscpy(proc_ctx_name_out, mi->lan2wan_info.proc_ctx_name, 32);
#else
				strlcpy(proc_ctx_name_out, mi->lan2wan_info.proc_ctx_name, 32);
#endif
		}

		/* Decrement ref count (mirrors ipa_be_mapping_deref_and_delete). */
		if (lan2lan) {
			if (atomic_read(&mi->lan2lan_info.ref_count) > 0)
				atomic_dec(&mi->lan2lan_info.ref_count);
		} else {
			if (atomic_read(&mi->lan2wan_info.ref_count) > 0)
				atomic_dec(&mi->lan2wan_info.ref_count);
		}

		IPA_BE_DBG("Ref count now l2l: %d, l2w: %d\n",
			   atomic_read(&mi->lan2lan_info.ref_count),
			   atomic_read(&mi->lan2wan_info.ref_count));

		ref_count = atomic_read(&mi->lan2lan_info.ref_count) +
			    atomic_read(&mi->lan2wan_info.ref_count);

		if (ref_count == 0) {
			if (mi->hash_prev)
				mi->hash_prev->hash_next = mi->hash_next;
			else
				ipa_db_mapping_table[hash_index] = mi->hash_next;
			if (mi->hash_next)
				mi->hash_next->hash_prev = mi->hash_prev;
			ipa_db_mapping_table_lengths[hash_index]--;

			if (!ipa_be_is_zero_mac(mi->mac_addr_t)) {
				mac_hash_index = ipa_db_mapping_generate_mac_hash_index(
						mi->mac_addr_t, mi->vlan_id);
				if (mi->mac_hash_prev)
					mi->mac_hash_prev->mac_hash_next = mi->mac_hash_next;
				else
					ipa_db_mapping_mac_table[mac_hash_index] = mi->mac_hash_next;
				if (mi->mac_hash_next)
					mi->mac_hash_next->mac_hash_prev = mi->mac_hash_prev;
			}

			if (mi->prev)
				mi->prev->next = mi->next;
			else
				ipa_db_mappings = mi->next;
			if (mi->next)
				mi->next->prev = mi->prev;

			kfree(mi);
			atomic_dec(&ipa_client_db_mapping_count);
			IPA_BE_DBG("Deleted Client Db at hash index %d mapping count %d now\n",
				   hash_index, atomic_read(&ipa_client_db_mapping_count));
		}
		break;
	}

	mutex_unlock(&ipa_client_db_lock);
	return ref_count;
}

static int ipa_ipv4_header(char *name)
{
	struct ipa_ioc_get_hdr hdr;
	int ret;

	if (!name) {
		IPA_BE_ERR("Invalid header name\n");
		return -EINVAL;
	}

	IPA_BE_DBG("Entry: looking up hdr '%s'\n", name);

	memset(&hdr, 0, sizeof(hdr));
	memcpy(hdr.name, name, sizeof(hdr.name));
	hdr.name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

	ret = ipa_get_hdr(&hdr);
	if (ret) {
		IPA_BE_ERR("ipa_get_hdr failed for '%s', ret=%d\n", name, ret);
		return -EFAULT;
	}

	IPA_BE_DBG("Got hdr hdl %u for '%s'\n", hdr.hdl, name);
	return (int)hdr.hdl;
}

static int ipa_ipv4_vlan_header(
	struct ipa_ipv4_rule_create_msg v4_msg,
	int vlan_id,
	char *name)
{
	int handle = 0;
	struct ipa_ioc_add_hdr *pHeaderDescriptor = NULL;
	struct ipa_ioc_copy_hdr sCopyHeader = {0};
	int size = 0;
	int hdr_len = 18;

	if (!name) {
		IPA_BE_ERR("Invalid name parameter\n");
		return -EINVAL;
	}

	IPA_BE_DBG("Entry\n");
	size = sizeof(struct ipa_ioc_add_hdr) + (1 * sizeof(struct ipa_hdr_add));
	pHeaderDescriptor = (struct ipa_ioc_add_hdr *)kzalloc(size, GFP_KERNEL);
	if (pHeaderDescriptor == NULL)
	{
		IPA_BE_ERR("calloc failed to allocate pHeaderDescriptor\n");
		return -EFAULT;
	}

	pHeaderDescriptor->commit = true;
	pHeaderDescriptor->num_hdrs = 1;

	memcpy(&sCopyHeader.name, name,
		 sizeof(sCopyHeader.name));

	if (ipa3_copy_hdr((struct ipa_ioc_copy_hdr *)&sCopyHeader)) {
			IPA_BE_ERR("Copy header failed\n");
			handle = -EFAULT;
			kfree(pHeaderDescriptor);
			return handle;
	}
	IPA_BE_DBG("header length: %d, partial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);
	hdr_len = sCopyHeader.hdr_len;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	strscpy(pHeaderDescriptor->hdr[0].name, V4_LAN_ROUTE_TABLE_NAME, sizeof(pHeaderDescriptor->hdr[0].name));
#else
	strlcpy(pHeaderDescriptor->hdr[0].name, V4_LAN_ROUTE_TABLE_NAME, sizeof(pHeaderDescriptor->hdr[0].name));
#endif

	pHeaderDescriptor->hdr[0].name[IPA_RESOURCE_NAME_MAX-1] = '\0';

	memcpy(pHeaderDescriptor->hdr[0].hdr,
					sCopyHeader.hdr,
					pHeaderDescriptor->hdr[0].hdr_len);

	pHeaderDescriptor->hdr[0].hdr_len = hdr_len;
	pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
	pHeaderDescriptor->hdr[0].hdr_hdl = -1;
	pHeaderDescriptor->hdr[0].is_partial = sCopyHeader.is_partial;
	pHeaderDescriptor->hdr[0].status = -1;

	pHeaderDescriptor->hdr[0].hdr[hdr_len - 3] = (uint8_t)vlan_id & 0xFF;
	pHeaderDescriptor->hdr[0].hdr[hdr_len - 4] = (uint8_t)(vlan_id >> 8) & 0xFF;
	memset(pHeaderDescriptor->hdr[0].name, 0,
					 sizeof(pHeaderDescriptor->hdr[0].name));
	snprintf(pHeaderDescriptor->hdr[0].name, sizeof(pHeaderDescriptor->hdr[0].name),
		"ath12_ipv4_vlan%d", vlan_id);

	if (ipa3_add_hdr_usr(
			(struct ipa_ioc_add_hdr *)pHeaderDescriptor, true)) {
			handle = -EFAULT;
			kfree(pHeaderDescriptor);
			return handle;
	}

	handle = pHeaderDescriptor->hdr[0].hdr_hdl;
	IPA_BE_DBG("Installed hdr proc ctx: hdl %d\n", handle);

	kfree(pHeaderDescriptor);
	return handle;
}


/**
 * get_bridge_mac - Copy MAC address of interface into caller's buffer
 * @ifindex: Interface index (from ip link show)
 * @mac:     Pointer to caller's buffer (mac_addr_t)
 *
 * Returns 0 on success, negative errno on failure.
 */
static int get_bridge_mac(int ifindex, mac_addr_t mac)
{
	struct net_device *dev;
	int ret = 0;

	dev = dev_get_by_index(&init_net, ifindex);
	if (!dev)
		return -ENODEV;

	if (!dev->dev_addr) {
		ret = -EADDRNOTAVAIL;
		goto out;
	}

	memcpy(mac, dev->dev_addr, ETH_ALEN);

out:
	dev_put(dev);
	return ret;
}


static int ipa_eth_hdr_init(mac_addr_t client_mac, char *name, enum ipa_ip_type ip_type,
		int flow_interface_num, int return_interface_num, 
		int flow_top_interface_num, int return_top_interface_num, uint32_t vlan_tag,
		int eth_bh)
{
	int handle = 0, len, res = 0;
	static int header_name_count;
	char index[ETH_IFACE_INDEX_LEN];
	struct ipa_ioc_copy_hdr sCopyHeader = {0};
	struct ipa_ioc_add_hdr *pHeaderDescriptor = NULL;
	int bridge_if_num = 0, client_if_num = 0;
	mac_addr_t bridge_mac = {0};
	const char *hdr_name_suffix;

	IPA_BE_DBG("Received Client MAC %pM\n", client_mac);

	if (ipa_be_is_zero_mac(client_mac)) {
		IPA_BE_ERR("Invalid client MAC\n");
		return -EINVAL;
	}

	/* Check if header already exists for this MAC, VLAN and IP type combination */
	handle = ipa_be_lookup_hdr_handle(client_mac, vlan_tag, ip_type);
	if (handle != -1) {
		/* Header exists, increment reference count and return existing handle */
		ipa_be_insert_hdr(client_mac, vlan_tag, ip_type, handle);
		IPA_BE_DBG("Reusing existing header handle %d for MAC %pM VLAN 0x%x ip_type %d\n",
			   handle, client_mac, vlan_tag, ip_type);
		return handle;
	}

	if (flow_interface_num == flow_top_interface_num) {
		bridge_if_num = return_top_interface_num;
		client_if_num = return_interface_num;
	} else if (return_interface_num == return_top_interface_num) {
		bridge_if_num = flow_top_interface_num;
		client_if_num = flow_interface_num;
	} else if (ipa_be_iface_is_bridge(flow_top_interface_num)) {
		bridge_if_num = flow_top_interface_num;
		client_if_num = flow_interface_num;
	} else if (ipa_be_iface_is_bridge(return_top_interface_num)) {
		bridge_if_num = return_top_interface_num;
		client_if_num = return_interface_num;
	} else {
		IPA_BE_ERR("Unexpected topology: flow(%d,%d) return(%d,%d), no bridge/client iface match\n",
			   flow_interface_num, flow_top_interface_num,
			   return_interface_num, return_top_interface_num);
		return -EINVAL;
	}
	IPA_BE_DBG("Bridge iface number %d client_if_num %d\n",
		   bridge_if_num, client_if_num);

	if (get_bridge_mac(bridge_if_num, bridge_mac) == 0)
		IPA_BE_DBG("Bridge MAC: %pM\n", bridge_mac);
	else
		IPA_BE_DBG("Failed to get bridge MAC for ifindex %d\n",
			   bridge_if_num);

	memcpy(sCopyHeader.name, name, sizeof(sCopyHeader.name));

	if (ipa3_copy_hdr(&sCopyHeader)) {
		IPA_BE_ERR("Copy header failed\n");
		return -EFAULT;
	}

	len = sizeof(struct ipa_ioc_add_hdr) + sizeof(struct ipa_hdr_add);
	pHeaderDescriptor = kzalloc(len, GFP_KERNEL);
	if (!pHeaderDescriptor) {
		IPA_BE_ERR("Failed to allocate pHeaderDescriptor\n");
		return -ENOMEM;
	}

	IPA_BE_DBG("header length: %d, partial: %d\n",
		   sCopyHeader.hdr_len, sCopyHeader.is_partial);
	IPA_BE_DBG("header eth2_ofst_valid: %d, eth2_ofst: %d\n",
		   sCopyHeader.is_eth2_ofst_valid, sCopyHeader.eth2_ofst);

	if (sCopyHeader.hdr_len > IPA_HDR_MAX_SIZE) {
		IPA_BE_ERR("Header oversize\n");
		res = -EFAULT;
		goto fail;
	}
	memcpy(pHeaderDescriptor->hdr[0].hdr, sCopyHeader.hdr,
	       sCopyHeader.hdr_len);

	if (sCopyHeader.is_eth2_ofst_valid)
		memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst],
		       client_mac, IPA_MAC_ADDR_SIZE);

	if (!ipa_be_is_zero_mac(bridge_mac)) {
		memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
						      IPA_MAC_ADDR_SIZE],
		       bridge_mac, IPA_MAC_ADDR_SIZE);
		IPA_BE_DBG("Device is in bridge mode %pM\n", bridge_mac);
	}

	/* Insert 802.1Q tag when needed. Template is 14B (plain Eth) or 18B
	 * (already vlan_mode): grow to 18B if plain, then fill TCI.
	 */
	if (vlan_tag != 0 && vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED) {
	    if (!sCopyHeader.is_eth2_ofst_valid) {
		IPA_BE_ERR("vlan_tag=0x%08x but eth2_ofst invalid; frame will be untagged\n",
			   vlan_tag);
	    } else {
		uint16_t vlan_tci = htons((uint16_t)(vlan_tag & 0xFFFF));
		int et_pos = sCopyHeader.eth2_ofst + 2 * IPA_MAC_ADDR_SIZE;
		uint16_t tpid_at_et;

		memcpy(&tpid_at_et, &pHeaderDescriptor->hdr[0].hdr[et_pos],
		       sizeof(tpid_at_et));

		if (tpid_at_et != htons(ETH_P_8021Q)) {
			/* Open 4B gap for TPID+TCI. */
			uint16_t tpid = htons(ETH_P_8021Q);
			size_t new_hdr_len = sCopyHeader.hdr_len + 4;
			size_t tail_len;

			if (et_pos < 0 || (size_t)et_pos > sCopyHeader.hdr_len) {
				IPA_BE_ERR("VLAN insertion offset %d exceeds header length %u\n",
					   et_pos, sCopyHeader.hdr_len);
				res = -EFAULT;
				goto fail;
			}
			tail_len = sCopyHeader.hdr_len - et_pos;

			if (new_hdr_len > IPA_HDR_MAX_SIZE) {
				IPA_BE_ERR("VLAN growth would exceed IPA_HDR_MAX_SIZE\n");
				res = -EFAULT;
				goto fail;
			}
			memmove(&pHeaderDescriptor->hdr[0].hdr[et_pos + 4],
				&pHeaderDescriptor->hdr[0].hdr[et_pos], tail_len);
			memcpy(&pHeaderDescriptor->hdr[0].hdr[et_pos],
			       &tpid, sizeof(tpid));
			sCopyHeader.hdr_len = new_hdr_len;
			IPA_BE_DBG("Grown eth hdr to 18B for VLAN insertion\n");
		}

		/* Fill TCI. */
		memcpy(&pHeaderDescriptor->hdr[0].hdr[et_pos + 2],
		       &vlan_tci, sizeof(vlan_tci));

		/* Mark L2 type 802.1Q (also needed on eth_bh where .type isn't copied). */
		sCopyHeader.type = IPA_HDR_L2_802_1Q;

		IPA_BE_DBG("Wrote 802.1Q TCI=0x%04x, hdr_len=%u\n",
			   ntohs(vlan_tci), sCopyHeader.hdr_len);
	    }
	}

	pHeaderDescriptor->commit = true;
	pHeaderDescriptor->num_hdrs = 1;

	snprintf(index, sizeof(index), "%d_", client_if_num);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	strscpy(pHeaderDescriptor->hdr[0].name, index,
		sizeof(pHeaderDescriptor->hdr[0].name));
#else
	strlcpy(pHeaderDescriptor->hdr[0].name, index,
		sizeof(pHeaderDescriptor->hdr[0].name));
#endif
	pHeaderDescriptor->hdr[0].name[IPA_RESOURCE_NAME_MAX-1] = '\0';

	/* Select appropriate header name suffix based on IP type */
	if (eth_bh) {
		hdr_name_suffix = (ip_type == IPA_IP_v4) ? IPA_WAN_PARTIAL_HDR_NAME_v4 : IPA_WAN_PARTIAL_HDR_NAME_v6;
	} else {
		hdr_name_suffix = (ip_type == IPA_IP_v4) ? IPA_ETH_HDR_NAME_v4 : IPA_ETH_HDR_NAME_v6;
	}

	if (strlcat(pHeaderDescriptor->hdr[0].name, hdr_name_suffix,
		    sizeof(pHeaderDescriptor->hdr[0].name)) >=
	    IPA_RESOURCE_NAME_MAX) {
		IPA_BE_ERR("Header name construction failed, exceed length (%zu)\n",
			   strlen(pHeaderDescriptor->hdr[0].name));
		res = -EFAULT;
		goto fail;
	}
	/* Add VLAN ID to header name if VLAN tag is provided */
	if (vlan_tag != 0 && vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED) {
		uint16_t vlan_id = vlan_tag & 0x0FFF;  /* Extract VLAN ID from lower 12 bits */
		snprintf(index, sizeof(index), "_%d", vlan_id);
		if (strlcat(pHeaderDescriptor->hdr[0].name, index,
			    sizeof(pHeaderDescriptor->hdr[0].name)) >=
		    IPA_RESOURCE_NAME_MAX) {
			IPA_BE_ERR("Header name construction failed, exceed length (%zu)\n",
				   strlen(pHeaderDescriptor->hdr[0].name));
			res = -EFAULT;
			goto fail;
		}
	}

	header_name_count++;
	snprintf(index, sizeof(index), "_%d", header_name_count);
	if (strlcat(pHeaderDescriptor->hdr[0].name, index,
		    sizeof(pHeaderDescriptor->hdr[0].name)) >=
	    IPA_RESOURCE_NAME_MAX) {
		IPA_BE_ERR("Header name construction failed, exceed length (%zu)\n",
			   strlen(pHeaderDescriptor->hdr[0].name));
		res = -EFAULT;
		goto fail;
	}

	pHeaderDescriptor->hdr[0].hdr_len = sCopyHeader.hdr_len;
	pHeaderDescriptor->hdr[0].hdr_hdl = -1;
	pHeaderDescriptor->hdr[0].is_partial = 0;
	pHeaderDescriptor->hdr[0].status = -1;

	if (!eth_bh)
		pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
	else if (sCopyHeader.type == IPA_HDR_L2_802_1Q)
		/* eth_bh normally leaves .type as NONE; keep 802.1Q if we tagged. */
		pHeaderDescriptor->hdr[0].type = IPA_HDR_L2_802_1Q;

	if (ipa3_add_hdr_usr(pHeaderDescriptor, true)) {
		res = -EFAULT;
		goto fail;
	}

	handle = pHeaderDescriptor->hdr[0].hdr_hdl;
	IPA_BE_DBG("Installed wan hdr hdl %d\n", handle);

	/* Insert the new header into hash table with ref_count = 1 */
	ipa_be_insert_hdr(client_mac, vlan_tag, ip_type, handle);

fail:
	kfree(pHeaderDescriptor);
	return res ? res : handle;
}

static int ipa_ipv6_vlan_header(
	struct ipa_ipv6_rule_create_msg v6_msg,
	int vlan_id,
	char *name)
{
	int handle = 0;
	struct ipa_ioc_add_hdr *pHeaderDescriptor = NULL;
	struct ipa_ioc_copy_hdr sCopyHeader = {0};
	int size = 0;
	int hdr_len = 18;

	if (!name) {
		IPA_BE_ERR("Invalid name parameter\n");
		return -EINVAL;
	}

	IPA_BE_DBG("Entry\n");
	size = sizeof(struct ipa_ioc_add_hdr) + (1 * sizeof(struct ipa_hdr_add));
	pHeaderDescriptor = (struct ipa_ioc_add_hdr *)kzalloc(size, GFP_KERNEL);
	if (pHeaderDescriptor == NULL)
	{
		IPA_BE_ERR("calloc failed to allocate pHeaderDescriptor\n");
		return -EFAULT;
	}

	pHeaderDescriptor->commit = true;
	pHeaderDescriptor->num_hdrs = 1;

	memcpy(&sCopyHeader.name, name,
		 sizeof(sCopyHeader.name));

	if (ipa3_copy_hdr((struct ipa_ioc_copy_hdr *)&sCopyHeader)) {
			IPA_BE_ERR("Copy header failed\n");
			handle = -EFAULT;
			kfree(pHeaderDescriptor);
			return handle;
	}
	IPA_BE_DBG("header length: %d, partial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);
	hdr_len = sCopyHeader.hdr_len;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	strscpy(pHeaderDescriptor->hdr[0].name, V4_LAN_ROUTE_TABLE_NAME, sizeof(pHeaderDescriptor->hdr[0].name));
#else
	strlcpy(pHeaderDescriptor->hdr[0].name, V4_LAN_ROUTE_TABLE_NAME, sizeof(pHeaderDescriptor->hdr[0].name));
#endif

	pHeaderDescriptor->hdr[0].name[IPA_RESOURCE_NAME_MAX-1] = '\0';

	memcpy(pHeaderDescriptor->hdr[0].hdr,
					sCopyHeader.hdr,
					pHeaderDescriptor->hdr[0].hdr_len);

	pHeaderDescriptor->hdr[0].hdr_len = hdr_len;
	pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
	pHeaderDescriptor->hdr[0].hdr_hdl = -1;
	pHeaderDescriptor->hdr[0].is_partial = sCopyHeader.is_partial;
	pHeaderDescriptor->hdr[0].status = -1;

	pHeaderDescriptor->hdr[0].hdr[hdr_len - 3] = (uint8_t)vlan_id & 0xFF;
	pHeaderDescriptor->hdr[0].hdr[hdr_len - 4] = (uint8_t)(vlan_id >> 8) & 0xFF;
	memset(pHeaderDescriptor->hdr[0].name, 0,
					 sizeof(pHeaderDescriptor->hdr[0].name));
	snprintf(pHeaderDescriptor->hdr[0].name, sizeof(pHeaderDescriptor->hdr[0].name),
		"ath12_ipv6_vlan%d", vlan_id);

	if (ipa3_add_hdr_usr(
			(struct ipa_ioc_add_hdr *)pHeaderDescriptor, true)) {
			handle = -EFAULT;
			kfree(pHeaderDescriptor);
			return handle;
	}

	handle = pHeaderDescriptor->hdr[0].hdr_hdl;
	IPA_BE_DBG("Installed hdr proc ctx: hdl %d\n", handle);

	kfree(pHeaderDescriptor);
	return handle;
}

static int ipa_ipv6_header(char *name)
{
	struct ipa_ioc_get_hdr hdr;
	int ret;

	if (!name) {
		IPA_BE_ERR("Invalid header name\n");
		return -EINVAL;
	}

	IPA_BE_DBG("Entry: looking up hdr '%s'\n", name);

	memset(&hdr, 0, sizeof(hdr));
	memcpy(hdr.name, name, sizeof(hdr.name));
	hdr.name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

	ret = ipa_get_hdr(&hdr);
	if (ret) {
		IPA_BE_ERR("ipa_get_hdr failed for '%s', ret=%d\n", name, ret);
		return -EFAULT;
	}

	IPA_BE_DBG("Got hdr hdl %u for '%s'\n", hdr.hdl, name);
	return (int)hdr.hdl;
}


static int ipa_ipv4_header_proc_ctx(
	struct ipa_ipv4_rule_create_msg v4_msg,
	int* hdr_hdl,
	char *name,
	char *proc_ctx_name_out,
	mac_addr_t mac,
	int is_ret,
	struct ipa_sw_producer_cookie *cookie)
{
	int handle = 0;
	int egress_vlan_id = 0, ingress_vlan_id = 0, client_vlan_id = 0;
	char client_mac_vlan_str[32];
	struct ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	struct ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	int size = 0;

	IPA_BE_DBG("ECMIPA entry ipa_ipv4_header_proc_ctx \n");
	/* vlan is the last 12 bits of vlan tag*/
	if (v4_msg.vlan_primary_rule.egress_vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED)
	{
		egress_vlan_id = v4_msg.vlan_primary_rule.egress_vlan_tag & 0x3FF;
	}
	if (v4_msg.vlan_primary_rule.ingress_vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED)
	{
		ingress_vlan_id = v4_msg.vlan_primary_rule.ingress_vlan_tag & 0x3FF;
	}
	/*
	 * Select the VLAN id of the client this route delivers to.
	 * flow client (is_ret == false) <-> ingress_vlan_tag,
	 * return client (is_ret == true) <-> egress_vlan_tag.
	 */
	client_vlan_id = is_ret ? egress_vlan_id : ingress_vlan_id;
	IPA_BE_DBG("ECMIPA egress_vlan_id 0x%x  ingress_vlan_id 0x%x client_vlan_id 0x%x hdr_name %s\n", egress_vlan_id, ingress_vlan_id, client_vlan_id, name);

	snprintf(client_mac_vlan_str, sizeof(client_mac_vlan_str), "%02x%02x%02x%02x%02x%02x_%d",
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
			client_vlan_id);

	/* Store the proc_ctx name for later cleanup */
	if (proc_ctx_name_out) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(proc_ctx_name_out, client_mac_vlan_str, 32);
#else
		strlcpy(proc_ctx_name_out, client_mac_vlan_str, 32);
#endif

	}

	handle = ipa_be_lookup_handle(client_mac_vlan_str);
	if (-1 != handle)
	{
		// connection for this client exists, only increase ref count
		ipa_be_insert_proc_ctx(client_mac_vlan_str, handle);
		return handle;
	}

	if (client_vlan_id)
	{
		*hdr_hdl = ipa_ipv4_vlan_header(v4_msg,  client_vlan_id, name);
	}
	else
	{
		*hdr_hdl = ipa_ipv4_header(name);
	}

	size = sizeof(struct ipa_ioc_add_hdr_proc_ctx) + sizeof(struct ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (struct ipa_ioc_add_hdr_proc_ctx*)kzalloc(size, GFP_KERNEL);
	if (hdr_proc_ctx_table == NULL)
	{
		IPA_BE_ERR("Failed to allocate memory.\n");
		return IPA_TX_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_ETHII_TO_ETHII_EX_DST;
	hdr_proc_ctx->hdr_hdl = *hdr_hdl;

	if (client_vlan_id)
	{
		hdr_proc_ctx->generic_params.output_ethhdr_negative_offset = 18;
	}
	else
	{
		hdr_proc_ctx->generic_params.output_ethhdr_negative_offset = 14;
	}
	/*
	 * input_ethhdr_negative_offset is intentionally left 0 (zero-initialised
	 * by kzalloc/memset above).  ipa_backend operates in IPAv7 ETH traffic
	 * mode where the packet pointer already points at the Ethernet header.
	 * The proc_ctx must overwrite the existing ETH header in-place (offset 0
	 * from the packet start), not write before it as would be required in IP
	 * traffic mode (where the ETH header is stripped and a negative offset
	 * from the IP header start is needed).
	 */

	IPA_BE_DBG("input_ethhdr_negative_offset %d, output_ethhdr_negative_offset %d, type: %d\n",
	hdr_proc_ctx->generic_params.input_ethhdr_negative_offset,
	hdr_proc_ctx->generic_params.output_ethhdr_negative_offset,
	hdr_proc_ctx->type);

	/*
	 * SW producer cookie is supported only on HW v7.0 or later.
	 * For older HW fall back to legacy mode with cookie disabled.
	 */
	if (cookie && cookie->raw != 0) {
		if (ipa_get_hw_type() >= IPA_HW_v7_0) {
			hdr_proc_ctx->is_cookie_valid = 1;
			hdr_proc_ctx->cookie_params = cookie->cookie_hw;
		} else {
			IPA_BE_DBG("HW < v7.0: SW producer cookie not supported, falling back to legacy (cookie disabled)\n");
		}
	}

	if (ipa3_add_hdr_proc_ctx(
			(struct ipa_ioc_add_hdr_proc_ctx *)hdr_proc_ctx_table, true)) {
			handle = -EFAULT;
			kfree(hdr_proc_ctx_table);
			return handle;
	}

	handle = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPA_BE_DBG("Installed hdr proc ctx: hdl %d\n", handle);

	/* Insert into hash table with ref_count = 1 */
	ipa_be_insert_proc_ctx(client_mac_vlan_str, handle);

	kfree(hdr_proc_ctx_table);
	return handle;
}

static int ipa_ipv6_header_proc_ctx(
	struct ipa_ipv6_rule_create_msg v6_msg,
	int* hdr_hdl,
	char *name,
	char *proc_ctx_name_out,
	mac_addr_t mac,
	int is_ret,
	struct ipa_sw_producer_cookie *cookie)
{
	int handle = 0;
	int egress_vlan_id = 0, ingress_vlan_id = 0, client_vlan_id = 0;
	char client_mac_vlan_str[32];
	struct ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	struct ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	int size = 0;

	IPA_BE_DBG("ECMIPA entry ipa_ipv6_header_proc_ctx \n");
	/* vlan is the last 12 bits of vlan tag */
	if (v6_msg.vlan_primary_rule.egress_vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED)
	{
		egress_vlan_id = v6_msg.vlan_primary_rule.egress_vlan_tag & 0x3FF;
	}
	if (v6_msg.vlan_primary_rule.ingress_vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED)
	{
		ingress_vlan_id = v6_msg.vlan_primary_rule.ingress_vlan_tag & 0x3FF;
	}
	/*
	 * Select the VLAN id of the client this route delivers to.
	 * flow client (is_ret == false) <-> ingress_vlan_tag,
	 * return client (is_ret == true) <-> egress_vlan_tag.
	 */
	client_vlan_id = is_ret ? egress_vlan_id : ingress_vlan_id;
	IPA_BE_DBG("ECMIPA egress_vlan_id 0x%x  ingress_vlan_id 0x%x client_vlan_id 0x%x hdr_name %s\n", egress_vlan_id, ingress_vlan_id, client_vlan_id, name);

	snprintf(client_mac_vlan_str, sizeof(client_mac_vlan_str), "%02x%02x%02x%02x%02x%02x_%d",
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
			client_vlan_id);

	/* Store the proc_ctx name for later cleanup */
	if (proc_ctx_name_out) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(proc_ctx_name_out, client_mac_vlan_str, 32);
#else
		strlcpy(proc_ctx_name_out, client_mac_vlan_str, 32);
#endif
	}

	handle = ipa_be_lookup_handle(client_mac_vlan_str);
	if (-1 != handle)
	{
		// connection for this client exists, only increase ref count
		ipa_be_insert_proc_ctx(client_mac_vlan_str, handle);
		return handle;
	}

	if (client_vlan_id)
	{
		*hdr_hdl = ipa_ipv6_vlan_header(v6_msg,  client_vlan_id, name);
	}
	else
	{
		*hdr_hdl = ipa_ipv6_header(name);
	}

	size = sizeof(struct ipa_ioc_add_hdr_proc_ctx) + sizeof(struct ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (struct ipa_ioc_add_hdr_proc_ctx*)kzalloc(size, GFP_KERNEL);
	if (hdr_proc_ctx_table == NULL)
	{
		IPA_BE_ERR("Failed to allocate memory.\n");
		return IPA_TX_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_ETHII_TO_ETHII_EX_DST;
	hdr_proc_ctx->hdr_hdl = *hdr_hdl;

	if (client_vlan_id)
	{
		hdr_proc_ctx->generic_params.output_ethhdr_negative_offset = 18;
	}
	else
	{
		hdr_proc_ctx->generic_params.output_ethhdr_negative_offset = 14;
	}
	/*
	 * input_ethhdr_negative_offset is intentionally left 0 (zero-initialised
	 * by kzalloc/memset above).  ipa_backend operates in IPAv7 ETH traffic
	 * mode where the packet pointer already points at the Ethernet header.
	 * The proc_ctx must overwrite the existing ETH header in-place (offset 0
	 * from the packet start), not write before it as would be required in IP
	 * traffic mode (where the ETH header is stripped and a negative offset
	 * from the IP header start is needed).
	 */

	IPA_BE_DBG("input_ethhdr_negative_offset %d, output_ethhdr_negative_offset %d, type: %d\n",
	hdr_proc_ctx->generic_params.input_ethhdr_negative_offset,
	hdr_proc_ctx->generic_params.output_ethhdr_negative_offset,
	hdr_proc_ctx->type);

	/*
	 * SW producer cookie is supported only on HW v7.0 or later.
	 * For older HW fall back to legacy mode with cookie disabled.
	 */
	if (cookie && cookie->raw != 0) {
		if (ipa_get_hw_type() >= IPA_HW_v7_0) {
			hdr_proc_ctx->is_cookie_valid = 1;
			hdr_proc_ctx->cookie_params = cookie->cookie_hw;
		} else {
			IPA_BE_DBG("HW < v7.0: SW producer cookie not supported, falling back to legacy (cookie disabled)\n");
		}
	}

	if (ipa3_add_hdr_proc_ctx(
			(struct ipa_ioc_add_hdr_proc_ctx *)hdr_proc_ctx_table, true)) {
			handle = -EFAULT;
			kfree(hdr_proc_ctx_table);
			return handle;
	}

	handle = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPA_BE_DBG("Installed hdr proc ctx: hdl %d\n", handle);

	ipa_be_insert_proc_ctx(client_mac_vlan_str, handle);

	kfree(hdr_proc_ctx_table);
	return handle;
}

/**
 * ipa_eth_header_proc_ctx() - Create an eth header processing context
 * @hdr_hdl: Pointer to header handle
 * @name: Header name (unused, kept for compatibility)
 * @mac: Client MAC address for generating proc_ctx name
 * @vlan_tag: VLAN tag for generating proc_ctx name, or IPA_VLAN_ID_NOT_CONFIGURED/0
 *            when the client has no VLAN
 * @ip_type: IP family of @hdr_hdl, part of the proc_ctx name
 * @proc_ctx_name_out: Output buffer for proc_ctx name
 *
 * This function creates a header processing context wrapping an eth header,
 * used for both VLAN and non-VLAN clients so that every LAN-side/WAN-side
 * route rule references its header the same way. Cached per MAC + VLAN +
 * IP type, since the eth header's EtherType is IP specific.
 *
 * Return: Processing context handle on success, negative errno on failure
 */
static int ipa_eth_header_proc_ctx(
	int* hdr_hdl,
	char *name,
	mac_addr_t mac,
	uint32_t vlan_tag,
	enum ipa_ip_type ip_type,
	char *proc_ctx_name_out,
	struct ipa_sw_producer_cookie *cookie)
{
	int handle = 0;
	struct ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	struct ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	int size = 0;
	char client_mac_vlan_str[32];
	const char *ip_str;

	IPA_BE_DBG("ECMIPA entry ipa_eth_header_proc_ctx \n");

	if (ip_type == IPA_IP_v4) {
		ip_str = "v4";
	} else if (ip_type == IPA_IP_v6) {
		ip_str = "v6";
	} else {
		IPA_BE_ERR("Invalid ip_type %d\n", ip_type);
		return -EINVAL;
	}

	/* Generate proc_ctx name from MAC, VLAN and IP type. Use a distinct "novlan"
	 * token for clients with no VLAN configured rather than folding them
	 * into VLAN ID 0, which is itself a valid, distinct VLAN ID.
	 */
	if (vlan_tag != 0 && vlan_tag != IPA_VLAN_ID_NOT_CONFIGURED) {
		int vlan_id = vlan_tag & 0x0FFF;  /* Extract VLAN ID from lower 12 bits */

		snprintf(client_mac_vlan_str, sizeof(client_mac_vlan_str), "%02x%02x%02x%02x%02x%02x_%d_%s_l2w",
				mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], vlan_id, ip_str);
	} else {
		snprintf(client_mac_vlan_str, sizeof(client_mac_vlan_str), "%02x%02x%02x%02x%02x%02x_novlan_%s_l2w",
				mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ip_str);
	}

	/* Store the proc_ctx name for later cleanup */
	if (proc_ctx_name_out) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(proc_ctx_name_out, client_mac_vlan_str, 32);
#else
		strlcpy(proc_ctx_name_out, client_mac_vlan_str, 32);
#endif
	}

	/* Check if proc_ctx already exists */
	handle = ipa_be_lookup_handle(client_mac_vlan_str);
	if (-1 != handle) {
		/* Connection for this client exists, only increase ref count */
		ipa_be_insert_proc_ctx(client_mac_vlan_str, handle);
		IPA_BE_DBG("Reusing existing proc_ctx handle %d for %s\n", handle, client_mac_vlan_str);
		return handle;
	}

	size = sizeof(struct ipa_ioc_add_hdr_proc_ctx) + sizeof(struct ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (struct ipa_ioc_add_hdr_proc_ctx*)kzalloc(size, GFP_KERNEL);
	if (hdr_proc_ctx_table == NULL)
	{
		IPA_BE_ERR("Failed to allocate memory.\n");
		return IPA_TX_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_NONE;
	hdr_proc_ctx->hdr_hdl = *hdr_hdl;

	/*
	 * SW producer cookie is supported only on HW v7.0 or later.
	 * For older HW fall back to legacy mode with cookie disabled.
	 */
	if (cookie && cookie->raw != 0) {
		if (ipa_get_hw_type() >= IPA_HW_v7_0) {
			hdr_proc_ctx->is_cookie_valid = 1;
			hdr_proc_ctx->cookie_params = cookie->cookie_hw;
		} else {
			IPA_BE_DBG("HW < v7.0: SW producer cookie not supported, falling back to legacy (cookie disabled)\n");
		}
	}

	if (ipa3_add_hdr_proc_ctx(
			(struct ipa_ioc_add_hdr_proc_ctx *)hdr_proc_ctx_table, true)) {
			handle = -EFAULT;
			kfree(hdr_proc_ctx_table);
			return handle;
	}

	handle = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPA_BE_DBG("Installed hdr proc ctx: hdl %d with name %s\n", handle, client_mac_vlan_str);

	/* Insert into hash table with ref_count = 1 */
	ipa_be_insert_proc_ctx(client_mac_vlan_str, handle);

	kfree(hdr_proc_ctx_table);
	return handle;
}


/* Client VLAN as shown in debugfs; untagged is 0. */
static uint32_t ipa_be_client_vlan(const struct ipa_vlan_rule *vlan, bool is_ret)
{
	uint32_t tag = ipa_be_lan_vlan_tag(vlan, is_ret);

	return tag == IPA_VLAN_ID_NOT_CONFIGURED ? 0 : tag & 0x0FFF;
}

/**
 * ipa_be_update_lan_info_from_rule - Updates the LAN information for a given rule
 *
 * This function updates the LAN information for a given rule in the IPA client database.
 * It takes into account the handle, process context, LAN to LAN flag, header handle, and
 * whether it's a return rule or not.
 *
 * @param rule_msg: The IPv4 rule create message
 * @param hdl: The handle
 * @param proc: The process context
 * @param lan2lan: The LAN to LAN flag
 * @param hdr_hdl: The header handle
 * @param is_ret: Whether it's a return rule or not
 * @param proc_ctx_name: The proc_ctx name for cleanup
 *
 * @return 0 on success, -1 on failure
 */
int ipa_be_update_lan_info_from_rule(struct ipa_ipv4_rule_create_msg *rule_msg, int hdl, int proc,
							  int lan2lan, int hdr_hdl, int is_ret, const char *proc_ctx_name,
							  const char *iface_name, uint32_t iface_num)
{
	IPA_BE_DBG("ECMIPA entry ipa_be_update_lan_info_from_rule hdl %d proc %d lan2lan %d hdr_hdl %d int is_ret %d\n",
		hdl, proc, lan2lan, hdr_hdl, is_ret);
	if (!rule_msg)
		return -1;

	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;
	ip_addr_t key_addr = {0};

	// Compute hash index from rule_msg fields
	if (lan2lan)
	{
		if (is_ret)
		{
			key_addr[0] = rule_msg->tuple.return_ip;
			IPA_BE_DBG("Establish mapping for is_ret (l2l) " IPA_IP_ADDR_DOT_FMT "\n", IPA_IP_ADDR_TO_DOT(key_addr));
		}
		else
		{
			key_addr[0] = rule_msg->tuple.flow_ip;
			IPA_BE_DBG("Establish mapping for (l2l) " IPA_IP_ADDR_DOT_FMT "\n", IPA_IP_ADDR_TO_DOT(key_addr));
		}
	}
	else
	{
		/* LAN2WAN: for downlink (is_ret==1) use return_ip_xlate as the client key */
		if (is_ret)
		{
			key_addr[0] = rule_msg->conn_rule.return_ip_xlate;
			IPA_BE_DBG("Establish mapping for is_ret xlate (l2w) " IPA_IP_ADDR_DOT_FMT "\n", IPA_IP_ADDR_TO_DOT(key_addr));
		}
		else
		{
			key_addr[0] = rule_msg->tuple.flow_ip;
			IPA_BE_DBG("Establish mapping for (l2w) " IPA_IP_ADDR_DOT_FMT "\n", IPA_IP_ADDR_TO_DOT(key_addr));
		}
	}
	hash_index = ipa_db_mapping_generate_hash_index(key_addr, 0);
	IPA_BE_DBG("hash_index: %d\n", hash_index);

	mutex_lock(&ipa_client_db_lock);

	// Traverse the hash chain to find the matching mapping instance
	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		IPA_BE_DBG("mi: %p " IPA_IP_ADDR_DOT_FMT "\n", mi, IPA_IP_ADDR_TO_DOT((uint32_t *)mi->address));
		if (is_ip_addr_equal(mi->address, key_addr)) {

			/* Interface this client is accelerated on. The QoS install
			 * path resolves its TX pipe from here, never from a
			 * caller-supplied dev_name. Name and index are stored
			 * together so the index can never outlive a stale name. */
			if (iface_name && iface_name[0]) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
				strscpy(mi->iface_name, iface_name, sizeof(mi->iface_name));
#else
				strlcpy(mi->iface_name, iface_name, sizeof(mi->iface_name));
#endif
				mi->iface_num = iface_num;
			}

			if (hdl)
				mi->client_vlan = ipa_be_client_vlan(&rule_msg->vlan_primary_rule, is_ret);

			if (lan2lan && hdl)
			{
				// Update lan2lan_info
				mi->lan2lan_info.rt_hdl = hdl;
				mi->lan2lan_info.proc_ctx_hdl = proc;
				mi->lan2lan_info.hdr_hdl = hdr_hdl;
				/* ref_count is now bumped at lookup/alloc time in
				 * ipa_be_client_mapping_add_or_ref(); do not
				 * increment again here.
				 */
				/* Store proc_ctx name for cleanup */
				if (proc_ctx_name) {

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
					strscpy(mi->lan2lan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2lan_info.proc_ctx_name));
#else
					strlcpy(mi->lan2lan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2lan_info.proc_ctx_name));
#endif
				}
			}

			if (!lan2lan && hdl)
			{
				// Update lan2wan_info
				mi->lan2wan_info.rt_hdl = hdl;
				mi->lan2wan_info.proc_ctx_hdl = proc;
				mi->lan2wan_info.hdr_hdl = hdr_hdl;
				/* ref_count is now bumped at lookup/alloc time in
				 * ipa_be_client_mapping_add_or_ref(); do not
				 * increment again here.
				 */
				/* Store proc_ctx name for cleanup */
				if (proc_ctx_name) {

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
					strscpy(mi->lan2wan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2wan_info.proc_ctx_name));
#else
					strlcpy(mi->lan2wan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2wan_info.proc_ctx_name));
#endif
				}
			}

			/* Record hdr_hdl even when hdl (route rule) is 0 -- see ipa_be_update_lan_v6_info_from_rule(). */
			if (hdr_hdl > 0) {
				if (lan2lan) {
					if (!mi->lan2lan_info.hdr_hdl)
						mi->lan2lan_info.hdr_hdl = hdr_hdl;
				} else {
					if (!mi->lan2wan_info.hdr_hdl)
						mi->lan2wan_info.hdr_hdl = hdr_hdl;
				}
			}

			break;
		}
	}

	mutex_unlock(&ipa_client_db_lock);
	if (mi) {
		IPA_BE_DBG("Exit ..new ref count lan2lan %d l2w %d\n", atomic_read(&mi->lan2lan_info.ref_count), atomic_read(&mi->lan2wan_info.ref_count));
	} else {
		IPA_BE_DBG("No matching mapping instance found for update\n");
	}
	return 0;
}

int ipa_be_update_lan_v6_info_from_rule(struct ipa_ipv6_rule_create_msg *rule_msg, int hdl, int proc,
							  int lan2lan, int hdr_hdl, int is_ret, const char *proc_ctx_name,
							  const char *iface_name, uint32_t iface_num)
{
	IPA_BE_DBG("ECMIPA entry ipa_be_update_lan_v6_info_from_rule hdl %d proc %d lan2lan %d hdr_hdl %d int is_ret %d\n",
		hdl, proc, lan2lan, hdr_hdl, is_ret);
	if (!rule_msg)
		return -1;

	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;
	uint32_t *key_ip = NULL;

	// Compute hash index from rule_msg fields
	if (is_ret)
	{
		hash_index = ipa_db_mapping_generate_hash_index((uint32_t *)&rule_msg->tuple.return_ip, 0);
		IPA_BE_DBG("Establish mapping for is_ret %pI6n\n", rule_msg->tuple.return_ip);
	}
	else
	{
		hash_index = ipa_db_mapping_generate_hash_index((uint32_t *)&rule_msg->tuple.flow_ip, 0);
		IPA_BE_DBG("Establish mapping for %pI6n\n", rule_msg->tuple.flow_ip);
	}
	IPA_BE_DBG("hash_index: %d\n", hash_index);

	key_ip = is_ret ? (uint32_t *)&rule_msg->tuple.return_ip : (uint32_t *)&rule_msg->tuple.flow_ip;

	mutex_lock(&ipa_client_db_lock);

	// Traverse the hash chain to find the matching mapping instance
	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		IPA_BE_DBG("mi: %p %pI6n\n", mi, mi->address);
		if (is_ip_addr_equal(mi->address, (uint32_t *)key_ip)) {

			/* Interface this client is accelerated on -- see the v4
			 * counterpart; the QoS install path resolves its TX pipe
			 * from here, never from a caller-supplied dev_name. */
			if (iface_name && iface_name[0]) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
				strscpy(mi->iface_name, iface_name, sizeof(mi->iface_name));
#else
				strlcpy(mi->iface_name, iface_name, sizeof(mi->iface_name));
#endif
				mi->iface_num = iface_num;
			}

			if (hdl)
				mi->client_vlan = ipa_be_client_vlan(&rule_msg->vlan_primary_rule, is_ret);

			if (lan2lan && hdl)
			{
				// Update lan2lan_info
				mi->lan2lan_info.rt_hdl = hdl;
				mi->lan2lan_info.proc_ctx_hdl = proc;
				mi->lan2lan_info.hdr_hdl = hdr_hdl;
				/* ref_count is now bumped at lookup/alloc time in
				 * ipa_be_client_mapping_add_or_ref(); do not
				 * increment again here.
				 */
				/* Store proc_ctx name for cleanup */
				if (proc_ctx_name) {

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
					strscpy(mi->lan2lan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2lan_info.proc_ctx_name));
#else
					strlcpy(mi->lan2lan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2lan_info.proc_ctx_name));
#endif

				}
			}

			if (!lan2lan && hdl)
			{
				// Update lan2wan_info
				mi->lan2wan_info.rt_hdl = hdl;
				mi->lan2wan_info.proc_ctx_hdl = proc;
				mi->lan2wan_info.hdr_hdl = hdr_hdl;
				/* ref_count is now bumped at lookup/alloc time in
				 * ipa_be_client_mapping_add_or_ref(); do not
				 * increment again here.
				 */
				/* Store proc_ctx name for cleanup */
				if (proc_ctx_name) {

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
					strscpy(mi->lan2wan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2wan_info.proc_ctx_name));
#else
					strlcpy(mi->lan2wan_info.proc_ctx_name, proc_ctx_name, sizeof(mi->lan2wan_info.proc_ctx_name));
#endif

				}
			}

			/* hdr_hdl validity is independent of hdl -- record it even when hdl is 0 (route rule failed/deferred), else the QoS catch-all path reads 0 and installs with hdr_ofst 0. */
			if (hdr_hdl > 0) {
				if (lan2lan) {
					if (!mi->lan2lan_info.hdr_hdl)
						mi->lan2lan_info.hdr_hdl = hdr_hdl;
				} else {
					if (!mi->lan2wan_info.hdr_hdl)
						mi->lan2wan_info.hdr_hdl = hdr_hdl;
				}
			}

			break;
		}
	}

	mutex_unlock(&ipa_client_db_lock);
	if (mi) {
		IPA_BE_DBG("Exit ..new ref count lan2lan %d l2w %d\n", atomic_read(&mi->lan2lan_info.ref_count), atomic_read(&mi->lan2wan_info.ref_count));
	} else {
		IPA_BE_DBG("No matching mapping instance found for update\n");
	}
	return 0;
}

int ipa_get_rt_hdl_from_mapping(ip_addr_t addr, bool lan2lan, int *hdr_hdl, int *proc_ctx_hdl, char *proc_ctx_name_out)
{
	ipa_db_mapping_hash_t hash_index;
	struct ipa_clientdb_mapping_instance *mi;
	int rt_hdl = -1;
	char lookup_str[IPA_IP_STR_BUFLEN], entry_str[IPA_IP_STR_BUFLEN];

	/* Initialize output parameters */
	if (hdr_hdl)
		*hdr_hdl = -1;
	if (proc_ctx_hdl)
		*proc_ctx_hdl = -1;
	if (proc_ctx_name_out)
		proc_ctx_name_out[0] = '\0';

	hash_index = ipa_db_mapping_generate_hash_index(addr, 0);
	IPA_BE_DBG("hash_index %d\n", hash_index);

	mutex_lock(&ipa_client_db_lock);

	for (mi = ipa_db_mapping_table[hash_index]; mi != NULL; mi = mi->hash_next) {
		IPA_BE_DBG("try ..\n");
		IPA_BE_DBG("lookup addr=%s  entry addr=%s\n",
			ipa_ip_to_str(addr, lookup_str, sizeof(lookup_str)),
			ipa_ip_to_str((uint32_t *)mi->address, entry_str, sizeof(entry_str)));
		IPA_BE_DBG("before lan2lan_info %d, lan2wan_info %d\n", mi->lan2lan_info.rt_hdl, mi->lan2wan_info.rt_hdl);
		if (is_ip_addr_equal(mi->address, addr)) {
			IPA_BE_DBG("is_ip_addr_equal true lan2lan_info %d, lan2wan_info %d\n", mi->lan2lan_info.rt_hdl, mi->lan2wan_info.rt_hdl);
			if (lan2lan) {
				rt_hdl = mi->lan2lan_info.rt_hdl;
				if (hdr_hdl)
					*hdr_hdl = mi->lan2lan_info.hdr_hdl;
				if (proc_ctx_hdl)
					*proc_ctx_hdl = mi->lan2lan_info.proc_ctx_hdl;
				if (proc_ctx_name_out && mi->lan2lan_info.proc_ctx_name[0] != '\0')

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
					strscpy(proc_ctx_name_out, mi->lan2lan_info.proc_ctx_name, 32);
#else
					strlcpy(proc_ctx_name_out, mi->lan2lan_info.proc_ctx_name, 32);
#endif

			} else {
				rt_hdl = mi->lan2wan_info.rt_hdl;
				if (hdr_hdl)
					*hdr_hdl = mi->lan2wan_info.hdr_hdl;
				if (proc_ctx_hdl)
					*proc_ctx_hdl = mi->lan2wan_info.proc_ctx_hdl;
				if (proc_ctx_name_out && mi->lan2wan_info.proc_ctx_name[0] != '\0')

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
					strscpy(proc_ctx_name_out, mi->lan2wan_info.proc_ctx_name, 32);
#else
					strlcpy(proc_ctx_name_out, mi->lan2wan_info.proc_ctx_name, 32);
#endif
			}
			break;
		}
		IPA_BE_DBG("lan2lan_info %d, lan2wan_info %d\n", mi->lan2lan_info.rt_hdl, mi->lan2wan_info.rt_hdl);
	}

	IPA_BE_DBG("rt_hdl %d, hdr_hdl %d, proc_ctx_hdl %d\n", rt_hdl,
		   hdr_hdl ? *hdr_hdl : -1, proc_ctx_hdl ? *proc_ctx_hdl : -1);
	mutex_unlock(&ipa_client_db_lock);
	return rt_hdl;
}

/*
 * ingress/egress_vlan_tag are relative to the IPA data-path, not WAN/LAN.
 * is_ret gives rule orientation (false=uplink, true=downlink): on uplink the
 * WAN is the return side, on downlink the two swap. Do not re-derive from
 * interface_num == top_interface_num — that test collapses when WAN and LAN
 * are both stacked over one phys port.
 */
uint32_t ipa_be_lan_vlan_tag(const struct ipa_vlan_rule *vlan, bool is_ret)
{
	return is_ret ? vlan->egress_vlan_tag : vlan->ingress_vlan_tag;
}

uint32_t ipa_be_wan_vlan_tag(const struct ipa_vlan_rule *vlan, bool is_ret)
{
	return is_ret ? vlan->ingress_vlan_tag : vlan->egress_vlan_tag;
}

int ipa_ipv4_add_route_rule(struct ipa_ipv4_rule_create_msg v4_msg, bool lan2lan, int intf_num, mac_addr_t mac, int is_ret)
{
	int retval = 0;
	struct ipa_ioc_add_rt_rule_v2 *rt_rule = NULL;
	struct ipa_rt_rule_add_v2 *rt_rule_entry = NULL;
	int NUM = 1;
	struct ipa_ioc_query_intf_tx_props *tx_prop = NULL;
	int tx_index = 0;
	struct ipa_ioc_query_intf temp_intf;
	int proc_ctx_hdl = 0;
	int rt_hdl = 0;
	int hdr_hdl = 0;
	struct ipa_sw_producer_cookie cookie;

	IPA_BE_DBG("ECMIPA entry ipa_ipv4_add_route_rule lan2lan %d is_ret %d\n", lan2lan, is_ret);
	ipa_type_check_ipa_mac_addr(mac);

	IPA_BE_DBG("ECMIPA checking intf_num %d \n", intf_num);
	/*Check if the filter interface exists*/
	if (!ipa3_query_iface(intf_num, &temp_intf)) {
		IPA_BE_DBG("Interface with index %u does not exist.\n", intf_num);
		retval = -EINVAL;
		goto cleanup;
	}

	IPA_BE_DBG("ECMIPA checking intf_num %d exists\n", intf_num);
	tx_prop = (struct ipa_ioc_query_intf_tx_props *)kzalloc(sizeof(struct ipa_ioc_query_intf_tx_props) +
							temp_intf.num_tx_props * sizeof(struct ipa_ioc_tx_intf_prop), GFP_KERNEL);
	if (tx_prop == NULL) {
		IPA_BE_ERR("Error allocating tx_prop memory\n");
		retval = -ENOMEM;
		goto cleanup;
	}

	memcpy(tx_prop->name, temp_intf.name, sizeof(temp_intf.name));
	tx_prop->num_tx_props = temp_intf.num_tx_props;
	IPA_BE_DBG("Query tx_prop %d name %s\n", tx_prop->num_tx_props, temp_intf.name);
	if (ipa3_query_intf_tx_props(tx_prop)) {
		IPA_BE_ERR("Failed to query tx_prop for iface %s\n", tx_prop->name);
		retval = -EIO;
		goto cleanup;
	}


	rt_rule = (struct ipa_ioc_add_rt_rule_v2 *)kzalloc(sizeof(struct ipa_ioc_add_rt_rule_v2), GFP_KERNEL);
	if (rt_rule == NULL)
	{
		IPA_BE_ERR("Error Locate ipa_ioc_add_rt_rule memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	rt_rule->rules = (uintptr_t)kzalloc(NUM * sizeof(struct ipa_rt_rule_add_v2), GFP_KERNEL);
	if (!rt_rule->rules)
	{
		IPA_BE_ERR("Error Locate ipa_rt_rule_add_v2 memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	rt_rule->commit = true;
	rt_rule->num_rules = (uint8_t)NUM;
	rt_rule->ip = 0;
	rt_rule->rule_add_size = sizeof(struct ipa_rt_rule_add_v2);

	rt_rule_entry = &(((struct ipa_rt_rule_add_v2 *)(uintptr_t)rt_rule->rules)[0]);
	rt_rule_entry->at_rear = false;

	char proc_ctx_name[32] = {0};
	uint32_t lan_vlan_tag = ipa_be_lan_vlan_tag(&v4_msg.vlan_primary_rule,
						    is_ret);

	if (lan2lan)
	{
		/*
		 * SW producer cookie is supported only on HW v7.0 or later.
		 * For older HW fall back to legacy mode with cookie disabled.
		 */
		memset(&cookie, 0, sizeof(cookie));
		if (ipa_get_hw_type() >= IPA_HW_v7_0) {
			ipa3_populate_cookie_vpnum(intf_num, &cookie);
			IPA_BE_ERR("ipa_ipv4_add_route_rule: intf_num %d vpnum %u\n", intf_num, cookie.wdi6.vp_num);
		} else {
			IPA_BE_DBG("HW < v7.0: SW producer cookie not supported, falling back to legacy (cookie disabled)\n");
		}
		proc_ctx_hdl = ipa_ipv4_header_proc_ctx(v4_msg, &hdr_hdl, tx_prop->tx[0].hdr_name, proc_ctx_name, mac, is_ret, &cookie);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V4_LAN_TO_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V4_LAN_TO_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		if (is_ret)
		{
			rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.tuple.return_ip);
		}
		else
		{
			rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.tuple.flow_ip);
		}
		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;

		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;
		rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_LAN2LAN;
	}
	else
	{

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V4_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V4_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install lan2wan rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		hdr_hdl = ipa_eth_hdr_init(mac, tx_prop->tx[0].hdr_name, IPA_IP_v4,
					   v4_msg.conn_rule.flow_interface_num,
					   v4_msg.conn_rule.return_interface_num,
					   v4_msg.conn_rule.flow_top_interface_num,
					   v4_msg.conn_rule.return_top_interface_num,
					   lan_vlan_tag,
					   0);

		if (hdr_hdl <= 0)
		{
			IPA_BE_ERR("Error creating header handle\n");
			retval = -EFAULT;
			goto cleanup;
		}

		proc_ctx_hdl = ipa_eth_header_proc_ctx(&hdr_hdl, tx_prop->tx[0].hdr_name, mac, lan_vlan_tag, IPA_IP_v4, proc_ctx_name, NULL);
		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;
		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;

		if (is_ret) {
			rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.conn_rule.return_ip_xlate);
		}
		else {
			rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.tuple.flow_ip);
		}
		rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;

		rt_rule_entry->rule.hashable = true;
		rt_rule_entry->rule.ttl_update = 1;
		rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_CLIENT;
	}

	/* All backend client routing rules (LAN, LAN2LAN, eth-backhaul, QoS)
	 * share IPA_SHARED_RT_RULE_ID instead of auto-allocating one each. */
	if (ipa3_add_rt_rule_v2_with_id((struct ipa_ioc_add_rt_rule_v2 *)rt_rule,
				true, IPA_SHARED_RT_RULE_ID)) {
			IPA_BE_ERR("Route rule add failed\n");
			retval = -EFAULT;
	}
	else
	{
		rt_hdl = rt_rule_entry->rt_rule_hdl;
		IPA_BE_DBG("Lan2Lan %d route rule hdl: %d\n", lan2lan, rt_hdl);

		ipa_be_update_lan_info_from_rule(&v4_msg, rt_hdl, proc_ctx_hdl, lan2lan, hdr_hdl, is_ret, proc_ctx_name,
						 temp_intf.name, (uint32_t)intf_num);
	}

cleanup:
	IPA_BE_DBG("Exit retval %d\n", retval);
	if (rt_rule) {
		if (rt_rule->rules)
			kfree((void *)(uintptr_t)rt_rule->rules);
		kfree(rt_rule);
	}
	kfree(tx_prop);
	return retval;
}

int ipa_ipv6_add_route_rule(struct ipa_ipv6_rule_create_msg v6_msg, bool lan2lan, int intf_num, mac_addr_t mac, int is_ret)
{
	int retval = 0;
	struct ipa_ioc_add_rt_rule_v2 *rt_rule = NULL;
	struct ipa_rt_rule_add_v2 *rt_rule_entry = NULL;
	int NUM = 1;
	struct ipa_ioc_query_intf_tx_props *tx_prop = NULL;
	int tx_index = 1;
	struct ipa_ioc_query_intf temp_intf;
	int proc_ctx_hdl = 0;
	int rt_hdl = 0;
	int hdr_hdl = 0;
	struct ipa_sw_producer_cookie cookie;

	IPA_BE_DBG("ECMIPA entry ipa_ipv6_add_route_rule lan2lan %d is_ret %d\n", lan2lan, is_ret);
	ipa_type_check_ipa_mac_addr(mac);

	IPA_BE_DBG("ECMIPA checking intf_num %d \n", intf_num);
	/*Check if the filter interface exists*/
	if (!ipa3_query_iface(intf_num, &temp_intf)) {
		IPA_BE_DBG("Interface with index %u does not exist.\n", intf_num);
		retval = -EINVAL;
		goto cleanup;
	}

	IPA_BE_DBG("ECMIPA checking intf_num %d exists\n", intf_num);
	tx_prop = (struct ipa_ioc_query_intf_tx_props *)kzalloc(sizeof(struct ipa_ioc_query_intf_tx_props) +
							temp_intf.num_tx_props * sizeof(struct ipa_ioc_tx_intf_prop), GFP_KERNEL);
	if (tx_prop == NULL) {
		IPA_BE_ERR("Error allocating tx_prop memory\n");
		retval = -ENOMEM;
		goto cleanup;
	}

	memcpy(tx_prop->name, temp_intf.name, sizeof(temp_intf.name));
	tx_prop->num_tx_props = temp_intf.num_tx_props;
	IPA_BE_DBG("Query tx_prop %d name %s\n", tx_prop->num_tx_props, temp_intf.name);
	if (ipa3_query_intf_tx_props(tx_prop)) {
		IPA_BE_ERR("Failed to query tx_prop for iface %s\n", tx_prop->name);
		retval = -EIO;
		goto cleanup;
	}

	rt_rule = (struct ipa_ioc_add_rt_rule_v2 *)kzalloc(sizeof(struct ipa_ioc_add_rt_rule_v2), GFP_KERNEL);
	if (rt_rule == NULL)
	{
		IPA_BE_ERR("Error Locate ipa_ioc_add_rt_rule memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	rt_rule->rules = (uintptr_t)kzalloc(NUM * sizeof(struct ipa_rt_rule_add_v2), GFP_KERNEL);
	if (!rt_rule->rules)
	{
		IPA_BE_ERR("Error Locate ipa_rt_rule_add_v2 memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	rt_rule->commit = true;
	rt_rule->num_rules = (uint8_t)NUM;
	rt_rule->ip = IPA_IP_v6;
	rt_rule->rule_add_size = sizeof(struct ipa_rt_rule_add_v2);

	rt_rule_entry = &(((struct ipa_rt_rule_add_v2 *)(uintptr_t)rt_rule->rules)[0]);
	rt_rule_entry->at_rear = false;

	char proc_ctx_name[32] = {0};
	uint32_t lan_vlan_tag = ipa_be_lan_vlan_tag(&v6_msg.vlan_primary_rule,
						    is_ret);

	if (lan2lan)
	{
		/*
		 * SW producer cookie is supported only on HW v7.0 or later.
		 * For older HW fall back to legacy mode with cookie disabled.
		 */
		memset(&cookie, 0, sizeof(cookie));
		if (ipa_get_hw_type() >= IPA_HW_v7_0) {
			ipa3_populate_cookie_vpnum(intf_num, &cookie);
			IPA_BE_DBG("intf_num %d vpnum %u\n", intf_num, cookie.wdi6.vp_num);
		} else {
			IPA_BE_DBG("HW < v7.0: SW producer cookie not supported, falling back to legacy (cookie disabled)\n");
		}
		proc_ctx_hdl = ipa_ipv6_header_proc_ctx(v6_msg, &hdr_hdl, tx_prop->tx[1].hdr_name, proc_ctx_name, mac, is_ret, &cookie);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V6_LAN_TO_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V6_LAN_TO_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		if (is_ret)
		{
			rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			for (int i = 0; i < 4;i++)
			{
				rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.tuple.return_ip[i]);
				rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[i] = 0xFFFFFFFF;
			}
		}
		else
		{
			rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			for (int i = 0; i < 4;i++)
			{
				rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.tuple.flow_ip[i]);
				rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[i] = 0xFFFFFFFF;
			}
		}

		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;
		rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_LAN2LAN;
	}
	else
	{

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V6_WAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V6_WAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install lan2wan rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		hdr_hdl = ipa_eth_hdr_init(mac, tx_prop->tx[1].hdr_name, IPA_IP_v6,
					   v6_msg.conn_rule.flow_interface_num,
					   v6_msg.conn_rule.return_interface_num,
					   v6_msg.conn_rule.flow_top_interface_num,
					   v6_msg.conn_rule.return_top_interface_num,
					   lan_vlan_tag,
					   0);

		if (hdr_hdl <= 0)
		{
			IPA_BE_ERR("Error Install header handle...\n");
			retval = -EFAULT;
			goto cleanup;
		}

		proc_ctx_hdl = ipa_eth_header_proc_ctx(&hdr_hdl, tx_prop->tx[1].hdr_name, mac, lan_vlan_tag, IPA_IP_v6, proc_ctx_name, NULL);
		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;
		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		for (int i = 0; i < 4;i++)
		{
			if (is_ret)
			{
				rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.conn_rule.return_ip_xlate[i]);
			}
			else {
				rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.tuple.flow_ip[i]);
			}
			IPA_BE_DBG("dst_addr[%d]: 0x%x\n", i, rt_rule_entry->rule.attrib.u.v6.dst_addr[i]);
			rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[i] = 0xFFFFFFFF;
		}

		rt_rule_entry->rule.hashable = true;
		if (!ipa_be_v6_dst_is_link_local(rt_rule_entry->rule.attrib.u.v6.dst_addr))
			rt_rule_entry->rule.ttl_update = 1;
		rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_CLIENT;
	}

	/* All backend client routing rules (LAN, LAN2LAN, eth-backhaul, QoS)
	 * share IPA_SHARED_RT_RULE_ID instead of auto-allocating one each. */
	if (ipa3_add_rt_rule_v2_with_id((struct ipa_ioc_add_rt_rule_v2 *)rt_rule,
				true, IPA_SHARED_RT_RULE_ID)) {
			IPA_BE_ERR("Route rule add failed\n");
			retval = -EFAULT;
	}
	else
	{
		rt_hdl = rt_rule_entry->rt_rule_hdl;
		IPA_BE_DBG("Lan2Lan %d route rule hdl: %d\n", lan2lan, rt_hdl);

		ipa_be_update_lan_v6_info_from_rule(&v6_msg, rt_hdl, proc_ctx_hdl, lan2lan, hdr_hdl, is_ret, proc_ctx_name,
						    temp_intf.name, (uint32_t)intf_num);
	}

cleanup:
	IPA_BE_DBG("Exit retval %d\n", retval);
	if (rt_rule) {
		if (rt_rule->rules)
			kfree((void *)(uintptr_t)rt_rule->rules);
		kfree(rt_rule);
	}
	kfree(tx_prop);
	return retval;
}

int ipa_ipv4_eth_backhaul_add_route_rule(
	struct ipa_ipv4_rule_create_msg v4_msg, bool lan2lan, int intf_num,
	mac_addr_t mac, bool is_ret, bool is_catch_all)
{
	int retval = 0;
	struct ipa_ioc_add_rt_rule_v2 *rt_rule = NULL;
	struct ipa_rt_rule_add_v2 *rt_rule_entry;
	int NUM = 1;
	struct ipa_ioc_query_intf_tx_props *tx_prop = NULL;
	int tx_index = 0;
	struct ipa_ioc_query_intf temp_intf;
	int proc_ctx_hdl = 0;
	int rt_hdl = 0;
	int hdr_hdl = 0;
	bool is_wan_catchall = (!lan2lan && is_catch_all);

	IPA_BE_DBG("ECMIPA entry ipa_ipv4_add_route_rule lan2lan %d is_ret %d\n", lan2lan, is_ret);
	ipa_type_check_ipa_mac_addr(mac);

	/*
	 * For the eth backhaul, the catch-all rule lives once in
	 * WANRTBLv4 across the lifetime of the backhaul. Take a reference; if
	 * one is already installed, just bump the refcount and return.
	 */
	if (is_wan_catchall) {
		int need_install = ipa_be_wan_catchall_acquire(intf_num, IPA_IP_v4);
		if (need_install < 0) {
			IPA_BE_ERR("Failed to ref WAN catchall (v4)\n");
			return -EINVAL;
		}
		if (need_install == 0) {
			IPA_BE_DBG("WAN catchall (v4) already installed, ref bumped\n");
			return 0;
		}
	}

	IPA_BE_DBG("ECMIPA checking intf_num %d \n", intf_num);
	/*Check if the filter interface exists*/
	if (!ipa3_query_iface(intf_num, &temp_intf)) {
		IPA_BE_DBG("Interface with index %u does not exist.\n", intf_num);
		retval = -EINVAL;
		goto cleanup;
	}

	IPA_BE_DBG("ECMIPA checking intf_num %d exists\n", intf_num);
	tx_prop = (struct ipa_ioc_query_intf_tx_props *)kzalloc(sizeof(struct ipa_ioc_query_intf_tx_props) +
							temp_intf.num_tx_props * sizeof(struct ipa_ioc_tx_intf_prop), GFP_KERNEL);

	if (tx_prop == NULL) {
		IPA_BE_ERR("Error allocating tx_prop memory\n");
		retval = -ENOMEM;
		goto cleanup;
	}

	memcpy(tx_prop->name, temp_intf.name, sizeof(temp_intf.name));
	tx_prop->num_tx_props = temp_intf.num_tx_props;
	IPA_BE_DBG("Query tx_prop %d name %s\n", tx_prop->num_tx_props, temp_intf.name);
	if (ipa3_query_intf_tx_props(tx_prop)) {
		IPA_BE_ERR("Failed to query tx_prop for iface %s\n", tx_prop->name);
		retval = -EIO;
		goto cleanup;
	}


	rt_rule = (struct ipa_ioc_add_rt_rule_v2 *)kzalloc(sizeof(struct ipa_ioc_add_rt_rule_v2), GFP_KERNEL);

	if (rt_rule == NULL)
	{
		IPA_BE_ERR("Error Locate ipa_ioc_add_rt_rule memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	rt_rule->rules = (uintptr_t)kzalloc(NUM * sizeof(struct ipa_rt_rule_add_v2), GFP_KERNEL);
	if (!rt_rule->rules) {
		IPA_BE_ERR("Error Locate ipa_rt_rule_add_v2 memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	/* Commit so the ETH WAN/catch-all route is active in HW immediately
	 * after flow setup, rather than waiting on an unrelated later commit.
	 */
	rt_rule->commit = true;
	rt_rule->num_rules = (uint8_t)NUM;
	rt_rule->ip = IPA_IP_v4;
	rt_rule->rule_add_size = sizeof(struct ipa_rt_rule_add_v2);

	rt_rule_entry = &(((struct ipa_rt_rule_add_v2 *)(uintptr_t)rt_rule->rules)[0]);
	rt_rule_entry->at_rear = false;

	char proc_ctx_name[32] = {0};

	uint32_t wan_vlan_tag = ipa_be_wan_vlan_tag(&v4_msg.vlan_primary_rule,
						    is_ret);

	if (lan2lan)
	{
		proc_ctx_hdl = ipa_ipv4_header_proc_ctx(v4_msg, &hdr_hdl, tx_prop->tx[0].hdr_name, proc_ctx_name, mac, is_ret, NULL);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V4_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V4_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		if (is_ret)
		{
			rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.tuple.return_ip);
		}
		else
		{
			rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.tuple.flow_ip);
		}
		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;

		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;
		rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_LAN2LAN;
	}
	else
	{

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V4_WAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V4_WAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install lan2wan rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		//rt_rule_entry->rule.hdr_hdl = ipa_ipv4_eth_hdr_init(mac, v4_msg, tx_prop->tx[0].hdr_name);

		hdr_hdl = ipa_eth_hdr_init(mac, tx_prop->tx[0].hdr_name, IPA_IP_v4,
					   v4_msg.conn_rule.flow_interface_num,
					   v4_msg.conn_rule.return_interface_num,
					   v4_msg.conn_rule.flow_top_interface_num,
					   v4_msg.conn_rule.return_top_interface_num,
					   wan_vlan_tag,
					   true);

		if (hdr_hdl <= 0)
		{
			IPA_BE_ERR("Error creating header handle\n");
			retval = -EFAULT;
			goto cleanup;
		}

		proc_ctx_hdl = ipa_eth_header_proc_ctx(&hdr_hdl, tx_prop->tx[0].hdr_name, mac, wan_vlan_tag, IPA_IP_v4, proc_ctx_name, NULL);
		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;

		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		if (!is_catch_all) {
			/* WAN IP: uplink (is_ret=0) → return_ip_xlate; downlink (is_ret=1) → flow_ip */
			if (!is_ret) {
				rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.conn_rule.return_ip_xlate);
			} else {
				rt_rule_entry->rule.attrib.u.v4.dst_addr = (uint32_t)ntohl(v4_msg.tuple.flow_ip);
			}
			rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;
		}

		rt_rule_entry->rule.hashable = true;
		if (is_wan_catchall) {
			/* Catch-all sits at the bottom of WANRTBLv4 via dedicated category */
			rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_CATCH_ALL;
			rt_rule_entry->at_rear = true;
		} else {
			rt_rule_entry->rule.ttl_update = 1;
			rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_CLIENT;
		}
	}

	/* All backend client routing rules (LAN, LAN2LAN, eth-backhaul, QoS)
	 * share IPA_SHARED_RT_RULE_ID instead of auto-allocating one each. */
	if (ipa3_add_rt_rule_v2_with_id((struct ipa_ioc_add_rt_rule_v2 *)rt_rule,
				true, IPA_SHARED_RT_RULE_ID)) {
			IPA_BE_ERR("Route rule add failed\n");
			retval = -EFAULT;
	}
	else
	{
		rt_hdl = (((struct ipa_rt_rule_add_v2 *)(uintptr_t)rt_rule->rules)[0]).rt_rule_hdl;
		IPA_BE_DBG("Lan2Lan %d route rule hdl: %d\n", lan2lan, rt_hdl);

		if (is_wan_catchall) {
			/* Table-level catch-all: do NOT pollute per-WAN-IP mapping */
			ipa_be_wan_catchall_install_done(intf_num, IPA_IP_v4, (uint32_t)rt_hdl, hdr_hdl);
		} else {
			ipa_be_update_lan_info_from_rule(&v4_msg, rt_hdl, proc_ctx_hdl, lan2lan, hdr_hdl, !is_ret, proc_ctx_name,
							 temp_intf.name, (uint32_t)intf_num);
		}
	}

cleanup:
	if (is_wan_catchall && retval != 0) {
		/* Drop the ref taken at entry; we did not commit a HW handle */
		ipa_be_wan_catchall_install_failed(intf_num, IPA_IP_v4);
	}
	IPA_BE_DBG("Exit retval %d\n", retval);
	if (rt_rule) {
		if (rt_rule->rules)
			kfree((void *)(uintptr_t)rt_rule->rules);
		kfree(rt_rule);
	}
	kfree(tx_prop);
	return retval;
}

int ipa_ipv6_eth_backhaul_add_route_rule(
	struct ipa_ipv6_rule_create_msg v6_msg, bool lan2lan, int intf_num,
	mac_addr_t mac, bool is_ret, bool is_catch_all)
{
	int retval = 0;
	struct ipa_ioc_add_rt_rule_v2 *rt_rule = NULL;
	struct ipa_rt_rule_add_v2 *rt_rule_entry = NULL;
	int NUM = 1;
	struct ipa_ioc_query_intf_tx_props *tx_prop = NULL;
	int tx_index = 1;
	struct ipa_ioc_query_intf temp_intf;
	int proc_ctx_hdl = 0;
	int rt_hdl = 0;
	int hdr_hdl = 0;
	bool is_wan_catchall = (!lan2lan && is_catch_all);

	IPA_BE_DBG("ECMIPA entry ipa_ipv6_eth_backhaul_add_route_rule lan2lan %d is_ret %d\n", lan2lan, is_ret);
	ipa_type_check_ipa_mac_addr(mac);

	/*
	 * For the eth backhaul, the catch-all rule lives once in
	 * COMRTBLv6 across the lifetime of the backhaul. Take a reference; if
	 * one is already installed, just bump the refcount and return.
	 */
	if (is_wan_catchall) {
		int need_install = ipa_be_wan_catchall_acquire(intf_num, IPA_IP_v6);
		if (need_install < 0) {
			IPA_BE_ERR("Failed to ref WAN catchall (v6)\n");
			return -EINVAL;
		}
		if (need_install == 0) {
			IPA_BE_DBG("WAN catchall (v6) already installed, ref bumped\n");
			return 0;
		}
	}

	if (!ipa3_query_iface(intf_num, &temp_intf)) {
		IPA_BE_DBG("Interface with index %u does not exist.\n", intf_num);
		retval = -EINVAL;
		goto cleanup;
	}

	tx_prop = (struct ipa_ioc_query_intf_tx_props *)kzalloc(sizeof(struct ipa_ioc_query_intf_tx_props) +
							temp_intf.num_tx_props * sizeof(struct ipa_ioc_tx_intf_prop), GFP_KERNEL);

	if (tx_prop == NULL) {
		IPA_BE_ERR("Error allocating tx_prop memory\n");
		retval = -ENOMEM;
		goto cleanup;
	}

	memcpy(tx_prop->name, temp_intf.name, sizeof(temp_intf.name));
	tx_prop->num_tx_props = temp_intf.num_tx_props;
	IPA_BE_DBG("Query tx_prop %d name %s\n", tx_prop->num_tx_props, temp_intf.name);
	if (ipa3_query_intf_tx_props(tx_prop)) {
		IPA_BE_ERR("Failed to query tx_prop for iface %s\n", tx_prop->name);
		retval = -EIO;
		goto cleanup;
	}

	rt_rule = (struct ipa_ioc_add_rt_rule_v2 *)kzalloc(sizeof(struct ipa_ioc_add_rt_rule_v2), GFP_KERNEL);
	if (rt_rule == NULL) {
		IPA_BE_ERR("Error Locate ipa_ioc_add_rt_rule memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	rt_rule->rules = (uintptr_t)kzalloc(NUM * sizeof(struct ipa_rt_rule_add_v2), GFP_KERNEL);
	if (!rt_rule->rules) {
		IPA_BE_ERR("Error Locate ipa_rt_rule_add_v2 memory...\n");
		retval = -EFAULT;
		goto cleanup;
	}

	/* Commit so the ETH WAN/catch-all route is active in HW immediately
	 * after flow setup, rather than waiting on an unrelated later commit.
	 */
	rt_rule->commit = true;
	rt_rule->num_rules = (uint8_t)NUM;
	rt_rule->ip = IPA_IP_v6;
	rt_rule->rule_add_size = sizeof(struct ipa_rt_rule_add_v2);

	rt_rule_entry = &(((struct ipa_rt_rule_add_v2 *)(uintptr_t)rt_rule->rules)[0]);
	rt_rule_entry->at_rear = false;

	char proc_ctx_name[32] = {0};

	uint32_t wan_vlan_tag = ipa_be_wan_vlan_tag(&v6_msg.vlan_primary_rule,
						    is_ret);

	if (lan2lan) {
		proc_ctx_hdl = ipa_ipv6_header_proc_ctx(v6_msg, &hdr_hdl, tx_prop->tx[tx_index].hdr_name, proc_ctx_name, mac, is_ret, NULL);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V6_LAN_TO_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V6_LAN_TO_LAN_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		for (int i = 0; i < 4; i++) {
			if (is_ret) {
				rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.tuple.return_ip[i]);
			} else {
				rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.tuple.flow_ip[i]);
			}
			rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[i] = 0xFFFFFFFF;
		}

		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;
		rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_LAN2LAN;
	} else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
		strscpy(rt_rule->rt_tbl_name, V6_COMMON_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#else
		strlcpy(rt_rule->rt_tbl_name, V6_COMMON_ROUTE_TABLE_NAME, sizeof(rt_rule->rt_tbl_name));
#endif
		rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		IPA_BE_DBG("Install lan2wan rules at destination pipe %d\n", tx_prop->tx[tx_index].dst_pipe);

		memcpy(&rt_rule_entry->rule.attrib,
				&tx_prop->tx[tx_index].attrib,
				sizeof(rt_rule_entry->rule.attrib));

		hdr_hdl = ipa_eth_hdr_init(mac, tx_prop->tx[tx_index].hdr_name, IPA_IP_v6,
					   v6_msg.conn_rule.flow_interface_num,
					   v6_msg.conn_rule.return_interface_num,
					   v6_msg.conn_rule.flow_top_interface_num,
					   v6_msg.conn_rule.return_top_interface_num,
					   wan_vlan_tag,
					   true);

		if (hdr_hdl <= 0) {
			IPA_BE_ERR("Error Install header handle...\n");
			retval = -EFAULT;
			goto cleanup;
		}

		proc_ctx_hdl = ipa_eth_header_proc_ctx(&hdr_hdl, tx_prop->tx[tx_index].hdr_name, mac, wan_vlan_tag, IPA_IP_v6, proc_ctx_name, NULL);
		rt_rule_entry->rule.hdr_proc_ctx_hdl = proc_ctx_hdl;

		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		if (!is_catch_all) {
			/* WAN IP: uplink (is_ret=0) → return_ip_xlate; downlink (is_ret=1) → flow_ip */
			for (int i = 0; i < 4; i++) {
				if (!is_ret) {
					rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.conn_rule.return_ip_xlate[i]);
				} else {
					rt_rule_entry->rule.attrib.u.v6.dst_addr[i] = (uint32_t)ntohl(v6_msg.tuple.flow_ip[i]);
				}
				rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[i] = 0xFFFFFFFF;
			}
		}

		rt_rule_entry->rule.hashable = true;
		if (is_wan_catchall) {
			/* Catch-all sits at the bottom of COMRTBLv6 via dedicated category */
			rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_CATCH_ALL;
			rt_rule_entry->at_rear = true;
		} else {
			if (!ipa_be_v6_dst_is_link_local(rt_rule_entry->rule.attrib.u.v6.dst_addr))
				rt_rule_entry->rule.ttl_update = 1;
			rt_rule_entry->rt_rule_category = IPA_RT_RULE_CAT_CLIENT;
		}
	}

	/* All backend client routing rules (LAN, LAN2LAN, eth-backhaul, QoS)
	 * share IPA_SHARED_RT_RULE_ID instead of auto-allocating one each. */
	if (ipa3_add_rt_rule_v2_with_id((struct ipa_ioc_add_rt_rule_v2 *)rt_rule,
				true, IPA_SHARED_RT_RULE_ID)) {
		IPA_BE_ERR("Route rule add failed\n");
		retval = -EFAULT;
	} else {
		rt_hdl = rt_rule_entry->rt_rule_hdl;
		IPA_BE_DBG("Lan2Lan %d route rule hdl: %d\n", lan2lan, rt_hdl);

		if (is_wan_catchall) {
			/* Table-level catch-all: do NOT pollute per-WAN-IP mapping */
			ipa_be_wan_catchall_install_done(intf_num, IPA_IP_v6, (uint32_t)rt_hdl, hdr_hdl);
		} else {
			ipa_be_update_lan_v6_info_from_rule(&v6_msg, rt_hdl, proc_ctx_hdl, lan2lan, hdr_hdl, !is_ret, proc_ctx_name,
							    temp_intf.name, (uint32_t)intf_num);
		}
	}

cleanup:
	if (is_wan_catchall && retval != 0) {
		/* Drop the ref taken at entry; we did not commit a HW handle */
		ipa_be_wan_catchall_install_failed(intf_num, IPA_IP_v6);
	}
	IPA_BE_DBG("Exit retval %d\n", retval);
	if (rt_rule) {
		if (rt_rule->rules)
			kfree((void *)(uintptr_t)rt_rule->rules);
		kfree(rt_rule);
	}
	kfree(tx_prop);
	return retval;
}

/**
 * ipa_be_delete_proc_ctx() - Decrements reference count and deletes proc context if needed
 * @name: The name of the proc context to delete
 *
 * This function decrements the reference count of a proc context entry.
 * If the reference count reaches 0, it deletes the proc context from IPA
 * and removes the entry from the hash table.
 *
 * Return: 0 on success, negative errno on failure
 */
int ipa_be_delete_proc_ctx(char *name)
{
	unsigned int index;
	ProcCtx *entry, *prev = NULL;
	struct ipa_ioc_del_hdr_proc_ctx *del_proc_ctx = NULL;
	int saved_handle = -1;
	int ret = 0;

	if (!name) {
		IPA_BE_ERR("Invalid name parameter\n");
		return -EINVAL;
	}

	index = ipa_proc_ctx_generate_hash_index(name);

	mutex_lock(&ipa_hash_table_lock);
	entry = hash_table_ipa[index];

	/* Find the entry */
	while (entry) {
		if (strcmp(entry->name, name) == 0) {
			/* Decrement reference count */
			atomic_dec(&entry->ref_count);
			IPA_BE_DBG("Decremented ref_count for proc ctx %s to %d\n", name, atomic_read(&entry->ref_count));

			if (atomic_read(&entry->ref_count) <= 0) {
				/* Allocate the deletion descriptor now that we know we
				 * need it and the ref decrement has already happened.
				 * Allocating here (rather than before the lock) ensures
				 * OOM cannot prevent the ref decrement and pin sw state. */
				del_proc_ctx = kzalloc(sizeof(struct ipa_ioc_del_hdr_proc_ctx) +
						       sizeof(struct ipa_hdr_proc_ctx_del), GFP_KERNEL);
				if (!del_proc_ctx) {
					IPA_BE_ERR("Failed to allocate memory for del_proc_ctx\n");
					atomic_inc(&entry->ref_count);  /* rollback: leave table state consistent for retry */
					mutex_unlock(&ipa_hash_table_lock);
					return -ENOMEM;
				}

				/* Save handle and unlink from hash table while still
				 * holding the lock, so no concurrent path can find or
				 * re-insert this entry between the unlock and the IPA
				 * call below. */
				saved_handle = entry->handle;
				if (prev)
					prev->next = entry->next;
				else
					hash_table_ipa[index] = entry->next;
				kfree(entry);
				IPA_BE_DBG("Removed proc ctx entry %s from hash table\n", name);
			}
			mutex_unlock(&ipa_hash_table_lock);

			/* Perform the IPA hardware call outside the lock to avoid
			 * holding it across a potentially slow firmware operation. */
			if (del_proc_ctx) {
				del_proc_ctx->commit = true;
				del_proc_ctx->num_hdls = 1;
				del_proc_ctx->hdl[0].hdl = saved_handle;
				if (ipa3_del_hdr_proc_ctx(del_proc_ctx)) {
					IPA_BE_ERR("Failed to delete proc ctx handle %d\n", saved_handle);
					ret = -EFAULT;
				} else {
					IPA_BE_DBG("Successfully deleted proc ctx handle %d\n", saved_handle);
				}
				kfree(del_proc_ctx);
			}
			return ret;
		}
		prev = entry;
		entry = entry->next;
	}

	mutex_unlock(&ipa_hash_table_lock);
	IPA_BE_DBG("Proc ctx entry %s not found\n", name);
	return -ENOENT;
}

/**
 * ipa_be_delete_hdr_handle() - Deletes a header handle from IPA
 * @hdr_hdl: The header handle to delete
 *
 * Return: 0 on success, negative errno on failure
 */
int ipa_be_delete_hdr_handle(int hdr_hdl)
{
	struct ipa_ioc_del_hdr *del_hdr;
	int ret = 0;

	if (hdr_hdl <= 0) {
		IPA_BE_DBG("Invalid header handle %d\n", hdr_hdl);
		return 0; /* Not an error, just nothing to delete */
	}

	del_hdr = kzalloc(sizeof(struct ipa_ioc_del_hdr) + sizeof(struct ipa_hdr_del), GFP_KERNEL);
	if (!del_hdr) {
		IPA_BE_ERR("Failed to allocate memory for del_hdr\n");
		return -ENOMEM;
	}

	del_hdr->commit = true;
	del_hdr->num_hdls = 1;
	del_hdr->hdl[0].hdl = hdr_hdl;

	if (ipa3_del_hdr_by_user(del_hdr, true)) {
		IPA_BE_ERR("Failed to delete header handle %d\n", hdr_hdl);
		ret = -EFAULT;
	} else {
		IPA_BE_DBG("Successfully deleted header handle %d\n", hdr_hdl);
	}

	kfree(del_hdr);
	return ret;
}

int ipa_delete_route_rule(bool lan2lan, int rt_rule_hdl, enum ipa_ip_type ip)
{
	int retval = 0;
	const uint8_t NUM_RULES = 1;
	struct ipa_ioc_del_rt_rule *rt_rule;
	struct ipa_rt_rule_del *rt_rule_entry;
	bool res = true;
	int len = 0;

	IPA_BE_DBG("Entry ipa_delete_route_rule\n");

	if (rt_rule_hdl == 0)
	{
		IPA_BE_ERR(" No route handle passed. Ignoring it\n");
		return res;
	}

	len = (sizeof(struct ipa_ioc_del_rt_rule)) + (NUM_RULES * sizeof(struct ipa_rt_rule_del));
	rt_rule = (struct ipa_ioc_del_rt_rule *)kzalloc(len, GFP_KERNEL);
	if (rt_rule == NULL)
	{
		IPA_BE_ERR("unable to allocate memory for del route rule\n");
		return -ENOMEM;
	}

	memset(rt_rule, 0, len);
	rt_rule->commit = true;
	rt_rule->num_hdls = NUM_RULES;
	rt_rule->ip = ip;

	rt_rule_entry = &rt_rule->hdl[0];
	rt_rule_entry->status = -1;
	rt_rule_entry->hdl = rt_rule_hdl;

	IPA_BE_DBG("Entry ip type %d\n", rt_rule->ip);
	if (ipa3_del_rt_rule((struct ipa_ioc_del_rt_rule *)rt_rule)) {
		IPA_BE_ERR("Failed to delete route rule hdl %d\n", rt_rule_hdl);
		retval = -EFAULT;
	} else {
		IPA_BE_DBG("Delete route rule hdl %d successfully\n", rt_rule_hdl);
	}

	kfree(rt_rule);
	return retval;
}

int ipa_ipv6_delete_route_rule(struct ipa_ipv6_rule_destroy_msg v6_msg, bool lan2lan, int rt_rule_hdl, enum ipa_ip_type ip)
{
	int retval = 0;
	const uint8_t NUM_RULES = 1;
	struct ipa_ioc_del_rt_rule *rt_rule;
	struct ipa_rt_rule_del *rt_rule_entry;
	int len = 0;

	IPA_BE_DBG("Entry ipa_ipv6_delete_route_rule rt_rule_hdl %d\n", rt_rule_hdl);

	if (rt_rule_hdl == 0) {
		IPA_BE_ERR("No route handle passed. Ignoring it\n");
		return 0;
	}

	len = sizeof(struct ipa_ioc_del_rt_rule) + (NUM_RULES * sizeof(struct ipa_rt_rule_del));
	rt_rule = (struct ipa_ioc_del_rt_rule *)kzalloc(len, GFP_KERNEL);
	if (rt_rule == NULL) {
		IPA_BE_ERR("Unable to allocate memory for del route rule\n");
		return -ENOMEM;
	}

	memset(rt_rule, 0, len);
	rt_rule->commit = true;
	rt_rule->num_hdls = NUM_RULES;
	rt_rule->ip = ip;

	rt_rule_entry = &rt_rule->hdl[0];
	rt_rule_entry->status = -1;
	rt_rule_entry->hdl = rt_rule_hdl;

	IPA_BE_DBG("Deleting IPv6 route rule with ip type %d\n", rt_rule->ip);
	if (ipa3_del_rt_rule(rt_rule)) {
		IPA_BE_ERR("Failed to delete IPv6 route rule hdl %d\n", rt_rule_hdl);
		retval = -EFAULT;
	} else {
		IPA_BE_DBG("Successfully deleted IPv6 route rule hdl %d\n", rt_rule_hdl);
	}

	kfree(rt_rule);
	return retval;
}
