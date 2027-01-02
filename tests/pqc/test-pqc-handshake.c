// SPDX-License-Identifier: BSD-3-Clause
/*
 * WPA3-PQC 4-way handshake tests
 * Copyright (c) 2026, 80211-PQC
 *
 * This connects the Authenticator (src/ap) and Supplicant (src/rsn_supp) state
 * machines with each other within one process and lets the test cases drop,
 * repeat, and modify the EAPOL frames between them.
 */

#include "utils/includes.h"

#include "utils/common.h"
#include "utils/eloop.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"
#include "common/wpa_pqc.h"
#include "common/ocv.h"
#include "crypto/crypto.h"
#include "drivers/driver.h"
#include "rsn_supp/wpa.h"
#include "radius/radius.h"
#include "ap/ap_config.h"
#include "ap/sta_info.h"
#include "ap/wpa_auth.h"

const struct wpa_driver_ops *const wpa_drivers[] = { NULL };

/* Not used in the tests, but referenced from pmksa_cache_auth.c */

void radius_free_class(struct radius_class_data *c)
{
}


int radius_copy_class(struct radius_class_data *dst,
		      const struct radius_class_data *src)
{
	return 0;
}


int ap_sta_set_vlan(struct hostapd_data *hapd, struct sta_info *sta,
		    struct vlan_description *vlan_desc)
{
	return 0;
}


#define MAX_FRAMES 16

struct frame {
	u8 *data;
	size_t len;
};

struct queue {
	struct frame f[MAX_FRAMES];
	unsigned int head, tail;
};

struct test {
	const struct wpa_pqc_profile *p;
	u8 aa[ETH_ALEN];
	u8 spa[ETH_ALEN];
	u8 pmk[PMK_LEN];
	int ap_freq;
	int sta_freq;

	struct wpa_auth_callbacks auth_cb;
	struct wpa_authenticator *auth_group;
	struct wpa_state_machine *auth;
	struct wpa_sm *supp;

	struct queue to_sta; /* sent by the AP */
	struct queue to_ap; /* sent by the STA */

	u8 ap_tk[32], sta_tk[32];
	size_t ap_tk_len, sta_tk_len;
	unsigned int ap_tk_installs, sta_tk_installs, sta_gtk_installs;
	unsigned int ap_deauth, sta_deauth;
	enum wpa_states sta_state;
};

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("    FAILED %s:%d: %s\n", __func__, __LINE__, #cond); \
		failures++;						\
	}								\
} while (0)


static void q_push(struct queue *q, const u8 *data, size_t len)
{
	struct frame *f;

	if (q->tail - q->head >= MAX_FRAMES) {
		printf("Too many frames in the queue\n");
		exit(1);
	}
	f = &q->f[q->tail++ % MAX_FRAMES];
	f->data = os_memdup(data, len);
	f->len = len;
}


static int q_len(struct queue *q)
{
	return q->tail - q->head;
}


static struct frame q_pop(struct queue *q)
{
	struct frame none = { NULL, 0 };

	if (q->head == q->tail)
		return none;
	return q->f[q->head++ % MAX_FRAMES];
}


static struct frame frame_dup(const struct frame *f)
{
	struct frame n;

	n.data = os_memdup(f->data, f->len);
	n.len = f->len;
	return n;
}


static void frame_free(struct frame *f)
{
	os_free(f->data);
	f->data = NULL;
}


static struct wpa_eapol_key * frame_key(struct frame *f)
{
	return (struct wpa_eapol_key *) (f->data +
					 sizeof(struct ieee802_1x_hdr));
}


static u8 * frame_mic(struct frame *f)
{
	return (u8 *) (frame_key(f) + 1);
}


static u8 * frame_key_data(struct test *t, struct frame *f, size_t *len)
{
	u8 *pos = frame_mic(f) + t->p->mic_len;

	*len = WPA_GET_BE16(pos);
	return pos + 2;
}


/* Authenticator callbacks */

static void auth_logger(void *ctx, const u8 *addr, logger_level level,
			const char *txt)
{
	wpa_printf(MSG_DEBUG, "AUTH: %s", txt);
}


static void auth_disconnect(void *ctx, const u8 *addr, u16 reason)
{
	struct test *t = ctx;

	wpa_printf(MSG_DEBUG, "AUTH: disconnect reason=%u", reason);
	t->ap_deauth++;
}


static int auth_send_eapol(void *ctx, const u8 *addr, const u8 *data,
			   size_t data_len, int encrypt)
{
	struct test *t = ctx;

	q_push(&t->to_sta, data, data_len);
	return 0;
}


static const u8 * auth_get_psk(void *ctx, const u8 *addr,
			       const u8 *p2p_dev_addr, const u8 *prev_psk,
			       size_t *psk_len, int *vlan_id)
{
	struct test *t = ctx;

	if (vlan_id)
		*vlan_id = 0;
	if (psk_len)
		*psk_len = PMK_LEN;
	return prev_psk ? NULL : t->pmk;
}


static int auth_set_key(void *ctx, int vlan_id, enum wpa_alg alg,
			const u8 *addr, int idx, u8 *key, size_t key_len,
			enum key_flag key_flag)
{
	struct test *t = ctx;

	if (alg != WPA_ALG_NONE && addr && !is_broadcast_ether_addr(addr) &&
	    key_len && !(key_flag & KEY_FLAG_NEXT)) {
		os_memcpy(t->ap_tk, key, key_len);
		t->ap_tk_len = key_len;
		t->ap_tk_installs++;
	}
	return 0;
}


static int get_channel_info(int freq, struct wpa_channel_info *ci)
{
	os_memset(ci, 0, sizeof(*ci));
	ci->frequency = freq;
	ci->center_frq1 = freq;
	ci->chanwidth = CHAN_WIDTH_20;
	return 0;
}


static int auth_channel_info(void *ctx, struct wpa_channel_info *ci)
{
	struct test *t = ctx;

	return get_channel_info(t->ap_freq, ci);
}


static int auth_get_sta_tx_params(void *ctx, const u8 *addr,
				  int ap_max_chanwidth, int ap_seg1_idx,
				  int *bandwidth, int *seg1_idx)
{
	*bandwidth = 20;
	*seg1_idx = 0;
	return 0;
}


static int auth_for_each_sta(void *ctx,
			     int (*cb)(struct wpa_state_machine *sm, void *ctx),
			     void *cb_ctx)
{
	struct test *t = ctx;

	return t->auth ? cb(t->auth, cb_ctx) : 0;
}


/* Supplicant callbacks */

static int supp_get_bssid(void *ctx, u8 *bssid)
{
	struct test *t = ctx;

	os_memcpy(bssid, t->aa, ETH_ALEN);
	return 0;
}


static void supp_set_state(void *ctx, enum wpa_states state)
{
	struct test *t = ctx;

	t->sta_state = state;
}


static enum wpa_states supp_get_state(void *ctx)
{
	struct test *t = ctx;

	return t->sta_state;
}


static int supp_ether_send(void *ctx, const u8 *dest, u16 proto, const u8 *buf,
			   size_t len)
{
	struct test *t = ctx;

	q_push(&t->to_ap, buf, len);
	return 0;
}


static u8 * supp_alloc_eapol(void *ctx, u8 type, const void *data,
			     u16 data_len, size_t *msg_len, void **data_pos)
{
	struct ieee802_1x_hdr *hdr;

	*msg_len = sizeof(*hdr) + data_len;
	hdr = os_zalloc(*msg_len);
	if (!hdr)
		return NULL;
	hdr->version = 2;
	hdr->type = type;
	hdr->length = host_to_be16(data_len);
	if (data)
		os_memcpy(hdr + 1, data, data_len);
	if (data_pos)
		*data_pos = hdr + 1;
	return (u8 *) hdr;
}


static int supp_get_beacon_ie(void *ctx)
{
	return -1;
}


static int supp_set_key(void *ctx, int link_id, enum wpa_alg alg,
			const u8 *addr, int key_idx, int set_tx,
			const u8 *seq, size_t seq_len,
			const u8 *key, size_t key_len, enum key_flag key_flag)
{
	struct test *t = ctx;

	/* Ignore the TK that is prepared for a driver before message 4/4 */
	if (alg == WPA_ALG_NONE || !key_len || (key_flag & KEY_FLAG_NEXT))
		return 0;
	if (key_flag & KEY_FLAG_PAIRWISE) {
		os_memcpy(t->sta_tk, key, key_len);
		t->sta_tk_len = key_len;
		t->sta_tk_installs++;
	} else {
		t->sta_gtk_installs++;
	}
	return 0;
}


static int supp_mlme_setprotection(void *ctx, const u8 *addr,
				   int protection_type, int key_type)
{
	return 0;
}


static void supp_cancel_auth_timeout(void *ctx)
{
}


static void * supp_get_network_ctx(void *ctx)
{
	return ctx;
}


static void supp_deauthenticate(void *ctx, u16 reason_code)
{
	struct test *t = ctx;

	wpa_printf(MSG_DEBUG, "SUPP: deauthenticate reason=%u", reason_code);
	t->sta_deauth++;
}


static int supp_channel_info(void *ctx, struct wpa_channel_info *ci)
{
	struct test *t = ctx;

	return get_channel_info(t->sta_freq, ci);
}


static int test_init_auth(struct test *t)
{
	struct wpa_auth_config conf;

	os_memset(&conf, 0, sizeof(conf));
	conf.wpa = WPA_PROTO_RSN;
	conf.wpa_key_mgmt = t->p->akmp;
	conf.wpa_pairwise = t->p->pairwise_cipher;
	conf.rsn_pairwise = t->p->pairwise_cipher;
	conf.wpa_group = t->p->group_cipher;
	conf.group_mgmt_cipher = t->p->group_mgmt_cipher;
	conf.ieee80211w = MGMT_FRAME_PROTECTION_REQUIRED;
	conf.ocv = 1;
	conf.sae_pwe = SAE_PWE_HASH_TO_ELEMENT;
	conf.eapol_version = 2;
	conf.tx_status = 1;
	conf.wpa_group_update_count = 4;
	conf.wpa_pairwise_update_count = 4;

	t->auth_cb.logger = auth_logger;
	t->auth_cb.disconnect = auth_disconnect;
	t->auth_cb.send_eapol = auth_send_eapol;
	t->auth_cb.get_psk = auth_get_psk;
	t->auth_cb.set_key = auth_set_key;
	t->auth_cb.channel_info = auth_channel_info;
	t->auth_cb.get_sta_tx_params = auth_get_sta_tx_params;
	t->auth_cb.for_each_sta = auth_for_each_sta;

	t->auth_group = wpa_init(t->aa, &conf, &t->auth_cb, t);
	if (!t->auth_group)
		return -1;
	return wpa_init_keys(t->auth_group);
}


static int test_init_supp(struct test *t)
{
	struct wpa_sm_ctx *ctx;
	const u8 *ie;
	size_t len, pos;

	ctx = os_zalloc(sizeof(*ctx));
	if (!ctx)
		return -1;
	ctx->ctx = t;
	ctx->msg_ctx = t;
	ctx->set_state = supp_set_state;
	ctx->get_state = supp_get_state;
	ctx->get_bssid = supp_get_bssid;
	ctx->ether_send = supp_ether_send;
	ctx->get_beacon_ie = supp_get_beacon_ie;
	ctx->alloc_eapol = supp_alloc_eapol;
	ctx->set_key = supp_set_key;
	ctx->mlme_setprotection = supp_mlme_setprotection;
	ctx->cancel_auth_timeout = supp_cancel_auth_timeout;
	ctx->get_network_ctx = supp_get_network_ctx;
	ctx->deauthenticate = supp_deauthenticate;
	ctx->channel_info = supp_channel_info;
	t->supp = wpa_sm_init(ctx);
	if (!t->supp)
		return -1;

	wpa_sm_set_own_addr(t->supp, t->spa);
	wpa_sm_set_param(t->supp, WPA_PARAM_RSN_ENABLED, 1);
	wpa_sm_set_param(t->supp, WPA_PARAM_PROTO, WPA_PROTO_RSN);
	wpa_sm_set_param(t->supp, WPA_PARAM_PAIRWISE, t->p->pairwise_cipher);
	wpa_sm_set_param(t->supp, WPA_PARAM_GROUP, t->p->group_cipher);
	wpa_sm_set_param(t->supp, WPA_PARAM_MGMT_GROUP,
			 t->p->group_mgmt_cipher);
	wpa_sm_set_param(t->supp, WPA_PARAM_KEY_MGMT, t->p->akmp);
	wpa_sm_set_param(t->supp, WPA_PARAM_MFP,
			 MGMT_FRAME_PROTECTION_REQUIRED);
	wpa_sm_set_param(t->supp, WPA_PARAM_OCV, 1);
	wpa_sm_set_param(t->supp, WPA_PARAM_SAE_PWE, SAE_PWE_HASH_TO_ELEMENT);

	ie = wpa_auth_get_wpa_ie(t->auth_group, &len);
	for (pos = 0; pos + 2 <= len; pos += 2 + ie[pos + 1]) {
		if (ie[pos] == WLAN_EID_RSN)
			wpa_sm_set_ap_rsn_ie(t->supp, ie + pos,
					     2 + ie[pos + 1]);
		else if (ie[pos] == WLAN_EID_RSNX)
			wpa_sm_set_ap_rsnxe(t->supp, ie + pos,
					    2 + ie[pos + 1]);
	}
	return 0;
}


static struct test * test_init(int akmp)
{
	struct test *t;

	t = os_zalloc(sizeof(*t));
	if (!t)
		exit(1);
	t->p = wpa_pqc_get_profile(akmp);
	os_memset(t->aa, 0x12, ETH_ALEN);
	os_memset(t->spa, 0x32, ETH_ALEN);
	os_memset(t->pmk, 0x44, PMK_LEN);
	t->ap_freq = t->sta_freq = 2412;
	if (eloop_init() < 0 || test_init_auth(t) < 0 || test_init_supp(t) < 0) {
		printf("Test setup failed\n");
		exit(1);
	}
	return t;
}


/* Associate; this makes the Authenticator send message 1/4 */
static int test_assoc(struct test *t)
{
	u8 ie[200], rsnxe[20];
	size_t ie_len = sizeof(ie), rsnxe_len = sizeof(rsnxe);

	wpa_sm_set_pmk(t->supp, t->pmk, PMK_LEN, NULL, NULL);
	if (wpa_sm_set_assoc_wpa_ie_default(t->supp, ie, &ie_len) < 0 ||
	    wpa_sm_set_assoc_rsnxe_default(t->supp, rsnxe, &rsnxe_len) < 0)
		return -1;
	wpa_sm_notify_assoc(t->supp, t->aa);

	t->auth = wpa_auth_sta_init(t->auth_group, t->spa, NULL);
	if (!t->auth)
		return -1;
	if (wpa_validate_wpa_ie(t->auth_group, t->auth, t->ap_freq, ie, ie_len,
				rsnxe_len ? rsnxe : NULL, rsnxe_len,
				NULL, 0, NULL, 0, NULL, false) != WPA_IE_OK)
		return -1;
	wpa_auth_sm_event(t->auth, WPA_ASSOC);
	return wpa_auth_sta_associated(t->auth_group, t->auth);
}


static void stop_eloop(void *eloop_data, void *user_ctx)
{
	eloop_terminate();
}


static void run_ms(unsigned int ms)
{
	eloop_register_timeout(ms / 1000, (ms % 1000) * 1000, stop_eloop, NULL,
			       NULL);
	eloop_run();
}


/* Let the pending zero-length timeouts run */
static void settle(void)
{
	run_ms(5);
}


static void to_sta(struct test *t, const struct frame *f)
{
	wpa_sm_rx_eapol(t->supp, t->aa, f->data, f->len,
			FRAME_ENCRYPTION_UNKNOWN);
}


static void to_ap(struct test *t, const struct frame *f)
{
	u8 *copy = os_memdup(f->data, f->len);

	/* wpa_receive() modifies the frame while verifying the MIC */
	wpa_receive(t->auth_group, t->auth, copy, f->len);
	os_free(copy);
	settle();
}


/* Deliver everything until there are no more frames */
static void pump(struct test *t)
{
	settle();
	while (q_len(&t->to_sta) || q_len(&t->to_ap)) {
		struct frame f;

		f = q_pop(&t->to_sta);
		if (f.data) {
			to_sta(t, &f);
			frame_free(&f);
		}
		f = q_pop(&t->to_ap);
		if (f.data) {
			to_ap(t, &f);
			frame_free(&f);
		}
	}
}


static bool is_completed(struct test *t)
{
	return t->sta_state == WPA_COMPLETED &&
		t->ap_tk_installs && t->sta_tk_installs &&
		t->ap_tk_len == (size_t) wpa_cipher_key_len(
			t->p->pairwise_cipher) &&
		t->ap_tk_len == t->sta_tk_len &&
		os_memcmp(t->ap_tk, t->sta_tk, t->ap_tk_len) == 0;
}


static void test_deinit(struct test *t)
{
	struct frame f;

	while ((f = q_pop(&t->to_sta)).data)
		frame_free(&f);
	while ((f = q_pop(&t->to_ap)).data)
		frame_free(&f);
	wpa_auth_sta_deinit(t->auth);
	t->auth = NULL;
	wpa_deinit(t->auth_group);
	wpa_sm_deinit(t->supp);
	eloop_destroy();
	os_free(t);
}


/* Replace the payload of the PQC-KDEs in a frame */
static void frame_set_payload(struct test *t, struct frame *f,
			      enum wpa_pqc_subtype subtype, const u8 *payload,
			      size_t len)
{
	size_t kd_len, kdes_len = wpa_pqc_kdes_len(len);
	u8 *kd = frame_key_data(t, f, &kd_len);

	/* The PQC-KDEs are at the end of Key Data */
	wpa_pqc_add_kdes(kd + kd_len - kdes_len, t->p, subtype, payload, len);
}


static void get_payload(struct test *t, struct frame *f,
			enum wpa_pqc_subtype subtype, u8 *payload)
{
	size_t kd_len;
	u8 *kd = frame_key_data(t, f, &kd_len);

	CHECK(wpa_pqc_parse_kdes(t->p, subtype, kd, kd_len, payload) == 0);
}


static void test_basic(struct test *t)
{
	struct frame m1, m2, m3, m4;
	size_t len;
	u8 zero[WPA_EAPOL_KEY_MIC_MAX_LEN] = { 0 };

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);
	CHECK(m1.data && os_memcmp(frame_mic(&m1), zero, t->p->mic_len) == 0);
	frame_key_data(t, &m1, &len);
	CHECK(len == 2 + RSN_SELECTOR_LEN + PMKID_LEN +
	      wpa_pqc_kdes_len(t->p->ek_len) ||
	      len == wpa_pqc_kdes_len(t->p->ek_len));
	to_sta(t, &m1);
	m2 = q_pop(&t->to_ap);
	CHECK(m2.data != NULL && t->sta_tk_installs == 0);
	to_ap(t, &m2);
	m3 = q_pop(&t->to_sta);
	CHECK(m3.data != NULL && t->ap_tk_installs == 0);
	to_sta(t, &m3);
	m4 = q_pop(&t->to_ap);
	CHECK(m4.data != NULL && t->sta_tk_installs == 1);
	to_ap(t, &m4);
	CHECK(is_completed(t) && t->ap_tk_installs == 1);
	CHECK(!q_len(&t->to_sta) && !q_len(&t->to_ap));
	printf("    M1=%zu M2=%zu M3=%zu M4=%zu octets\n",
	       m1.len, m2.len, m3.len, m4.len);
	frame_free(&m1);
	frame_free(&m2);
	frame_free(&m3);
	frame_free(&m4);
}


/* The first message 1/4 is lost */
static void test_lost_m1(struct test *t)
{
	struct frame m1, m1b;
	u8 ek[WPA_PQC_EK_MAX_LEN], ek2[WPA_PQC_EK_MAX_LEN];

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);
	run_ms(150);
	m1b = q_pop(&t->to_sta);
	CHECK(m1.data && m1b.data);
	if (m1.data && m1b.data) {
		get_payload(t, &m1, WPA_PQC_SUBTYPE_EK, ek);
		get_payload(t, &m1b, WPA_PQC_SUBTYPE_EK, ek2);
		CHECK(os_memcmp(ek, ek2, t->p->ek_len) == 0);
		CHECK(os_memcmp(frame_key(&m1)->key_nonce,
				frame_key(&m1b)->key_nonce,
				WPA_NONCE_LEN) == 0);
		CHECK(os_memcmp(frame_key(&m1)->replay_counter,
				frame_key(&m1b)->replay_counter,
				WPA_REPLAY_COUNTER_LEN) != 0);
		to_sta(t, &m1b);
	}
	pump(t);
	CHECK(is_completed(t));
	frame_free(&m1);
	frame_free(&m1b);
}


/* Message 2/4 is lost; the STA has to repeat the same ciphertext and SNonce */
static void test_lost_m2(struct test *t)
{
	struct frame m1, m2, m2b;
	u8 ct[WPA_PQC_CT_MAX_LEN], ct2[WPA_PQC_CT_MAX_LEN];

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);
	to_sta(t, &m1);
	m2 = q_pop(&t->to_ap);
	frame_free(&m1);
	run_ms(150);
	m1 = q_pop(&t->to_sta);
	to_sta(t, &m1);
	m2b = q_pop(&t->to_ap);
	CHECK(m2.data && m2b.data && m2.len == m2b.len);
	get_payload(t, &m2, WPA_PQC_SUBTYPE_CT, ct);
	get_payload(t, &m2b, WPA_PQC_SUBTYPE_CT, ct2);
	CHECK(os_memcmp(ct, ct2, t->p->ct_len) == 0);
	CHECK(os_memcmp(frame_key(&m2)->key_nonce, frame_key(&m2b)->key_nonce,
			WPA_NONCE_LEN) == 0);
	CHECK(os_memcmp(frame_key(&m1)->replay_counter,
			frame_key(&m2b)->replay_counter,
			WPA_REPLAY_COUNTER_LEN) == 0);
	CHECK(os_memcmp(frame_mic(&m2), frame_mic(&m2b), t->p->mic_len) != 0);
	to_ap(t, &m2b);
	/* The late first copy must not disturb the handshake */
	to_ap(t, &m2);
	pump(t);
	CHECK(is_completed(t) && t->sta_tk_installs == 1);
	frame_free(&m1);
	frame_free(&m2);
	frame_free(&m2b);
}


/* Message 4/4 is lost; repeated message 3/4 must not reinstall the TK */
static void test_lost_m4(struct test *t)
{
	struct frame m3, m4;

	CHECK(test_assoc(t) == 0);
	m3 = q_pop(&t->to_sta);
	to_sta(t, &m3);
	frame_free(&m3);
	m4 = q_pop(&t->to_ap);
	to_ap(t, &m4);
	frame_free(&m4);
	m3 = q_pop(&t->to_sta);
	to_sta(t, &m3);
	frame_free(&m3);
	m4 = q_pop(&t->to_ap); /* lost */
	CHECK(m4.data != NULL);
	frame_free(&m4);
	run_ms(150);
	CHECK(q_len(&t->to_sta) == 1);
	pump(t);
	CHECK(is_completed(t) && t->sta_tk_installs == 1);
}


/*
 * An attacker injects message 1/4 with its own ek before (first) or after the
 * genuine one.
 */
static void test_forged_ek(struct test *t, bool first)
{
	struct frame m1, forged, m2;
	u8 ek[WPA_PQC_EK_MAX_LEN], dk[WPA_PQC_DK_MAX_LEN];

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);
	forged = frame_dup(&m1);
	CHECK(wpa_pqc_keygen(t->p, ek, dk) == 0);
	frame_set_payload(t, &forged, WPA_PQC_SUBTYPE_EK, ek, t->p->ek_len);

	if (first) {
		to_sta(t, &forged);
		m2 = q_pop(&t->to_ap);
		CHECK(m2.data != NULL);
		/* AP detects that this is not a response to its ek */
		to_ap(t, &m2);
		CHECK(t->ap_deauth == 0 && !q_len(&t->to_sta));
		frame_free(&m2);
		/* Too soon after the previous attempt; discarded */
		to_sta(t, &m1);
		CHECK(!q_len(&t->to_ap));
		/* AP continues to retransmit the genuine ek */
		run_ms(1200);
		while (q_len(&t->to_sta) > 1) {
			struct frame f = q_pop(&t->to_sta);

			frame_free(&f);
		}
		pump(t);
	} else {
		to_sta(t, &m1);
		m2 = q_pop(&t->to_ap);
		CHECK(m2.data != NULL);
		run_ms(600);
		to_sta(t, &forged);
		CHECK(q_len(&t->to_ap) == 1);
		/* Message 3/4 for the earlier attempt is still accepted */
		to_ap(t, &m2);
		frame_free(&m2);
		pump(t);
	}
	CHECK(is_completed(t) && !t->ap_deauth && !t->sta_deauth);
	frame_free(&m1);
	frame_free(&forged);
}


static void test_forged_ek_first(struct test *t)
{
	test_forged_ek(t, true);
}


static void test_forged_ek_second(struct test *t)
{
	test_forged_ek(t, false);
}


/* Forged messages 2/4 must not consume the decapsulation key */
static void test_forged_m2(struct test *t)
{
	struct frame m1, m2, f;
	size_t kd_len;

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);
	to_sta(t, &m1);
	m2 = q_pop(&t->to_ap);

	f = frame_dup(&m2); /* modified ciphertext */
	f.data[f.len - 1] ^= 1;
	to_ap(t, &f);
	frame_free(&f);

	f = frame_dup(&m2); /* invalid MIC */
	frame_mic(&f)[0] ^= 1;
	to_ap(t, &f);
	frame_free(&f);

	f = frame_dup(&m2); /* other SNonce */
	frame_key(&f)->key_nonce[0] ^= 1;
	to_ap(t, &f);
	frame_free(&f);

	f = frame_dup(&m2); /* no PQC-KDE */
	frame_key_data(t, &f, &kd_len);
	kd_len -= wpa_pqc_kdes_len(t->p->ct_len);
	WPA_PUT_BE16(frame_mic(&f) + t->p->mic_len, kd_len);
	f.len -= wpa_pqc_kdes_len(t->p->ct_len);
	WPA_PUT_BE16(f.data + 2, f.len - 4);
	to_ap(t, &f);
	frame_free(&f);

	f = frame_dup(&m2); /* unexpected replay counter */
	frame_key(&f)->replay_counter[7] ^= 0x40;
	to_ap(t, &f);
	frame_free(&f);

	CHECK(!q_len(&t->to_sta) && !t->ap_deauth);
	to_ap(t, &m2);
	CHECK(q_len(&t->to_sta) == 1);
	pump(t);
	CHECK(is_completed(t));
	frame_free(&m1);
	frame_free(&m2);
}


static void test_forged_m3(struct test *t)
{
	struct frame m, m3, f;

	CHECK(test_assoc(t) == 0);
	m = q_pop(&t->to_sta);
	to_sta(t, &m);
	frame_free(&m);
	m = q_pop(&t->to_ap);
	to_ap(t, &m);
	frame_free(&m);
	m3 = q_pop(&t->to_sta);

	f = frame_dup(&m3); /* modified Key Data */
	f.data[f.len - 1] ^= 1;
	to_sta(t, &f);
	frame_free(&f);

	f = frame_dup(&m3); /* other ANonce */
	frame_key(&f)->key_nonce[0] ^= 1;
	to_sta(t, &f);
	frame_free(&f);

	CHECK(!q_len(&t->to_ap) && !t->sta_deauth && !t->sta_tk_installs);
	to_sta(t, &m3);
	CHECK(q_len(&t->to_ap) == 1);
	pump(t);
	CHECK(is_completed(t));
	frame_free(&m3);
}


/* No fallback when message 1/4 does not have a valid ek */
static void test_invalid_m1(struct test *t)
{
	struct frame m1, f;
	size_t kd_len, kdes_len = wpa_pqc_kdes_len(t->p->ek_len);
	u8 *kd, bad[WPA_PQC_EK_MAX_LEN];

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);

	f = frame_dup(&m1); /* no PQC-KDE */
	frame_key_data(t, &f, &kd_len);
	WPA_PUT_BE16(frame_mic(&f) + t->p->mic_len, kd_len - kdes_len);
	f.len -= kdes_len;
	WPA_PUT_BE16(f.data + 2, f.len - 4);
	to_sta(t, &f);
	frame_free(&f);

	f = frame_dup(&m1); /* wrong subtype */
	get_payload(t, &m1, WPA_PQC_SUBTYPE_EK, bad);
	frame_set_payload(t, &f, WPA_PQC_SUBTYPE_CT, bad, t->p->ek_len);
	to_sta(t, &f);
	frame_free(&f);

	f = frame_dup(&m1); /* data type of the other profile */
	kd = frame_key_data(t, &f, &kd_len) + kd_len - kdes_len;
	kd[5] ^= 0x01;
	to_sta(t, &f);
	frame_free(&f);

	f = frame_dup(&m1); /* fragment index */
	kd = frame_key_data(t, &f, &kd_len) + kd_len - kdes_len;
	kd[7] ^= 0x04;
	to_sta(t, &f);
	frame_free(&f);

	f = frame_dup(&m1); /* FIPS 203 modulus check: coefficient >= q */
	bad[0] = 0xff;
	bad[1] |= 0x0f;
	frame_set_payload(t, &f, WPA_PQC_SUBTYPE_EK, bad, t->p->ek_len);
	to_sta(t, &f);
	frame_free(&f);

	CHECK(!q_len(&t->to_ap) && !t->sta_deauth);
	/* Discarded messages do not count as attempts */
	to_sta(t, &m1);
	CHECK(q_len(&t->to_ap) == 1);
	pump(t);
	CHECK(is_completed(t));
	frame_free(&m1);
}


static void test_pmk_mismatch(struct test *t)
{
	CHECK(test_assoc(t) == 0);
	t->pmk[0] ^= 1;
	wpa_sm_set_pmk(t->supp, t->pmk, PMK_LEN, NULL, NULL);
	t->pmk[0] ^= 1;
	pump(t);
	CHECK(!t->ap_tk_installs && !t->sta_tk_installs);
	CHECK(!is_completed(t));
}


/* OCV mismatch ends the handshake */
static void test_ocv_sta(struct test *t)
{
	t->sta_freq = 2437;
	CHECK(test_assoc(t) == 0);
	pump(t);
	CHECK(!t->ap_tk_installs && !t->sta_tk_installs);
	CHECK(t->ap_deauth == 1);
}


static void test_ocv_ap(struct test *t)
{
	struct frame m;

	CHECK(test_assoc(t) == 0);
	m = q_pop(&t->to_sta);
	to_sta(t, &m);
	frame_free(&m);
	m = q_pop(&t->to_ap);
	to_ap(t, &m);
	frame_free(&m);
	t->sta_freq = 2437;
	m = q_pop(&t->to_sta);
	CHECK(m.data != NULL);
	to_sta(t, &m);
	frame_free(&m);
	CHECK(!t->sta_tk_installs && t->sta_deauth == 1);
}


/* The attempt is forgotten if message 3/4 does not arrive in time */
static void test_sta_timeout(struct test *t)
{
	struct frame m;

	CHECK(test_assoc(t) == 0);
	m = q_pop(&t->to_sta);
	to_sta(t, &m);
	frame_free(&m);
	m = q_pop(&t->to_ap);
	to_ap(t, &m);
	frame_free(&m);
	m = q_pop(&t->to_sta);
	CHECK(m.data != NULL);
	run_ms(10100);
	to_sta(t, &m);
	frame_free(&m);
	CHECK(!t->sta_tk_installs && !q_len(&t->to_ap));
	/* The AP has given up as well */
	CHECK(t->ap_deauth == 1);
}


static void test_rekey(struct test *t)
{
	u8 tk[32], ek[WPA_PQC_EK_MAX_LEN], ek2[WPA_PQC_EK_MAX_LEN];
	struct frame m1;
	unsigned int gtk;

	CHECK(test_assoc(t) == 0);
	m1 = q_pop(&t->to_sta);
	get_payload(t, &m1, WPA_PQC_SUBTYPE_EK, ek);
	to_sta(t, &m1);
	frame_free(&m1);
	pump(t);
	CHECK(is_completed(t));
	os_memcpy(tk, t->sta_tk, sizeof(tk));
	gtk = t->sta_gtk_installs;

	/* The Group Key Handshake uses K_mic as well */
	CHECK(wpa_auth_rekey_gtk(t->auth_group) == 0);
	pump(t);
	CHECK(t->sta_gtk_installs > gtk && !t->ap_deauth);

	run_ms(600);
	CHECK(wpa_auth_rekey_ptk(t->auth_group, t->auth) == 0);
	settle();
	CHECK(q_len(&t->to_sta) == 1);
	m1 = q_pop(&t->to_sta);
	if (m1.data) {
		get_payload(t, &m1, WPA_PQC_SUBTYPE_EK, ek2);
		CHECK(os_memcmp(ek, ek2, t->p->ek_len) != 0);
		to_sta(t, &m1);
	}
	frame_free(&m1);
	pump(t);
	CHECK(is_completed(t) && t->sta_tk_installs == 2);
	CHECK(os_memcmp(tk, t->sta_tk, t->sta_tk_len) != 0);
}


/* Known answers from an independent implementation; see gen-vectors.py */
#include "vectors.h"

static void test_vectors(struct test *t)
{
	const struct pqc_vector *v = &vectors[
		t->p->akmp == WPA_KEY_MGMT_SAE_PQC_768];
	u8 aa[ETH_ALEN], spa[ETH_ALEN], an[WPA_NONCE_LEN], sn[WPA_NONCE_LEN];
	u8 pmk[PMK_LEN], ss[WPA_PQC_SS_LEN];
	u8 ek[WPA_PQC_EK_MAX_LEN], ct[WPA_PQC_CT_MAX_LEN];
	u8 ek_hash[WPA_PQC_HASH_MAX_LEN], ctx0_hash[WPA_PQC_HASH_MAX_LEN];
	u8 kck0[WPA_KCK_MAX_LEN], cs0[WPA_PQC_HASH_MAX_LEN];
	u8 kdes[2000], kdes_hash[32], mic[WPA_EAPOL_KEY_MIC_MAX_LEN];
	const u8 *addr[1];
	size_t len;
	struct wpa_ptk ptk;

	os_memset(aa, 0x01, sizeof(aa));
	os_memset(spa, 0x02, sizeof(spa));
	os_memset(an, 0x03, sizeof(an));
	os_memset(sn, 0x04, sizeof(sn));
	os_memset(pmk, 0x05, sizeof(pmk));
	os_memset(ss, 0x06, sizeof(ss));
	os_memset(ek, 0x07, sizeof(ek));
	os_memset(ct, 0x08, sizeof(ct));

	CHECK(wpa_pqc_hash(t->p, ek, t->p->ek_len, ek_hash) == 0);
	CHECK(wpa_pqc_derive_bootstrap(t->p, pmk, PMK_LEN, aa, spa, an, sn,
				       ek_hash, ctx0_hash, kck0, cs0) == 0);
	CHECK(os_memcmp(kck0, v->kck0, t->p->kck_len) == 0);
	CHECK(os_memcmp(cs0, v->cs0, t->p->hash_len) == 0);
	CHECK(wpa_pqc_derive_ptk(t->p, pmk, PMK_LEN, t->p->pairwise_cipher,
				 ctx0_hash, cs0, ct, ss, &ptk) == 0);
	CHECK(ptk.kck_len == t->p->kck_len &&
	      os_memcmp(ptk.kck, v->k_mic, ptk.kck_len) == 0);
	CHECK(ptk.kek_len == t->p->kek_len &&
	      os_memcmp(ptk.kek, v->kek_h, ptk.kek_len) == 0);
	CHECK(ptk.tk_len == (size_t) wpa_cipher_key_len(
		      t->p->pairwise_cipher) &&
	      os_memcmp(ptk.tk, v->tk_h, ptk.tk_len) == 0);

	len = wpa_pqc_add_kdes(kdes, t->p, WPA_PQC_SUBTYPE_EK, ek,
			       t->p->ek_len) - kdes;
	CHECK(len == v->kdes_len && len == wpa_pqc_kdes_len(t->p->ek_len));
	addr[0] = kdes;
	CHECK(sha256_vector(1, addr, &len, kdes_hash) == 0 &&
	      os_memcmp(kdes_hash, v->kdes_sha256, 32) == 0);

	CHECK(wpa_eapol_key_mic(kck0, t->p->kck_len, t->p->akmp, 0,
				kdes, 100, mic) == 0 &&
	      os_memcmp(mic, v->mic, t->p->mic_len) == 0);
	CHECK(wpa_mic_len(t->p->akmp, PMK_LEN) == t->p->mic_len);
}


static const struct {
	const char *name;
	void (*func)(struct test *t);
} tests[] = {
	{ "known answers", test_vectors },
	{ "successful handshake", test_basic },
	{ "lost message 1/4", test_lost_m1 },
	{ "lost message 2/4", test_lost_m2 },
	{ "lost message 4/4", test_lost_m4 },
	{ "forged ek before the genuine one", test_forged_ek_first },
	{ "forged ek after the genuine one", test_forged_ek_second },
	{ "forged message 2/4", test_forged_m2 },
	{ "forged message 3/4", test_forged_m3 },
	{ "invalid message 1/4", test_invalid_m1 },
	{ "PMK mismatch", test_pmk_mismatch },
	{ "OCV mismatch detected by AP", test_ocv_sta },
	{ "OCV mismatch detected by STA", test_ocv_ap },
	{ "GTK and PTK rekeying", test_rekey },
	{ "STA attempt timeout", test_sta_timeout },
};


int main(int argc, char *argv[])
{
	static const int akms[] = {
		WPA_KEY_MGMT_SAE_PQC_512, WPA_KEY_MGMT_SAE_PQC_768
	};
	size_t a, i;
	int num = 0, failed = 0;
	const char *only = NULL;

	/* Usage: test-pqc-handshake [-d] [512|768] */
	setvbuf(stdout, NULL, _IOLBF, 0);
	wpa_debug_level = MSG_ERROR + 1;
	if (argc > 1 && os_strcmp(argv[1], "-d") == 0) {
		wpa_debug_level = MSG_MSGDUMP;
		argv++;
		argc--;
	}
	if (argc > 1)
		only = argv[1];
	if (os_program_init())
		return 1;

	for (a = 0; a < ARRAY_SIZE(akms); a++) {
		if (only && !os_strstr(wpa_key_mgmt_txt(akms[a],
							WPA_PROTO_RSN), only))
			continue;
		for (i = 0; i < ARRAY_SIZE(tests); i++) {
			struct test *t;

			printf("%s: %s\n",
			       wpa_key_mgmt_txt(akms[a], WPA_PROTO_RSN),
			       tests[i].name);
			failures = 0;
			t = test_init(akms[a]);
			tests[i].func(t);
			test_deinit(t);
			num++;
			if (failures)
				failed++;
		}
	}
	os_program_deinit();

	printf("%d tests, %d failed\n", num, failed);
	return failed ? 1 : 0;
}
