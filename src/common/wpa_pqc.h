// SPDX-License-Identifier: BSD-3-Clause
/*
 * WPA3-PQC - Hybrid SAE + ML-KEM 4-way handshake helpers
 * Copyright (c) 2026, 80211-PQC
 */

#ifndef WPA_PQC_H
#define WPA_PQC_H

#ifdef CONFIG_PQC

#include "common/wpa_common.h"

/* PQC-KDE: Type (0xDD), Length, OUI, Data Type, PQC Subtype, Control,
 * Fragment */
#define WPA_PQC_KDE_TYPE_512 RSN_SELECTOR(0x00, 0x0f, 0xac, 0x20)
#define WPA_PQC_KDE_TYPE_768 RSN_SELECTOR(0x00, 0x0f, 0xac, 0x21)
#define WPA_PQC_KDE_HDR_LEN 8
#define WPA_PQC_KDE_MAX_FRAGMENT 249 /* 255 - OUI/Type/Subtype/Control */
#define WPA_PQC_KDE_CTRL_MORE 0x01
#define WPA_PQC_KDE_CTRL_INDEX_SHIFT 1
#define WPA_PQC_KDE_CTRL_INDEX_MASK 0x07

enum wpa_pqc_subtype {
	WPA_PQC_SUBTYPE_EK = 0x01, /* encapsulation key (message 1) */
	WPA_PQC_SUBTYPE_CT = 0x02, /* ciphertext (message 2) */
};

#define WPA_PQC_EK_MAX_LEN 1184
#define WPA_PQC_DK_MAX_LEN 2400
#define WPA_PQC_CT_MAX_LEN 1088
#define WPA_PQC_SS_LEN 32
#define WPA_PQC_HASH_MAX_LEN 48
#define WPA_PQC_PMK_LEN 32 /* PMK_SAE is 32 octets in both profiles */

struct wpa_pqc_profile {
	int akmp;		/* WPA_KEY_MGMT_* */
	u32 akm_suite;		/* AKM suite selector */
	u32 kde_type;		/* PQC-KDE OUI and Data Type */
	const char *kem_alg;	/* liboqs algorithm identifier */
	size_t ek_len;
	size_t dk_len;
	size_t ct_len;
	size_t hash_len;	/* |H|; also the length of CS0 */
	size_t kck_len;
	size_t kek_len;
	size_t mic_len;
	int sae_group;
	int pairwise_cipher;	/* WPA_CIPHER_* */
	int group_cipher;	/* WPA_CIPHER_* */
	int group_mgmt_cipher;	/* WPA_CIPHER_* */
};

const struct wpa_pqc_profile * wpa_pqc_get_profile(int akmp);

int wpa_pqc_keygen(const struct wpa_pqc_profile *p, u8 *ek, u8 *dk);
int wpa_pqc_encaps(const struct wpa_pqc_profile *p, const u8 *ek, u8 *ct,
		   u8 *ss);
int wpa_pqc_decaps(const struct wpa_pqc_profile *p, const u8 *dk, const u8 *ct,
		   u8 *ss);

int wpa_pqc_hash(const struct wpa_pqc_profile *p, const u8 *data, size_t len,
		 u8 *hash);
int wpa_pqc_derive_bootstrap(const struct wpa_pqc_profile *p,
			     const u8 *pmk, size_t pmk_len,
			     const u8 *aa, const u8 *spa,
			     const u8 *anonce, const u8 *snonce,
			     const u8 *ek_hash, u8 *ctx0_hash,
			     u8 *kck0, u8 *cs0);
int wpa_pqc_derive_ptk(const struct wpa_pqc_profile *p,
		       const u8 *pmk, size_t pmk_len, int cipher,
		       const u8 *ctx0_hash, const u8 *cs0,
		       const u8 *ct, const u8 *ss, struct wpa_ptk *ptk);

size_t wpa_pqc_kdes_len(size_t payload_len);
u8 * wpa_pqc_add_kdes(u8 *pos, const struct wpa_pqc_profile *p,
		      enum wpa_pqc_subtype subtype, const u8 *payload,
		      size_t payload_len);
int wpa_pqc_parse_kdes(const struct wpa_pqc_profile *p,
		       enum wpa_pqc_subtype subtype,
		       const u8 *key_data, size_t key_data_len, u8 *payload);

#endif /* CONFIG_PQC */

#endif /* WPA_PQC_H */
