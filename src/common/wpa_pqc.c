// SPDX-License-Identifier: BSD-3-Clause
/*
 * WPA3-PQC - Hybrid SAE + ML-KEM 4-way handshake helpers
 * Copyright (c) 2026, 80211-PQC
 *
 * This file contains the parts of WPA3-PQC that are shared by the
 * Authenticator and the Supplicant: the profiles, the PQC-KDE encoding, and
 * the hybrid key schedule. ML-KEM itself is provided by liboqs.
 */

#include "utils/includes.h"
#include <oqs/oqs.h>

#include "utils/common.h"
#include "utils/wpabuf.h"
#include "crypto/crypto.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "common/defs.h"
#include "common/ieee802_11_defs.h"
#include "wpa_pqc.h"


static const struct wpa_pqc_profile wpa_pqc_profiles[] = {
	{
		.akmp = WPA_KEY_MGMT_SAE_PQC_512,
		.akm_suite = RSN_AUTH_KEY_MGMT_SAE_PQC_512,
		.kde_type = WPA_PQC_KDE_TYPE_512,
		.kem_alg = OQS_KEM_alg_ml_kem_512,
		.ek_len = 800,
		.dk_len = 1632,
		.ct_len = 768,
		.hash_len = SHA256_MAC_LEN,
		.kck_len = 16,
		.kek_len = 16,
		.mic_len = 16,
		.sae_group = 19,
		.pairwise_cipher = WPA_CIPHER_CCMP,
		.group_cipher = WPA_CIPHER_CCMP,
		.group_mgmt_cipher = WPA_CIPHER_AES_128_CMAC,
	},
	{
		.akmp = WPA_KEY_MGMT_SAE_PQC_768,
		.akm_suite = RSN_AUTH_KEY_MGMT_SAE_PQC_768,
		.kde_type = WPA_PQC_KDE_TYPE_768,
		.kem_alg = OQS_KEM_alg_ml_kem_768,
		.ek_len = 1184,
		.dk_len = 2400,
		.ct_len = 1088,
		.hash_len = SHA384_MAC_LEN,
		.kck_len = 24,
		.kek_len = 32,
		.mic_len = 24,
		.sae_group = 20,
		.pairwise_cipher = WPA_CIPHER_GCMP_256,
		.group_cipher = WPA_CIPHER_GCMP_256,
		.group_mgmt_cipher = WPA_CIPHER_BIP_GMAC_256,
	},
};


/**
 * wpa_pqc_get_profile - Get the WPA3-PQC profile of an AKM
 * @akmp: Negotiated AKM (a single WPA_KEY_MGMT_* value)
 * Returns: Profile or %NULL if this is not a WPA3-PQC AKM
 */
const struct wpa_pqc_profile * wpa_pqc_get_profile(int akmp)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(wpa_pqc_profiles); i++) {
		if (wpa_pqc_profiles[i].akmp == akmp)
			return &wpa_pqc_profiles[i];
	}

	return NULL;
}


static OQS_KEM * wpa_pqc_kem_init(const struct wpa_pqc_profile *p)
{
	OQS_KEM *kem;

	kem = OQS_KEM_new(p->kem_alg);
	if (!kem) {
		wpa_printf(MSG_ERROR, "PQC: %s is not enabled in liboqs",
			   p->kem_alg);
		return NULL;
	}

	if (kem->length_public_key != p->ek_len ||
	    kem->length_secret_key != p->dk_len ||
	    kem->length_ciphertext != p->ct_len ||
	    kem->length_shared_secret != WPA_PQC_SS_LEN) {
		wpa_printf(MSG_ERROR, "PQC: Unexpected %s parameters",
			   p->kem_alg);
		OQS_KEM_free(kem);
		return NULL;
	}

	return kem;
}


int wpa_pqc_keygen(const struct wpa_pqc_profile *p, u8 *ek, u8 *dk)
{
	OQS_KEM *kem;
	int ret;

	kem = wpa_pqc_kem_init(p);
	if (!kem)
		return -1;
	ret = OQS_KEM_keypair(kem, ek, dk) == OQS_SUCCESS ? 0 : -1;
	OQS_KEM_free(kem);
	return ret;
}


/*
 * FIPS 203, Section 7.2, modulus check: every 12-bit coefficient of the
 * encapsulation key has to be less than q. The type (length) check is done when
 * the PQC-KDE is parsed. liboqs may or may not do this depending on which
 * ML-KEM implementation was built in, so do not depend on that.
 */
static bool wpa_pqc_ek_valid(const struct wpa_pqc_profile *p, const u8 *ek)
{
	size_t i;

	/* The last 32 octets are the seed rho */
	for (i = 0; i + 3 <= p->ek_len - 32; i += 3) {
		u16 a = ek[i] | ((u16) (ek[i + 1] & 0x0f) << 8);
		u16 b = (ek[i + 1] >> 4) | ((u16) ek[i + 2] << 4);

		if (a >= 3329 || b >= 3329)
			return false;
	}

	return true;
}


int wpa_pqc_encaps(const struct wpa_pqc_profile *p, const u8 *ek, u8 *ct,
		   u8 *ss)
{
	OQS_KEM *kem;
	int ret;

	if (!wpa_pqc_ek_valid(p, ek)) {
		wpa_printf(MSG_INFO, "PQC: Invalid ML-KEM encapsulation key");
		return -1;
	}

	kem = wpa_pqc_kem_init(p);
	if (!kem)
		return -1;
	ret = OQS_KEM_encaps(kem, ct, ss, ek) == OQS_SUCCESS ? 0 : -1;
	OQS_KEM_free(kem);
	return ret;
}


int wpa_pqc_decaps(const struct wpa_pqc_profile *p, const u8 *dk, const u8 *ct,
		   u8 *ss)
{
	OQS_KEM *kem;
	int ret;

	kem = wpa_pqc_kem_init(p);
	if (!kem)
		return -1;
	ret = OQS_KEM_decaps(kem, ss, ct, dk) == OQS_SUCCESS ? 0 : -1;
	OQS_KEM_free(kem);
	return ret;
}


int wpa_pqc_hash(const struct wpa_pqc_profile *p, const u8 *data, size_t len,
		 u8 *hash)
{
	if (p->hash_len == SHA384_MAC_LEN)
		return sha384_vector(1, &data, &len, hash);
	return sha256_vector(1, &data, &len, hash);
}


/* HKDF-Extract (RFC 5869) */
static int wpa_pqc_hkdf_extract(const struct wpa_pqc_profile *p,
				const u8 *salt, size_t salt_len,
				const u8 *ikm, size_t ikm_len, u8 *prk)
{
	if (p->hash_len == SHA384_MAC_LEN)
		return hmac_sha384(salt, salt_len, ikm, ikm_len, prk);
	return hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}


/* HKDF-Expand (RFC 5869); hmac_sha*_kdf() without a label is this function */
static int wpa_pqc_hkdf_expand(const struct wpa_pqc_profile *p,
			       const u8 *prk, size_t prk_len,
			       const u8 *info, size_t info_len,
			       u8 *out, size_t out_len)
{
	if (p->hash_len == SHA384_MAC_LEN)
		return hmac_sha384_kdf(prk, prk_len, NULL, info, info_len,
				       out, out_len);
	return hmac_sha256_kdf(prk, prk_len, NULL, info, info_len,
			       out, out_len);
}


/* Enc(x) = 16-bit big endian length of x || x */
static void wpa_pqc_put_enc(struct wpabuf *buf, const void *data, size_t len)
{
	wpabuf_put_be16(buf, len);
	wpabuf_put_data(buf, data, len);
}


static void wpa_pqc_put_enc_str(struct wpabuf *buf, const char *str)
{
	wpa_pqc_put_enc(buf, str, os_strlen(str));
}


/**
 * wpa_pqc_derive_bootstrap - Derive the bootstrap keys KCK0 and CS0
 * @p: WPA3-PQC profile
 * @pmk: PMK_SAE
 * @pmk_len: Length of @pmk
 * @aa: Authenticator address
 * @spa: Supplicant address
 * @anonce: ANonce
 * @snonce: SNonce
 * @ek_hash: H(ek) of the encapsulation key that the AP sent (Authenticator) or
 *	that was received (Supplicant)
 * @ctx0_hash: Buffer for H(ctx0) (p->hash_len octets)
 * @kck0: Buffer for KCK0 (p->kck_len octets)
 * @cs0: Buffer for CS0 (p->hash_len octets)
 * Returns: 0 on success, -1 on failure
 *
 * ctx0 = Enc("WPA3-PQC-v1-boot") || Enc(AA) || Enc(SPA) || Enc(ANonce) ||
 *	Enc(SNonce) || Enc(AKM) || Enc(H(ek))
 * KCK0 || CS0 = HKDF-Expand(PMK_SAE, H(ctx0), L_KCK + L_CS)
 */
int wpa_pqc_derive_bootstrap(const struct wpa_pqc_profile *p,
			     const u8 *pmk, size_t pmk_len,
			     const u8 *aa, const u8 *spa,
			     const u8 *anonce, const u8 *snonce,
			     const u8 *ek_hash, u8 *ctx0_hash,
			     u8 *kck0, u8 *cs0)
{
	struct wpabuf *ctx;
	u8 akm[RSN_SELECTOR_LEN];
	u8 okm[WPA_KCK_MAX_LEN + WPA_PQC_HASH_MAX_LEN];
	int ret = -1;

	if (pmk_len != WPA_PQC_PMK_LEN) {
		wpa_printf(MSG_INFO, "PQC: Unexpected PMK length %zu", pmk_len);
		return -1;
	}

	ctx = wpabuf_alloc(256);
	if (!ctx)
		return -1;

	RSN_SELECTOR_PUT(akm, p->akm_suite);
	wpa_pqc_put_enc_str(ctx, "WPA3-PQC-v1-boot");
	wpa_pqc_put_enc(ctx, aa, ETH_ALEN);
	wpa_pqc_put_enc(ctx, spa, ETH_ALEN);
	wpa_pqc_put_enc(ctx, anonce, WPA_NONCE_LEN);
	wpa_pqc_put_enc(ctx, snonce, WPA_NONCE_LEN);
	wpa_pqc_put_enc(ctx, akm, sizeof(akm));
	wpa_pqc_put_enc(ctx, ek_hash, p->hash_len);

	if (wpa_pqc_hash(p, wpabuf_head(ctx), wpabuf_len(ctx), ctx0_hash) < 0 ||
	    wpa_pqc_hkdf_expand(p, pmk, pmk_len, ctx0_hash, p->hash_len, okm,
				p->kck_len + p->hash_len) < 0)
		goto fail;

	os_memcpy(kck0, okm, p->kck_len);
	os_memcpy(cs0, okm + p->kck_len, p->hash_len);
	wpa_hexdump(MSG_DEBUG, "PQC: H(ctx0)", ctx0_hash, p->hash_len);
	wpa_hexdump_key(MSG_DEBUG, "PQC: KCK0", kck0, p->kck_len);
	wpa_hexdump_key(MSG_DEBUG, "PQC: CS0", cs0, p->hash_len);
	ret = 0;
fail:
	forced_memzero(okm, sizeof(okm));
	wpabuf_free(ctx);
	return ret;
}


/**
 * wpa_pqc_derive_ptk - Derive the hybrid PTK and the EAPOL-Key MIC key
 * @p: WPA3-PQC profile
 * @pmk: PMK_SAE
 * @pmk_len: Length of @pmk
 * @cipher: Negotiated pairwise cipher (WPA_CIPHER_*)
 * @ctx0_hash: H(ctx0) from wpa_pqc_derive_bootstrap()
 * @cs0: CS0 from wpa_pqc_derive_bootstrap()
 * @ct: ML-KEM ciphertext
 * @ss: ML-KEM shared secret
 * @ptk: Buffer for the PTK
 * Returns: 0 on success, -1 on failure
 *
 * ctx = Enc("WPA3-PQC-v1") || Enc(H(ctx0)) || Enc(Pairwise) || Enc(ct)
 * PMK_H = HKDF-Extract(salt = ss, IKM = CS0)
 * KCK_H || KEK_H || TK_H = HKDF-Expand(PMK_H, H(ctx), L_KCK + L_KEK + L_TK)
 * K_mic = HKDF-Expand(PMK_SAE, H(Enc("WPA3-PQC-v1-mic") || Enc(H(ctx)) ||
 *	Enc(KCK_H)), L_KCK)
 *
 * K_mic, and not KCK_H, is the MIC key of EAPOL-Key messages 3/4 and 4/4 and of
 * all the following EAPOL-Key frames. KCK_H has no other use, so ptk->kck is
 * set to K_mic and KCK_H is erased.
 */
int wpa_pqc_derive_ptk(const struct wpa_pqc_profile *p,
		       const u8 *pmk, size_t pmk_len, int cipher,
		       const u8 *ctx0_hash, const u8 *cs0,
		       const u8 *ct, const u8 *ss, struct wpa_ptk *ptk)
{
	struct wpabuf *ctx;
	u8 pairwise[RSN_SELECTOR_LEN];
	u8 hash[WPA_PQC_HASH_MAX_LEN];
	u8 pmk_h[WPA_PQC_HASH_MAX_LEN];
	u8 okm[WPA_KCK_MAX_LEN + WPA_KEK_MAX_LEN + WPA_TK_MAX_LEN];
	u8 k_mic[WPA_KCK_MAX_LEN];
	size_t tk_len;
	u32 suite;
	int ret = -1;

	os_memset(ptk, 0, sizeof(*ptk));

	suite = wpa_cipher_to_suite(WPA_PROTO_RSN, cipher);
	tk_len = wpa_cipher_key_len(cipher);
	if (pmk_len != WPA_PQC_PMK_LEN || !suite || !tk_len)
		return -1;
	RSN_SELECTOR_PUT(pairwise, suite);

	ctx = wpabuf_alloc(256 + p->ct_len);
	if (!ctx)
		return -1;

	wpa_pqc_put_enc_str(ctx, "WPA3-PQC-v1");
	wpa_pqc_put_enc(ctx, ctx0_hash, p->hash_len);
	wpa_pqc_put_enc(ctx, pairwise, sizeof(pairwise));
	wpa_pqc_put_enc(ctx, ct, p->ct_len);
	if (wpa_pqc_hash(p, wpabuf_head(ctx), wpabuf_len(ctx), hash) < 0)
		goto fail;
	wpa_hexdump(MSG_DEBUG, "PQC: H(ctx)", hash, p->hash_len);

	if (wpa_pqc_hkdf_extract(p, ss, WPA_PQC_SS_LEN, cs0, p->hash_len,
				 pmk_h) < 0 ||
	    wpa_pqc_hkdf_expand(p, pmk_h, p->hash_len, hash, p->hash_len, okm,
				p->kck_len + p->kek_len + tk_len) < 0)
		goto fail;

	wpabuf_free(ctx);
	ctx = wpabuf_alloc(256);
	if (!ctx)
		goto fail;
	wpa_pqc_put_enc_str(ctx, "WPA3-PQC-v1-mic");
	wpa_pqc_put_enc(ctx, hash, p->hash_len);
	wpa_pqc_put_enc(ctx, okm, p->kck_len);
	if (wpa_pqc_hash(p, wpabuf_head(ctx), wpabuf_len(ctx), hash) < 0 ||
	    wpa_pqc_hkdf_expand(p, pmk, pmk_len, hash, p->hash_len, k_mic,
				p->kck_len) < 0)
		goto fail;

	ptk->kck_len = p->kck_len;
	ptk->kek_len = p->kek_len;
	ptk->tk_len = tk_len;
	ptk->ptk_len = p->kck_len + p->kek_len + tk_len;
	os_memcpy(ptk->kck, k_mic, p->kck_len);
	os_memcpy(ptk->kek, okm + p->kck_len, p->kek_len);
	os_memcpy(ptk->tk, okm + p->kck_len + p->kek_len, tk_len);
	wpa_hexdump_key(MSG_DEBUG, "PQC: PMK_H", pmk_h, p->hash_len);
	wpa_hexdump_key(MSG_DEBUG, "PQC: K_mic", ptk->kck, ptk->kck_len);
	wpa_hexdump_key(MSG_DEBUG, "PQC: KEK_H", ptk->kek, ptk->kek_len);
	wpa_hexdump_key(MSG_DEBUG, "PQC: TK_H", ptk->tk, ptk->tk_len);
	ret = 0;
fail:
	forced_memzero(hash, sizeof(hash));
	forced_memzero(pmk_h, sizeof(pmk_h));
	forced_memzero(okm, sizeof(okm));
	forced_memzero(k_mic, sizeof(k_mic));
	wpabuf_clear_free(ctx);
	return ret;
}


/**
 * wpa_pqc_kdes_len - Get the length of a PQC-KDE group
 * @payload_len: Length of the encapsulation key or the ciphertext
 * Returns: Number of Key Data octets needed for the payload
 */
size_t wpa_pqc_kdes_len(size_t payload_len)
{
	return payload_len + WPA_PQC_KDE_HDR_LEN *
		((payload_len + WPA_PQC_KDE_MAX_FRAGMENT - 1) /
		 WPA_PQC_KDE_MAX_FRAGMENT);
}


/**
 * wpa_pqc_add_kdes - Write an ML-KEM payload as a PQC-KDE group
 * @pos: Buffer with at least wpa_pqc_kdes_len(payload_len) octets
 * @p: WPA3-PQC profile
 * @subtype: Payload type
 * @payload: Encapsulation key or ciphertext
 * @payload_len: Length of @payload
 * Returns: Pointer to the end of the written data
 */
u8 * wpa_pqc_add_kdes(u8 *pos, const struct wpa_pqc_profile *p,
		      enum wpa_pqc_subtype subtype, const u8 *payload,
		      size_t payload_len)
{
	u8 idx = 0;

	while (payload_len) {
		size_t frag = payload_len;
		u8 ctrl = idx++ << WPA_PQC_KDE_CTRL_INDEX_SHIFT;

		if (frag > WPA_PQC_KDE_MAX_FRAGMENT) {
			frag = WPA_PQC_KDE_MAX_FRAGMENT;
			ctrl |= WPA_PQC_KDE_CTRL_MORE;
		}

		*pos++ = WLAN_EID_VENDOR_SPECIFIC;
		*pos++ = RSN_SELECTOR_LEN + 2 + frag;
		RSN_SELECTOR_PUT(pos, p->kde_type);
		pos += RSN_SELECTOR_LEN;
		*pos++ = subtype;
		*pos++ = ctrl;
		os_memcpy(pos, payload, frag);
		pos += frag;
		payload += frag;
		payload_len -= frag;
	}

	return pos;
}


/**
 * wpa_pqc_parse_kdes - Validate and reassemble the PQC-KDE group of a message
 * @p: WPA3-PQC profile of the negotiated AKM
 * @subtype: Payload type that this message has to carry
 * @key_data: Key Data field (not encrypted)
 * @key_data_len: Length of @key_data
 * @payload: Buffer for the payload (p->ek_len or p->ct_len octets)
 * Returns: 0 on success, -1 if there is no valid PQC-KDE group
 *
 * The Key Data field has to contain exactly one group with all its fragments
 * placed consecutively. The fragment index starts at 0 and has no gaps. All the
 * fragments except the last one have the maximum length and the more fragments
 * flag set. The reassembled payload has the exact length that the profile
 * defines. Reserved Control bits are ignored.
 */
int wpa_pqc_parse_kdes(const struct wpa_pqc_profile *p,
		       enum wpa_pqc_subtype subtype,
		       const u8 *key_data, size_t key_data_len, u8 *payload)
{
	const u8 *pos = key_data, *end = key_data + key_data_len;
	size_t len = 0, need;
	unsigned int idx = 0;
	bool started = false, done = false, closed = false;

	need = subtype == WPA_PQC_SUBTYPE_EK ? p->ek_len : p->ct_len;

	while (end - pos >= 2) {
		const u8 *ie = pos;
		size_t ie_len = ie[1], frag;
		u32 type;
		u8 ctrl;
		bool more;

		if (ie[0] == WLAN_EID_VENDOR_SPECIFIC && ie_len == 0)
			break; /* padding */
		if (ie_len > (size_t) (end - pos - 2)) {
			wpa_printf(MSG_DEBUG, "PQC: Truncated Key Data");
			return -1;
		}
		pos += 2 + ie_len;

		type = 0;
		if (ie[0] == WLAN_EID_VENDOR_SPECIFIC &&
		    ie_len >= RSN_SELECTOR_LEN)
			type = RSN_SELECTOR_GET(ie + 2);
		if (type != WPA_PQC_KDE_TYPE_512 &&
		    type != WPA_PQC_KDE_TYPE_768) {
			if (started)
				closed = true;
			continue;
		}

		if (done || closed) {
			wpa_printf(MSG_DEBUG,
				   "PQC: More than one PQC-KDE group");
			return -1;
		}
		if (type != p->kde_type || ie_len <= RSN_SELECTOR_LEN + 2 ||
		    ie[2 + RSN_SELECTOR_LEN] != subtype) {
			wpa_printf(MSG_DEBUG,
				   "PQC: PQC-KDE does not match the negotiated AKM and message");
			return -1;
		}

		started = true;
		ctrl = ie[2 + RSN_SELECTOR_LEN + 1];
		more = ctrl & WPA_PQC_KDE_CTRL_MORE;
		frag = ie_len - RSN_SELECTOR_LEN - 2;
		if (((ctrl >> WPA_PQC_KDE_CTRL_INDEX_SHIFT) &
		     WPA_PQC_KDE_CTRL_INDEX_MASK) != idx ||
		    (more && frag != WPA_PQC_KDE_MAX_FRAGMENT) ||
		    frag > need - len) {
			wpa_printf(MSG_DEBUG,
				   "PQC: Invalid PQC-KDE fragment (idx=%u ctrl=0x%x len=%zu)",
				   idx, ctrl, frag);
			return -1;
		}

		os_memcpy(payload + len, ie + 2 + RSN_SELECTOR_LEN + 2, frag);
		len += frag;
		idx++;
		done = !more;
	}

	if (!done || len != need) {
		wpa_printf(MSG_DEBUG,
			   "PQC: No complete PQC-KDE group (%zu/%zu octets)",
			   len, need);
		return -1;
	}

	return 0;
}
