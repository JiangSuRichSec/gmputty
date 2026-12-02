/*
 * SM2 public-key cryptography for PuTTY's SSH layer: the "sm2" key type
 * (used for host keys and for user authentication) and the "sm2-sm3"
 * key exchange.
 *
 * Wire formats follow the OpenSSH "SMx" extension shipped on openEuler
 * (the patch feature-add-SMx-support.patch), which is built on the
 * Chinese national standards:
 *
 *   - SM2 elliptic curve public key algorithm: GB/T 32918.2-2016
 *     (signatures) and GB/T 32918.3-2016 (key exchange), previously
 *     published as GM/T 0003.2-2012 and GM/T 0003.3-2012
 *   - SM3 hash function: GB/T 32905-2016 (see sm3.c)
 *
 * The extension defines:
 *
 *   "sm2"      a public key algorithm. The public key blob is
 *              string "sm2" || string "sm2" || string Q, where Q is
 *              the uncompressed point 0x04 || x || y (the same shape
 *              as an ECDSA key, with the curve name "sm2"). A
 *              signature is string "sm2" || string sig, where sig is
 *              the DER encoding of SEQUENCE { INTEGER r, INTEGER s },
 *              i.e. the form produced by OpenSSL's SM2 implementation
 *              which the server side uses.
 *
 *   "sm2-sm3"  a key exchange that uses the message flow of ordinary
 *              ECDH (RFC 5656), but derives the shared secret with the
 *              SM2 key agreement procedure rather than by simply
 *              multiplying the peer's ephemeral point.
 *
 * The curve arithmetic is shared with ECDSA (ecc-arithmetic.c), which
 * is written for general short Weierstrass curves and includes the
 * SM2 curve's non-zero 'a' parameter.
 */

#include <stdlib.h>
#include <assert.h>
#include <string.h>

#include "ssh.h"
#include "mpint.h"
#include "ecc.h"

/* ----------------------------------------------------------------------
 * The SM2 curve, from GB/T 32918.5-2016 section 4.2 (also GM/T
 * 0003.5-2012 section 4.2).
 */

static mp_int *sm2_a, *sm2_b, *sm2_G_x, *sm2_G_y;

const struct ec_curve *sm2_curve(void)
{
    static struct ec_curve curve = { 0 };
    static bool initialised = false;

    if (!initialised) {
        mp_int *p = MP_LITERAL(0xfffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff);
        mp_int *a = MP_LITERAL(0xfffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc);
        mp_int *b = MP_LITERAL(0x28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93);
        mp_int *G_x = MP_LITERAL(0x32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7);
        mp_int *G_y = MP_LITERAL(0xbc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0);
        mp_int *G_order = MP_LITERAL(0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123);

        /* For point decompression we need a value that isn't a square
         * mod p. Since p is 3 mod 4, -1 is one. */
        mp_int *one = mp_from_integer(1);
        mp_int *nonsquare_mod_p = mp_sub(p, one);

        curve.type = EC_WEIERSTRASS;
        curve.p = mp_copy(p);
        curve.fieldBits = mp_get_nbits(p);
        curve.fieldBytes = (curve.fieldBits + 7) / 8;
        curve.w.wc = ecc_weierstrass_curve(p, a, b, nonsquare_mod_p);
        curve.w.G = ecc_weierstrass_point_new(curve.w.wc, G_x, G_y);
        curve.w.G_order = mp_copy(G_order);
        curve.name = curve.textname = "sm2";

        /* The Z value computation needs the curve parameters and the
         * generator coordinates again, so keep copies of them. */
        sm2_a = mp_copy(a);
        sm2_b = mp_copy(b);
        sm2_G_x = mp_copy(G_x);
        sm2_G_y = mp_copy(G_y);

        mp_free(p);
        mp_free(a);
        mp_free(b);
        mp_free(G_x);
        mp_free(G_y);
        mp_free(G_order);
        mp_free(one);
        mp_free(nonsquare_mod_p);

        initialised = true;
    }

    return &curve;
}

/* ----------------------------------------------------------------------
 * Point encoding and decoding. Only uncompressed points are ever used
 * on the wire, and we don't accept any other form.
 */

static void sm2_put_mp_fixedlen(BinarySink *bs, mp_int *x, size_t nbytes)
{
    for (size_t i = nbytes; i--;)
        put_byte(bs, mp_get_byte(x, i));
}

static void sm2_put_point(WeierstrassPoint *P, const struct ec_curve *curve,
                          BinarySink *bs)
{
    mp_int *x, *y;
    ecc_weierstrass_get_affine(P, &x, &y);

    put_byte(bs, 0x04);
    sm2_put_mp_fixedlen(bs, x, curve->fieldBytes);
    sm2_put_mp_fixedlen(bs, y, curve->fieldBytes);

    mp_free(x);
    mp_free(y);
}

static WeierstrassPoint *sm2_decode_point(ptrlen encoded,
                                          const struct ec_curve *curve)
{
    if (encoded.len != 1 + 2 * curve->fieldBytes)
        return NULL;
    const unsigned char *p = (const unsigned char *)encoded.ptr;
    if (p[0] != 0x04)
        return NULL;

    mp_int *x = mp_from_bytes_be(make_ptrlen(p + 1, curve->fieldBytes));
    mp_int *y = mp_from_bytes_be(
        make_ptrlen(p + 1 + curve->fieldBytes, curve->fieldBytes));

    WeierstrassPoint *P = NULL;
    if (!mp_cmp_hs(x, curve->p) && !mp_cmp_hs(y, curve->p)) {
        P = ecc_weierstrass_point_new(curve->w.wc, x, y);
        if (!ecc_weierstrass_point_valid(P)) {
            ecc_weierstrass_point_free(P);
            P = NULL;
        }
    }

    mp_free(x);
    mp_free(y);
    return P;
}

WeierstrassPoint *sm2_public(mp_int *private_key)
{
    const struct ec_curve *curve = sm2_curve();

    mp_int *priv_reduced = mp_mod(private_key, curve->w.G_order);
    WeierstrassPoint *toret = ecc_weierstrass_multiply(
        curve->w.G, priv_reduced);
    mp_free(priv_reduced);
    return toret;
}

/* ----------------------------------------------------------------------
 * The Z value: a hash of the curve parameters, a public key and an
 * identifying string, which is prepended to every message that's
 * signed or hashed as part of the key agreement.
 */

static void sm2_compute_z(const unsigned char *id, size_t idlen,
                          WeierstrassPoint *pub, unsigned char *out)
{
    const struct ec_curve *curve = sm2_curve();
    mp_int *x, *y;
    ecc_weierstrass_get_affine(pub, &x, &y);

    ssh_hash *h = ssh_hash_new(&ssh_sm3);
    put_uint16(h, 8 * idlen);           /* ENTL: length of the id in bits */
    put_data(h, id, idlen);
    sm2_put_mp_fixedlen(BinarySink_UPCAST(h), sm2_a, curve->fieldBytes);
    sm2_put_mp_fixedlen(BinarySink_UPCAST(h), sm2_b, curve->fieldBytes);
    sm2_put_mp_fixedlen(BinarySink_UPCAST(h), sm2_G_x, curve->fieldBytes);
    sm2_put_mp_fixedlen(BinarySink_UPCAST(h), sm2_G_y, curve->fieldBytes);
    sm2_put_mp_fixedlen(BinarySink_UPCAST(h), x, curve->fieldBytes);
    sm2_put_mp_fixedlen(BinarySink_UPCAST(h), y, curve->fieldBytes);
    ssh_hash_final(h, out);

    mp_free(x);
    mp_free(y);
}

/* ----------------------------------------------------------------------
 * DER encoding of the signature pair (r, s).
 */

static void sm2_der_put_integer(strbuf *sb, mp_int *x)
{
    /* An unsigned integer in minimal form: just enough bytes to hold
     * the value, with a leading zero byte only if needed to keep the
     * sign bit clear. Zero is encoded as a single zero byte. */
    size_t nbytes = (mp_get_nbits(x) + 7) / 8;
    if (nbytes == 0)
        nbytes = 1;
    bool pad = mp_get_byte(x, nbytes - 1) & 0x80;

    put_byte(sb, 0x02);
    put_byte(sb, nbytes + pad);
    if (pad)
        put_byte(sb, 0);
    for (size_t i = nbytes; i--;)
        put_byte(sb, mp_get_byte(x, i));
}

static strbuf *sm2_der_encode_sig(mp_int *r, mp_int *s)
{
    strbuf *body = strbuf_new();
    sm2_der_put_integer(body, r);
    sm2_der_put_integer(body, s);

    strbuf *out = strbuf_new();
    put_byte(out, 0x30);
    assert(body->len < 0x80);           /* two 256-bit integers: always true */
    put_byte(out, body->len);
    put_datapl(out, ptrlen_from_strbuf(body));
    strbuf_free(body);
    return out;
}

/*
 * Strict DER decoding. We deliberately reject anything that isn't
 * exactly the encoding that OpenSSL would have produced, because a
 * signature with, e.g., a non-minimal length encoding has no legitimate
 * reason to turn up on the wire.
 */

static bool sm2_der_read_byte(ptrlen *tl, unsigned char *out)
{
    if (tl->len < 1)
        return false;
    *out = *(const unsigned char *)tl->ptr;
    tl->ptr = (const char *)tl->ptr + 1;
    tl->len--;
    return true;
}

static bool sm2_der_read_length(ptrlen *tl, size_t *out)
{
    unsigned char b;
    if (!sm2_der_read_byte(tl, &b))
        return false;

    if (!(b & 0x80)) {
        *out = b;
        return true;
    }

    /* Long form. Nothing we ever decode is longer than 65535 bytes, so
     * at most two length bytes are needed, and a value of less than 128
     * should have used the short form. */
    size_t n = b & 0x7f;
    if (n == 0 || n > 2 || tl->len < n)
        return false;

    size_t value = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c;
        if (!sm2_der_read_byte(tl, &c))
            return false;
        value = (value << 8) | c;
    }
    if (value < 0x80)
        return false;
    *out = value;
    return true;
}

static bool sm2_der_read_integer(ptrlen *tl, mp_int **out)
{
    unsigned char tag;
    size_t len;

    if (!sm2_der_read_byte(tl, &tag) || tag != 0x02)
        return false;
    if (!sm2_der_read_length(tl, &len))
        return false;
    if (len == 0 || tl->len < len)
        return false;

    ptrlen content = make_ptrlen(tl->ptr, len);
    const unsigned char *p = (const unsigned char *)content.ptr;
    if (p[0] & 0x80)
        return false;                   /* negative: never valid here */
    if (len > 1 && p[0] == 0 && !(p[1] & 0x80))
        return false;                   /* non-minimal: unwanted 0x00 */

    tl->ptr = (const char *)tl->ptr + len;
    tl->len -= len;
    *out = mp_from_bytes_be(content);
    return true;
}

static bool sm2_der_decode_sig(ptrlen sig, mp_int **r_out, mp_int **s_out)
{
    ptrlen tl = sig;
    unsigned char tag;
    size_t len;
    mp_int *r, *s;

    if (!sm2_der_read_byte(&tl, &tag) || tag != 0x30)
        return false;
    if (!sm2_der_read_length(&tl, &len))
        return false;
    if (tl.len != len)
        return false;                   /* must cover exactly the rest */

    if (!sm2_der_read_integer(&tl, &r))
        return false;
    if (!sm2_der_read_integer(&tl, &s)) {
        mp_free(r);
        return false;
    }
    if (tl.len != 0) {
        mp_free(r);
        mp_free(s);
        return false;
    }

    *r_out = r;
    *s_out = s;
    return true;
}

/* ----------------------------------------------------------------------
 * SM2 signatures (GB/T 32918.2-2016).
 *
 * The hash that goes into the signature computation is not just the
 * hash of the message: it's the hash of Z (see above) followed by the
 * message. The identifying string that goes into Z is "1234567812345678",
 * which is the default specified in GM/T 0009 and what the OpenSSH
 * server side uses.
 */

static const unsigned char sm2_sig_id[] = "1234567812345678";
#define SM2_SIG_ID_LEN 16

/* Compute Z || message, the common prefix of everything that gets hashed */
static strbuf *sm2_z_and_message(ptrlen message, WeierstrassPoint *pub)
{
    unsigned char z[32];
    sm2_compute_z(sm2_sig_id, SM2_SIG_ID_LEN, pub, z);

    strbuf *zm = strbuf_new_nm();
    put_data(zm, z, sizeof(z));
    put_datapl(zm, message);

    smemclr(z, sizeof(z));
    return zm;
}

static mp_int *sm3_to_mpint(ptrlen data)
{
    unsigned char digest[32];
    hash_simple(&ssh_sm3, data, digest);
    mp_int *toret = mp_from_bytes_be(make_ptrlen(digest, sizeof(digest)));
    smemclr(digest, sizeof(digest));
    return toret;
}

static void sm2_sign(ssh_key *key, ptrlen data,
                     unsigned flags, BinarySink *bs)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);
    const struct ec_curve *curve = ek->curve;
    mp_int *n = curve->w.G_order;
    assert(ek->privateKey);

    strbuf *zm = sm2_z_and_message(data, ek->publicKey);
    mp_int *e = sm3_to_mpint(ptrlen_from_strbuf(zm));

    /* (1 + d)^-1 mod n, needed for s. The key was validated on load
     * to have d in [1, n-2], so 1+d is invertible. */
    mp_int *one = mp_from_integer(1);
    mp_int *d_plus_1 = mp_modadd(ek->privateKey, one, n);
    mp_free(one);
    assert(!mp_eq_integer(d_plus_1, 0));
    mp_int *d_plus_1_inv = mp_invert(d_plus_1, n);
    mp_free(d_plus_1);

    /*
     * The nonce k is generated deterministically in the manner of RFC
     * 6979, applied to the hash of (Z || message), for the same reasons
     * PuTTY does this for DSA and ECDSA: it removes any dependence on
     * the quality of the random number generator, and gives the same
     * signature every time for a given key and message. (The SM2
     * standard itself only requires k to be unpredictable, and a
     * verifier can't tell how it was generated.)
     */
    RFC6979 *rfc = rfc6979_new(&ssh_sm3, n, ek->privateKey);
    rfc6979_setup(rfc, ptrlen_from_strbuf(zm));

    mp_int *r = NULL, *s = NULL;
    while (true) {
        RFC6979Result res = rfc6979_attempt(rfc);
        if (!res.ok) {
            mp_free(res.k);
            continue;
        }
        mp_int *k = res.k;

        WeierstrassPoint *kG = ecc_weierstrass_multiply(curve->w.G, k);
        mp_int *x;
        ecc_weierstrass_get_affine(kG, &x, NULL);
        ecc_weierstrass_point_free(kG);

        /* r = (e + x1) mod n */
        r = mp_modadd(e, x, n);
        mp_free(x);

        /* s = ((1 + d)^-1 * (k - r*d)) mod n */
        mp_int *rd = mp_modmul(r, ek->privateKey, n);
        mp_int *k_minus_rd = mp_modsub(k, rd, n);
        mp_free(rd);
        s = mp_modmul(k_minus_rd, d_plus_1_inv, n);
        mp_free(k_minus_rd);

        /* These failures are vanishingly unlikely, but the standard
         * says to try again with a fresh k if they happen. r and s are
         * public outputs of the signature, so testing them doesn't
         * leak anything. */
        mp_int *r_plus_k = mp_modadd(r, k, n);
        bool retry = (mp_eq_integer(r, 0) | mp_eq_integer(s, 0) |
                      mp_eq_integer(r_plus_k, 0));
        mp_free(r_plus_k);
        mp_free(k);

        if (!retry)
            break;

        mp_free(r);
        mp_free(s);
    }

    rfc6979_free(rfc);
    mp_free(d_plus_1_inv);
    mp_free(e);
    strbuf_free(zm);

    /* And the output format: the algorithm name, then the DER. */
    put_stringz(bs, ek->sshk.vt->ssh_id);
    strbuf *der = sm2_der_encode_sig(r, s);
    put_stringsb(bs, der);

    mp_free(r);
    mp_free(s);
}

static bool sm2_verify(ssh_key *key, ptrlen sig, ptrlen data)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);
    const struct ec_curve *curve = ek->curve;
    mp_int *n = curve->w.G_order;

    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, sig);

    if (!ptrlen_eq_string(get_string(src), ek->sshk.vt->ssh_id))
        return false;
    ptrlen sigstr = get_string(src);
    if (get_err(src))
        return false;

    mp_int *r, *s;
    if (!sm2_der_decode_sig(sigstr, &r, &s))
        return false;

    /* 0 < r, s < n. These are public values, so it's fine to branch. */
    if (mp_eq_integer(r, 0) || mp_eq_integer(s, 0) ||
        mp_cmp_hs(r, n) || mp_cmp_hs(s, n)) {
        mp_free(r);
        mp_free(s);
        return false;
    }

    /* t = (r + s) mod n, which must not be 0. */
    mp_int *t = mp_modadd(r, s, n);
    if (mp_eq_integer(t, 0)) {
        mp_free(r);
        mp_free(s);
        mp_free(t);
        return false;
    }

    /* (x1, y1) = s*G + t*P, and then check (e + x1) mod n == r. */
    strbuf *zm = sm2_z_and_message(data, ek->publicKey);
    mp_int *e = sm3_to_mpint(ptrlen_from_strbuf(zm));
    strbuf_free(zm);

    WeierstrassPoint *sG = ecc_weierstrass_multiply(curve->w.G, s);
    WeierstrassPoint *tP = ecc_weierstrass_multiply(ek->publicKey, t);
    WeierstrassPoint *sum = ecc_weierstrass_add_general(sG, tP);
    ecc_weierstrass_point_free(sG);
    ecc_weierstrass_point_free(tP);

    bool valid = false;
    if (!ecc_weierstrass_is_identity(sum)) {
        mp_int *x;
        ecc_weierstrass_get_affine(sum, &x, NULL);
        mp_int *R = mp_modadd(e, x, n);
        valid = mp_cmp_eq(r, R);
        mp_free(R);
        mp_free(x);
    }
    ecc_weierstrass_point_free(sum);

    mp_free(e);
    mp_free(t);
    mp_free(r);
    mp_free(s);

    return valid;
}

/* ----------------------------------------------------------------------
 * The PuTTY ssh_keyalg abstraction.
 *
 * SM2 keys use the same data structure as ECDSA keys: a Weierstrass
 * curve, a public point and a private exponent.
 */

static char *sm2_invalid(ssh_key *key, unsigned flags)
{
    /* All validity criteria were checked when the key was loaded. */
    return NULL;
}

static void sm2_freekey(ssh_key *key)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);

    if (ek->publicKey)
        ecc_weierstrass_point_free(ek->publicKey);
    if (ek->privateKey)
        mp_free(ek->privateKey);
    sfree(ek);
}

static char *sm2_cache_str(ssh_key *key)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);
    mp_int *x, *y;
    ecc_weierstrass_get_affine(ek->publicKey, &x, &y);

    char *hx = mp_get_hex(x), *hy = mp_get_hex(y);
    char *toret = dupprintf("sm2,0x%s,0x%s", hx, hy);
    sfree(hx);
    sfree(hy);
    mp_free(x);
    mp_free(y);
    return toret;
}

static key_components *sm2_components(ssh_key *key)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);
    key_components *kc = key_components_new();

    key_components_add_text(kc, "key_type", "SM2");
    key_components_add_text(kc, "curve_name", "sm2");

    mp_int *x, *y;
    ecc_weierstrass_get_affine(ek->publicKey, &x, &y);
    key_components_add_mp(kc, "public_affine_x", x);
    key_components_add_mp(kc, "public_affine_y", y);
    mp_free(x);
    mp_free(y);

    if (ek->privateKey)
        key_components_add_mp(kc, "private_exponent", ek->privateKey);

    return kc;
}

static void sm2_public_blob(ssh_key *key, BinarySink *bs)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);

    put_stringz(bs, ek->sshk.vt->ssh_id);
    put_stringz(bs, "sm2");
    strbuf *point = strbuf_new();
    sm2_put_point(ek->publicKey, ek->curve, BinarySink_UPCAST(point));
    put_stringsb(bs, point);
}

static void sm2_private_blob(ssh_key *key, BinarySink *bs)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);

    assert(ek->privateKey);
    put_mp_ssh2(bs, ek->privateKey);
}

static bool sm2_has_private(ssh_key *key)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);
    return ek->privateKey != NULL;
}

static void sm2_openssh_blob(ssh_key *key, BinarySink *bs)
{
    struct ecdsa_key *ek = container_of(key, struct ecdsa_key, sshk);

    /* The key-type string has already been written by the caller. */
    put_stringz(bs, "sm2");
    strbuf *point = strbuf_new();
    sm2_put_point(ek->publicKey, ek->curve, BinarySink_UPCAST(point));
    put_stringsb(bs, point);
    put_mp_ssh2(bs, ek->privateKey);
}

/*
 * A valid SM2 private exponent is in the range [1, n-2] (GB/T
 * 32918.2-2016 section 6.2.1): nonzero, and strictly less than n-1,
 * because the signature algorithm has to invert 1+d mod n.
 */
static bool sm2_private_exponent_valid(mp_int *d, const struct ec_curve *curve)
{
    mp_int *one = mp_from_integer(1);
    mp_int *n_minus_1 = mp_sub(curve->w.G_order, one);
    bool valid = !mp_eq_integer(d, 0) && !mp_cmp_hs(d, n_minus_1);
    mp_free(n_minus_1);
    mp_free(one);
    return valid;
}

/*
 * Generate a private exponent uniformly in that range.
 */
mp_int *sm2_generate_private_exponent(const struct ec_curve *curve)
{
    mp_int *one = mp_from_integer(1);
    mp_int *n_minus_1 = mp_sub(curve->w.G_order, one);
    mp_int *d = mp_random_in_range(one, n_minus_1);
    mp_free(n_minus_1);
    mp_free(one);
    return d;
}

static ssh_key *sm2_new_pub(const ssh_keyalg *alg, ptrlen data)
{
    const struct ec_curve *curve = sm2_curve();

    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, data);
    get_string(src);                    /* algorithm name, checked by caller */

    /* Curve name, duplicated from the algorithm name as in ECDSA. */
    if (!ptrlen_eq_string(get_string(src), curve->name))
        return NULL;

    ptrlen point = get_string(src);
    if (get_err(src) || get_avail(src))
        return NULL;

    struct ecdsa_key *ek = snew(struct ecdsa_key);
    ek->sshk.vt = alg;
    ek->curve = curve;
    ek->privateKey = NULL;
    ek->publicKey = sm2_decode_point(point, curve);
    if (!ek->publicKey) {
        sfree(ek);
        return NULL;
    }

    return &ek->sshk;
}

static ssh_key *sm2_new_priv(const ssh_keyalg *alg, ptrlen pub, ptrlen priv)
{
    ssh_key *sshk = sm2_new_pub(alg, pub);
    if (!sshk)
        return NULL;
    struct ecdsa_key *ek = container_of(sshk, struct ecdsa_key, sshk);

    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, priv);
    ek->privateKey = get_mp_ssh2(src);
    if (get_err(src) || !sm2_private_exponent_valid(ek->privateKey, ek->curve)) {
        sm2_freekey(sshk);
        return NULL;
    }

    return sshk;
}

static ssh_key *sm2_new_priv_openssh(const ssh_keyalg *alg, BinarySource *src)
{
    const struct ec_curve *curve = sm2_curve();

    /*
     * The key-type string has already been consumed by the caller. The
     * rest of the OpenSSH private key format for "sm2" is the same as
     * for ECDSA: curve name, public point, private exponent.
     */
    if (!ptrlen_eq_string(get_string(src), curve->name))
        return NULL;

    struct ecdsa_key *ek = snew(struct ecdsa_key);
    ek->sshk.vt = alg;
    ek->curve = curve;
    ek->privateKey = NULL;

    ptrlen point = get_string(src);
    if (!get_err(src))
        ek->publicKey = sm2_decode_point(point, curve);
    if (!ek->publicKey) {
        sfree(ek);
        return NULL;
    }

    ek->privateKey = get_mp_ssh2(src);
    if (get_err(src) || !sm2_private_exponent_valid(ek->privateKey, ek->curve)) {
        sm2_freekey(&ek->sshk);
        return NULL;
    }

    return &ek->sshk;
}

static int sm2_pubkey_bits(const ssh_keyalg *alg, ptrlen blob)
{
    return sm2_curve()->fieldBits;
}

static char *sm2_alg_desc(const ssh_keyalg *self)
{
    return dupstr("SM2");
}

const ssh_keyalg ssh_sm2 = {
    .new_pub = sm2_new_pub,
    .new_priv = sm2_new_priv,
    .new_priv_openssh = sm2_new_priv_openssh,
    .freekey = sm2_freekey,
    .invalid = sm2_invalid,
    .sign = sm2_sign,
    .verify = sm2_verify,
    .public_blob = sm2_public_blob,
    .private_blob = sm2_private_blob,
    .openssh_blob = sm2_openssh_blob,
    .has_private = sm2_has_private,
    .cache_str = sm2_cache_str,
    .components = sm2_components,
    .base_key = nullkey_base_key,
    .pubkey_bits = sm2_pubkey_bits,
    .supported_flags = nullkey_supported_flags,
    .alternate_ssh_id = nullkey_alternate_ssh_id,
    .alg_desc = sm2_alg_desc,
    .variable_size = nullkey_variable_size_no,
    .ssh_id = "sm2",
    .cache_id = "sm2",
};

/* ----------------------------------------------------------------------
 * The "sm2-sm3" key exchange.
 *
 * Both sides generate an ephemeral SM2 key pair and exchange the
 * public points in the usual ECDH messages. The shared secret is then
 * computed by the SM2 key agreement procedure (GB/T 32918.3-2016) in
 * the simplified form used by the OpenSSH extension, in which the
 * procedure's long-term keys are the ephemeral keys themselves.
 *
 * With the same key playing both roles, the procedure reduces to
 * computing
 *
 *     w  = 127                     (for this curve: ceil(ceil(log2 n)/2)-1)
 *     Xs = 2^w + (x_s mod 2^w)     for our own public point R_s = (x_s, y_s)
 *     Xp = 2^w + (x_p mod 2^w)     for the peer's point R_p
 *     t  = (Xs * r + d) mod n      where r == d == our private exponent
 *     U  = [t] ([Xp] R_p + R_p)    (the cofactor is 1)
 *
 * which both sides evaluate to the same point because
 * U = [(Xs+1)(Xp+1) r_s r_p] G. The 32-byte shared secret is then the
 * first block of the GM/T 003-2012 key derivation function applied to
 *
 *     x_U || y_U || Z_client || Z_server
 *
 * with Z computed from the identifying string 01 02 03 04 05 06 07 08
 * 01 02 03 04 05 06 07 08 (bytes, not ASCII).
 */

static const unsigned char sm2_kap_id[] = {
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8
};

strbuf *sm2_kap_shared_key(mp_int *own_private_key, ptrlen peer_public_point,
                           bool server)
{
    const struct ec_curve *curve = sm2_curve();
    mp_int *n = curve->w.G_order;

    WeierstrassPoint *peer_pub = sm2_decode_point(peer_public_point, curve);
    if (!peer_pub)
        return NULL;

    WeierstrassPoint *own_pub = ecc_weierstrass_multiply(
        curve->w.G, own_private_key);

    mp_int *x_self, *x_peer;
    ecc_weierstrass_get_affine(own_pub, &x_self, NULL);
    ecc_weierstrass_get_affine(peer_pub, &x_peer, NULL);

    /* w and the two x-coordinate truncations. */
    size_t w = (mp_get_nbits(n) + 1) / 2 - 1;
    mp_reduce_mod_2to(x_self, w);
    mp_reduce_mod_2to(x_peer, w);
    mp_int *two_w = mp_power_2(w);
    mp_int *xs = mp_add(x_self, two_w);
    mp_int *xp = mp_add(x_peer, two_w);
    mp_free(two_w);
    mp_free(x_self);
    mp_free(x_peer);
    x_self = xs;
    x_peer = xp;

    /* t = (Xs * r + d) mod n */
    mp_int *t = mp_modmul(x_self, own_private_key, n);
    mp_int *t2 = mp_modadd(t, own_private_key, n);
    mp_free(t);
    t = t2;
    mp_free(x_self);

    /* U = [t] ([Xp] R_p + R_p) */
    WeierstrassPoint *U = ecc_weierstrass_multiply(peer_pub, x_peer);
    mp_free(x_peer);
    WeierstrassPoint *U2 = ecc_weierstrass_add_general(U, peer_pub);
    ecc_weierstrass_point_free(U);
    U = ecc_weierstrass_multiply(U2, t);
    ecc_weierstrass_point_free(U2);
    mp_free(t);

    strbuf *out = NULL;
    if (!ecc_weierstrass_is_identity(U)) {
        mp_int *x_U, *y_U;
        ecc_weierstrass_get_affine(U, &x_U, &y_U);

        unsigned char z_self[32], z_peer[32];
        sm2_compute_z(sm2_kap_id, sizeof(sm2_kap_id), own_pub, z_self);
        sm2_compute_z(sm2_kap_id, sizeof(sm2_kap_id), peer_pub, z_peer);

        /* Both sides hash Z_client || Z_server, whichever of them is
         * computing it. */
        const unsigned char *z_first = server ? z_peer : z_self;
        const unsigned char *z_second = server ? z_self : z_peer;

        ssh_hash *h = ssh_hash_new(&ssh_sm3);
        sm2_put_mp_fixedlen(BinarySink_UPCAST(h), x_U, curve->fieldBytes);
        sm2_put_mp_fixedlen(BinarySink_UPCAST(h), y_U, curve->fieldBytes);
        put_data(h, z_first, 32);
        put_data(h, z_second, 32);
        put_uint32(h, 1);               /* the KDF counter, ct = 1 */
        out = strbuf_new_nm();
        ssh_hash_final(h, strbuf_append(out, 32));

        mp_free(x_U);
        mp_free(y_U);
        smemclr(z_self, sizeof(z_self));
        smemclr(z_peer, sizeof(z_peer));
    }

    ecc_weierstrass_point_free(U);
    ecc_weierstrass_point_free(own_pub);
    ecc_weierstrass_point_free(peer_pub);
    return out;
}

typedef struct sm2_kex_state {
    const struct ec_curve *curve;
    mp_int *private;
    WeierstrassPoint *public;
    bool server;

    ecdh_key ek;
} sm2_kex_state;

static ecdh_key *sm2_kex_new(const ssh_kex *kex, bool is_server)
{
    const struct ec_curve *curve = sm2_curve();

    sm2_kex_state *s = snew(sm2_kex_state);
    s->ek.vt = kex->ecdh_vt;
    s->curve = curve;
    s->server = is_server;

    s->private = sm2_generate_private_exponent(curve);
    s->public = ecc_weierstrass_multiply(curve->w.G, s->private);

    return &s->ek;
}

static void sm2_kex_free(ecdh_key *dh)
{
    sm2_kex_state *s = container_of(dh, sm2_kex_state, ek);
    mp_free(s->private);
    ecc_weierstrass_point_free(s->public);
    smemclr(s, sizeof(*s));
    sfree(s);
}

static void sm2_kex_getpublic(ecdh_key *dh, BinarySink *bs)
{
    sm2_kex_state *s = container_of(dh, sm2_kex_state, ek);
    sm2_put_point(s->public, s->curve, bs);
}

static bool sm2_kex_getkey(ecdh_key *dh, ptrlen remoteKey, BinarySink *bs)
{
    sm2_kex_state *s = container_of(dh, sm2_kex_state, ek);

    strbuf *shared = sm2_kap_shared_key(s->private, remoteKey, s->server);
    if (!shared)
        return false;

    mp_int *K = mp_from_bytes_be(ptrlen_from_strbuf(shared));
    put_mp_ssh2(bs, K);
    mp_free(K);
    strbuf_free(shared);
    return true;
}

static char *sm2_kex_description(const ssh_kex *kex)
{
    return dupstr("SM2 key exchange");
}

static const ecdh_keyalg sm2_kex_alg = {
    .new = sm2_kex_new,
    .free = sm2_kex_free,
    .getpublic = sm2_kex_getpublic,
    .getkey = sm2_kex_getkey,
    .description = sm2_kex_description,
    .packet_naming_ctx = SSH2_PKTCTX_ECDHKEX,
};

const ssh_kex ssh_kex_sm2_sm3 = {
    .name = "sm2-sm3",
    .main_type = KEXTYPE_ECDH,
    .hash = &ssh_sm3,
    .ecdh_vt = &sm2_kex_alg,
};

static const ssh_kex *const sm2_kex_list[] = {
    &ssh_kex_sm2_sm3,
};

const ssh_kexes ssh_sm2_kex = { lenof(sm2_kex_list), sm2_kex_list };
