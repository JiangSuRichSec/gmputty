/*
 * SM4 block cipher in CTR mode, as specified in GB/T 32907-2016
 * (identical to GM/T 0002-2012).
 *
 * SM4 is a 32-round unbalanced Feistel cipher with a 128-bit block and
 * 128-bit key. The block is treated as four 32-bit words; each round
 * combines three of them with a round key, passes the result through
 * four 8-bit S-boxes and a linear diffusion layer, and XORs the result
 * into the fourth.
 *
 * The only mode SSH needs is CTR ("sm4-ctr"), so that's all this file
 * implements.
 *
 * Side-channel note: the S-box is applied by table lookup, exactly as
 * in OpenSSL and GmSSL (the implementations used by OpenSSH servers
 * with SM4 support). Lookup indices depend on key material, so this is
 * not constant-time with respect to cache behaviour. PuTTY's own AES
 * implementation goes to great lengths to avoid that class of leak;
 * SM4 here does not yet have an equivalent constant-time S-box.
 */

#include <string.h>

#include "ssh.h"

static inline uint32_t rotl(uint32_t x, unsigned n)
{
    return (x << (n & 31)) | (x >> ((32 - n) & 31));
}

/*
 * System parameters from GB/T 32907-2016 section 7.1. All of these are
 * public constants defined by the standard.
 */

static const uint8_t sm4_sbox[256] = {
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7,
    0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3,
    0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a,
    0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95,
    0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba,
    0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b,
    0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2,
    0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52,
    0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5,
    0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55,
    0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60,
    0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f,
    0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f,
    0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd,
    0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e,
    0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20,
    0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
};

static const uint32_t sm4_FK[4] = {
    0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc
};

/*
 * CK_i is the concatenation of the bytes 7*(4i+j) mod 256 for j=0..3,
 * so we compute it rather than transcribing 32 constants.
 */
static uint32_t sm4_CK(unsigned i)
{
    unsigned char bytes[4];
    for (unsigned j = 0; j < 4; j++)
        bytes[j] = (unsigned char)((7 * (4*i + j)) & 0xff);
    return GET_32BIT_MSB_FIRST(bytes);
}

/*
 * The round function components: tau applies the S-box to each byte of
 * a word, and L and L' are the linear diffusion layers of the
 * encryption round and the key schedule respectively.
 */
static inline uint32_t sm4_tau(uint32_t w)
{
    return ((uint32_t)sm4_sbox[(w >> 24) & 0xff] << 24) |
        ((uint32_t)sm4_sbox[(w >> 16) & 0xff] << 16) |
        ((uint32_t)sm4_sbox[(w >> 8) & 0xff] << 8) |
        (uint32_t)sm4_sbox[w & 0xff];
}

static inline uint32_t sm4_L(uint32_t x)
{
    return x ^ rotl(x, 2) ^ rotl(x, 10) ^ rotl(x, 18) ^ rotl(x, 24);
}

static inline uint32_t sm4_Lp(uint32_t x)
{
    return x ^ rotl(x, 13) ^ rotl(x, 23);
}

#define SM4_T(w)  sm4_L(sm4_tau(w))
#define SM4_Tp(w) sm4_Lp(sm4_tau(w))

typedef struct sm4_key {
    uint32_t rk[32];
} sm4_key;

/*
 * Key schedule. The 128-bit key is XORed with FK to give the first
 * four 32-bit words of an expanded key sequence, and then each round
 * key is generated from the previous four words, in the same shape as
 * the encryption round but with the roles of the words rotated and CK
 * in place of the round key.
 */
static void sm4_setkey(sm4_key *key, const void *vkey)
{
    const unsigned char *mk = (const unsigned char *)vkey;
    uint32_t k0 = GET_32BIT_MSB_FIRST(mk) ^ sm4_FK[0];
    uint32_t k1 = GET_32BIT_MSB_FIRST(mk + 4) ^ sm4_FK[1];
    uint32_t k2 = GET_32BIT_MSB_FIRST(mk + 8) ^ sm4_FK[2];
    uint32_t k3 = GET_32BIT_MSB_FIRST(mk + 12) ^ sm4_FK[3];

    for (unsigned i = 0; i < 32; i++) {
        uint32_t k4 = k0 ^ SM4_Tp(k1 ^ k2 ^ k3 ^ sm4_CK(i));
        key->rk[i] = k4;
        k0 = k1;
        k1 = k2;
        k2 = k3;
        k3 = k4;
    }
}

static void sm4_encrypt_block(const sm4_key *key,
                              const void *vin, void *vout)
{
    const unsigned char *in = (const unsigned char *)vin;
    unsigned char *out = (unsigned char *)vout;
    uint32_t x0 = GET_32BIT_MSB_FIRST(in);
    uint32_t x1 = GET_32BIT_MSB_FIRST(in + 4);
    uint32_t x2 = GET_32BIT_MSB_FIRST(in + 8);
    uint32_t x3 = GET_32BIT_MSB_FIRST(in + 12);

    for (unsigned i = 0; i < 32; i++) {
        uint32_t x4 = x0 ^ SM4_T(x1 ^ x2 ^ x3 ^ key->rk[i]);
        x0 = x1;
        x1 = x2;
        x2 = x3;
        x3 = x4;
    }

    /* The output is the final four words in reverse order. */
    PUT_32BIT_MSB_FIRST(out, x3);
    PUT_32BIT_MSB_FIRST(out + 4, x2);
    PUT_32BIT_MSB_FIRST(out + 8, x1);
    PUT_32BIT_MSB_FIRST(out + 12, x0);
}

/*
 * The PuTTY ssh_cipheralg abstraction: SM4 in CTR mode, which is the
 * only mode used by SSH.
 */

typedef struct sm4_ctr_context {
    sm4_key key;

    /*
     * The counter block is kept in the same form as it arrives in the
     * IV, i.e. 16 bytes in wire order, and incremented as a 128-bit
     * big-endian integer after each keystream block.
     *
     * We generate one keystream block at a time, and remember how much
     * of it is left, because PuTTY's cipher API expects the keystream
     * to continue across the boundaries between packets.
     */
    unsigned char counter[16];
    unsigned char keystream[16];
    unsigned keystream_used;

    ssh_cipher ciph;
} sm4_ctr_context;

static ssh_cipher *sm4_ctr_new(const ssh_cipheralg *alg)
{
    sm4_ctr_context *ctx = snew(sm4_ctr_context);
    ctx->ciph.vt = alg;
    ctx->keystream_used = sizeof(ctx->keystream);
    return &ctx->ciph;
}

static void sm4_ctr_free(ssh_cipher *ciph)
{
    sm4_ctr_context *ctx = container_of(ciph, sm4_ctr_context, ciph);
    smemclr(ctx, sizeof(*ctx));
    sfree(ctx);
}

static void sm4_ctr_setkey(ssh_cipher *ciph, const void *key)
{
    sm4_ctr_context *ctx = container_of(ciph, sm4_ctr_context, ciph);
    sm4_setkey(&ctx->key, key);
}

static void sm4_ctr_setiv(ssh_cipher *ciph, const void *iv)
{
    sm4_ctr_context *ctx = container_of(ciph, sm4_ctr_context, ciph);
    memcpy(ctx->counter, iv, 16);
    ctx->keystream_used = sizeof(ctx->keystream);
}

static void sm4_ctr_next_block(sm4_ctr_context *ctx)
{
    sm4_encrypt_block(&ctx->key, ctx->counter, ctx->keystream);

    for (unsigned i = 16; i-- > 0 ;)
        if (++ctx->counter[i] != 0)
            break;

    ctx->keystream_used = 0;
}

/*
 * CTR mode is a stream cipher, so encryption and decryption are the
 * same operation.
 */
static void sm4_ctr_encrypt_decrypt(ssh_cipher *ciph, void *vblk, int blklen)
{
    sm4_ctr_context *ctx = container_of(ciph, sm4_ctr_context, ciph);
    unsigned char *blk = (unsigned char *)vblk;

    for (int i = 0; i < blklen; i++) {
        if (ctx->keystream_used == sizeof(ctx->keystream))
            sm4_ctr_next_block(ctx);
        blk[i] ^= ctx->keystream[ctx->keystream_used++];
    }
}

const ssh_cipheralg ssh_sm4_ctr = {
    .new = sm4_ctr_new,
    .free = sm4_ctr_free,
    .setiv = sm4_ctr_setiv,
    .setkey = sm4_ctr_setkey,
    .encrypt = sm4_ctr_encrypt_decrypt,
    .decrypt = sm4_ctr_encrypt_decrypt,
    .next_message = nullcipher_next_message,
    .ssh2_id = "sm4-ctr",
    .blksize = 16,
    .real_keybits = 128,
    .padded_keybytes = 16,
    .flags = 0,
    .text_name = "SM4 CTR",
};

static const ssh_cipheralg *const sm4_list[] = {
    &ssh_sm4_ctr,
};

const ssh2_ciphers ssh2_sm4 = { lenof(sm4_list), sm4_list };
