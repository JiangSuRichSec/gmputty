/*
 * SM3 cryptographic hash function, as specified in GB/T 32905-2016
 * (identical to GM/T 0004-2012).
 *
 * SM3 is a Merkle-Damgard hash with a 256-bit state, a 512-bit input
 * block and 32 rounds of a compression function whose round structure
 * is broadly similar to SHA-256, but with different message expansion,
 * boolean functions and constants.
 *
 * It's used in SSH by the Chinese national ("GM") algorithm suite:
 * as the hash of the "sm2-sm3" key exchange, as the inner hash of the
 * "hmac-sm3" MAC, and inside the SM2 signature scheme.
 */

#include <assert.h>
#include <string.h>

#include "ssh.h"

static inline uint32_t rotl(uint32_t x, unsigned n)
{
    /* Written so that n == 0 doesn't invoke undefined behaviour (which
     * matters because the per-round constant is rotated by j mod 32). */
    return (x << (n & 31)) | (x >> ((32 - n) & 31));
}

/*
 * Boolean and permutation functions of the compression function.
 */
static inline uint32_t p0(uint32_t x)
{
    return x ^ rotl(x, 9) ^ rotl(x, 17);
}

static inline uint32_t p1(uint32_t x)
{
    return x ^ rotl(x, 15) ^ rotl(x, 23);
}

/*
 * The round constant T_j, which is 0x79cc4519 in the first 16 rounds
 * and 0x7a879d8a in the remaining 48. Inside the round it's rotated
 * left by (j mod 32) before being added.
 */
#define T_FIRST  0x79cc4519
#define T_SECOND 0x7a879d8a

static void sm3_compress(uint32_t *h, const unsigned char *block)
{
    uint32_t w[68], w1[64];

    /*
     * Message expansion. The first 16 words are the input block, and
     * the rest are generated from those by the P1 permutation and some
     * rotations. Then a second array w1 is made by XORing each w with
     * the one 4 places later.
     */
    for (unsigned j = 0; j < 16; j++)
        w[j] = GET_32BIT_MSB_FIRST(block + 4*j);
    for (unsigned j = 16; j < 68; j++) {
        uint32_t x = w[j-16] ^ w[j-9] ^ rotl(w[j-3], 15);
        w[j] = p1(x) ^ rotl(w[j-13], 7) ^ w[j-6];
    }
    for (unsigned j = 0; j < 64; j++)
        w1[j] = w[j] ^ w[j+4];

    /*
     * The main round loop, with the eight state words held in
     * variables a..h as in the specification.
     */
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

    for (unsigned j = 0; j < 64; j++) {
        uint32_t ss1 = rotl(rotl(a, 12) + e + rotl(j < 16 ? T_FIRST : T_SECOND,
                                                   j % 32), 7);
        uint32_t ss2 = ss1 ^ rotl(a, 12);
        uint32_t tt1, tt2;

        if (j < 16) {
            tt1 = (a ^ b ^ c) + d + ss2 + w1[j];
            tt2 = (e ^ f ^ g) + hh + ss1 + w[j];
        } else {
            tt1 = ((a & b) | (a & c) | (b & c)) + d + ss2 + w1[j];
            tt2 = ((e & f) | (~e & g)) + hh + ss1 + w[j];
        }

        d = c;
        c = rotl(b, 9);
        b = a;
        a = tt1;
        hh = g;
        g = rotl(f, 19);
        f = e;
        e = p0(tt2);
    }

    h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d;
    h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh;

    smemclr(w, sizeof(w));
    smemclr(w1, sizeof(w1));
}

/*
 * Initial state, specified as eight 32-bit words.
 */
static const uint32_t sm3_initial_state[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
};

typedef struct sm3_state {
    uint32_t h[8];
    uint64_t nbytes;                /* total bytes absorbed so far */
    unsigned char block[64];        /* partial block not yet compressed */
    size_t blockused;
} sm3_state;

static void sm3_init(sm3_state *s)
{
    memcpy(s->h, sm3_initial_state, sizeof(s->h));
    s->nbytes = 0;
    s->blockused = 0;
}

static void sm3_accumulate(sm3_state *s, const void *vdata, size_t len)
{
    const unsigned char *data = (const unsigned char *)vdata;

    while (len > 0) {
        if (s->blockused == sizeof(s->block)) {
            sm3_compress(s->h, s->block);
            s->blockused = 0;
        }

        size_t n = sizeof(s->block) - s->blockused;
        if (n > len)
            n = len;
        memcpy(s->block + s->blockused, data, n);
        s->blockused += n;
        s->nbytes += n;
        data += n;
        len -= n;
    }
}

/*
 * Finalise the hash: append the padding (a 1 bit, then zeros, then the
 * 64-bit big-endian bit count), and output the digest. Operates on a
 * copy of the state, so the hash object is left unchanged and could be
 * continued with more data, or reset.
 */
static void sm3_output(const sm3_state *s, unsigned char *output)
{
    sm3_state final = *s;
    unsigned char padding[72];
    size_t padlen;

    /*
     * The padding has to bring the message length up to a multiple of
     * 64 bytes congruent to 56 mod 64, so that the 8-byte length field
     * fits in the final block.
     */
    size_t used = final.blockused;
    padlen = (used < 56 ? 56 - used : 120 - used);

    memset(padding, 0, sizeof(padding));
    padding[0] = 0x80;
    PUT_64BIT_MSB_FIRST(padding + padlen, final.nbytes * 8);
    padlen += 8;

    sm3_accumulate(&final, padding, padlen);

    /*
     * sm3_accumulate compresses lazily: a block that was exactly
     * filled by the last piece of data isn't compressed until more
     * data arrives. So if the padding finished off a block, compress
     * it now.
     */
    if (final.blockused == sizeof(final.block)) {
        sm3_compress(final.h, final.block);
        final.blockused = 0;
    }
    assert(final.blockused == 0);

    for (unsigned i = 0; i < 8; i++)
        PUT_32BIT_MSB_FIRST(output + 4*i, final.h[i]);

    smemclr(&final, sizeof(final));
    smemclr(padding, sizeof(padding));
}

/*
 * The PuTTY ssh_hashalg abstraction.
 */

struct sm3_hash {
    sm3_state state;
    ssh_hash hash;
    BinarySink_IMPLEMENTATION;
};

static void sm3_BinarySink_write(BinarySink *bs, const void *p, size_t len)
{
    struct sm3_hash *sh = BinarySink_DOWNCAST(bs, struct sm3_hash);
    sm3_accumulate(&sh->state, p, len);
}

static ssh_hash *sm3_new(const ssh_hashalg *alg)
{
    struct sm3_hash *sh = snew(struct sm3_hash);
    sh->hash.vt = alg;
    BinarySink_INIT(sh, sm3_BinarySink_write);
    BinarySink_DELEGATE_INIT(&sh->hash, sh);
    return ssh_hash_reset(&sh->hash);
}

static void sm3_free(ssh_hash *hash)
{
    struct sm3_hash *sh = container_of(hash, struct sm3_hash, hash);
    smemclr(sh, sizeof(*sh));
    sfree(sh);
}

static void sm3_copyfrom(ssh_hash *hnew, ssh_hash *hold)
{
    struct sm3_hash *shold = container_of(hold, struct sm3_hash, hash);
    struct sm3_hash *shnew = container_of(hnew, struct sm3_hash, hash);
    shnew->state = shold->state;
}

static void sm3_digest(ssh_hash *hash, unsigned char *output)
{
    struct sm3_hash *sh = container_of(hash, struct sm3_hash, hash);
    sm3_output(&sh->state, output);
}

static void sm3_reset(ssh_hash *hash)
{
    struct sm3_hash *sh = container_of(hash, struct sm3_hash, hash);
    smemclr(&sh->state, sizeof(sh->state));
    sm3_init(&sh->state);
}

const ssh_hashalg ssh_sm3 = {
    .new = sm3_new,
    .reset = sm3_reset,
    .copyfrom = sm3_copyfrom,
    .digest = sm3_digest,
    .free = sm3_free,
    .hlen = 32,
    .blocklen = 64,
    HASHALG_NAMES_BARE("SM3"),
};
