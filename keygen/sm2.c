/*
 * SM2 key generation.
 */

#include "ssh.h"
#include "sshkeygen.h"
#include "mpint.h"

int sm2_generate(struct ecdsa_key *ek)
{
    ek->curve = sm2_curve();
    ek->sshk.vt = &ssh_sm2;

    /* The private exponent has to lie in [1, n-2], see ecc-sm2.c. */
    ek->privateKey = sm2_generate_private_exponent(ek->curve);

    ek->publicKey = sm2_public(ek->privateKey);

    return 1;
}
