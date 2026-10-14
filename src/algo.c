#include "../include/algo.h"
#include "../include/ecdsa_p384.h"
#include "../include/mldsa_65.h"

const algo_ops ALGO_ECDSA = {
    "ECDSA",
    "P-384",
    "curve=secp384r1;hash=SHA-384;sig=DER",
    ecdsa_p384_keygen,
    ecdsa_p384_sign,
    ecdsa_p384_verify
};

const algo_ops ALGO_MLDSA = {
    "ML-DSA",
    "ML-DSA-65",
    "FIPS204;mode=pure;ctx=empty;signing=OpenSSL-default(hedged)",
    mldsa_65_keygen,
    mldsa_65_sign,
    mldsa_65_verify
};