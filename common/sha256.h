/* minimal dependency-free SHA-256 (FIPS 180-4) */
#ifndef RVPN_SHA256_H
#define RVPN_SHA256_H

#include <stddef.h>
#include <stdint.h>

/* Produce the 32-byte digest of data[0..len). */
void sha256(const void *data, size_t len, uint8_t out[32]);

#endif
