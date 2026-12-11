#ifndef X25519_X25519_H
#define X25519_X25519_H

#include <stdbool.h>
#include <stdint.h>

/**
 * @brief X25519 scalar multiplication (compute shared secret)
 *
 * @param shared_secret Output shared secret (32 bytes, little-endian)
 * @param my_private    Our private scalar (32 bytes, will be clamped internally)
 * @param their_public  Peer's public key point (32 bytes, u-coordinate)
 * @return true on success, false on error (e.g., low-order point)
 */
extern bool tls_x25519_secret(
    uint8_t shared_secret[32],
    const uint8_t my_private[32],
    const uint8_t their_public[32]
);

/**
 * @brief Generate X25519 public key from private key
 *
 * @param public_key  Output public key (32 bytes, u-coordinate)
 * @param private_key Input private scalar (32 bytes, will be clamped internally)
 * @return true on success
 */
extern bool tls_x25519_publickey(
    uint8_t public_key[32],
    const uint8_t private_key[32]
);

#endif //X25519_X25519_H