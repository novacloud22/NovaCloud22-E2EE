// Key derivation for the E2EE vault.
// Vault Key -> PBKDF2-SHA256 -> AES-GCM Key Encryption Key (KEK).
// The KEK never leaves the device and is used only to wrap/unwrap the Master Key.

import { assertCrypto, utf8Encode } from './utils.js'
import { KDF_ITERATIONS } from './constants.js'

export const deriveKEK = async (vaultKey, salt, iterations = KDF_ITERATIONS) => {
  const subtle = assertCrypto()
  const baseKey = await subtle.importKey(
    'raw',
    utf8Encode(vaultKey),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  )
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable KEK
    ['wrapKey', 'unwrapKey']
  )
}
