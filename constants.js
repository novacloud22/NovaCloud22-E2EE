// NovaCloud22 E2EE constants
// All cryptography happens in the browser. The server only stores ciphertext + wrapped keys.

export const E2EE_VERSION = 1

// PBKDF2-SHA256 iterations for deriving the Key Encryption Key (KEK) from the vault key.
export const KDF_ITERATIONS = 600_000
export const KDF_ALGO = 'PBKDF2-SHA256'

// AES-256-GCM parameters (WebCrypto)
export const AES_ALGO = 'AES-GCM'
export const AES_LENGTH = 256
export const IV_BYTES = 12

// File container
export const FILE_MAGIC = 'NCE2EE1' // 7 bytes
export const FILE_CHUNK_SIZE = 4 * 1024 * 1024 // 4 MB plaintext per chunk
export const FILE_HEADER_BYTES = 7 + 1 + 4 + 12 + 8 // magic + version + chunkSize + baseNonce + totalSize = 32

// Fields stored inside public.user_keys.metadata_json
export const VAULT_FIELDS = [
  'e2ee_enabled',
  'e2ee_version',
  'e2ee_kdf_algo',
  'e2ee_kdf_iterations',
  'e2ee_salt',
  'e2ee_wrapped_master_key',
  'e2ee_recovery_salt',
  'e2ee_recovery_wrapped_key',
  'e2ee_public_key',
  'e2ee_wrapped_private_key',
  'e2ee_created_at',
  'e2ee_updated_at',
]
