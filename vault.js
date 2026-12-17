// Vault key hierarchy:
//   Vault Key -> PBKDF2 -> KEK -> wraps Master Key (MK)
//
// Only wrapped keys and salts are sent to the server. The vault key and
// unwrapped Master Key never leave the device.

import { assertCrypto, randomBytes, toBase64, fromBase64, concatBytes } from './utils.js'
import { deriveKEK } from './kdf.js'
import { E2EE_VERSION, KDF_ALGO, KDF_ITERATIONS, IV_BYTES } from './constants.js'
import { encryptBytes, decryptBytes } from './fileCrypto.js'
import { generateSigningKeyPair, exportSigningPublicKey, wrapSigningPrivateKey } from './manifest.js'

export const computeFingerprint = async (spkiB64) => {
  const digest = new Uint8Array(
    await assertCrypto().digest('SHA-256', fromBase64(spkiB64))
  )
  const hex = Array.from(digest).map((b) => b.toString(16).padStart(2, '0')).join('')
  return hex.toUpperCase().match(/.{1,4}/g).join(' ')
}

const MK_USAGES = ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
const PRIVATE_KEY_CONTEXT = 'novacloud-e2ee-private-key-v1'

const RSA_PARAMS = {
  name: 'RSA-OAEP',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
}

export const generateUserKeyPair = async () => {
  const subtle = assertCrypto()
  return subtle.generateKey(RSA_PARAMS, true, ['wrapKey', 'unwrapKey'])
}

export const exportPublicKey = async (publicKey) =>
  toBase64(new Uint8Array(await assertCrypto().exportKey('spki', publicKey)))

export const importPublicKey = async (spkiB64) =>
  assertCrypto().importKey(
    'spki',
    fromBase64(spkiB64),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    true,
    ['wrapKey']
  )

export const wrapPrivateKeyForStorage = async (privateKey, masterKey) => {
  const pkcs8 = new Uint8Array(await assertCrypto().exportKey('pkcs8', privateKey))
  const encrypted = await encryptBytes(pkcs8, masterKey, PRIVATE_KEY_CONTEXT)
  pkcs8.fill(0)
  return toBase64(encrypted)
}

export const unwrapPrivateKey = async (wrappedB64, masterKey) => {
  const pkcs8 = await decryptBytes(fromBase64(wrappedB64), masterKey, PRIVATE_KEY_CONTEXT)
  return assertCrypto().importKey(
    'pkcs8',
    pkcs8,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    true,
    ['unwrapKey', 'decrypt']
  )
}

// Wrap a File Key to another user's public key (email share).
export const wrapFileKeyForRecipient = async (publicKey, fileKey) => {
  const wrapped = await assertCrypto().wrapKey('raw', fileKey, publicKey, { name: 'RSA-OAEP', hash: 'SHA-256' })
  return toBase64(new Uint8Array(wrapped))
}

export const unwrapFileKeyFromRecipient = async (privateKey, wrappedB64) =>
  assertCrypto().unwrapKey(
    'raw',
    fromBase64(wrappedB64),
    privateKey,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    { name: 'AES-GCM', length: 256 },
    true,
    ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
  )

const importMasterKey = (raw, extractable = true) =>
  assertCrypto().importKey('raw', raw, { name: 'AES-GCM' }, extractable, MK_USAGES)

export const generateMasterKey = async () => {
  const subtle = assertCrypto()
  const raw = randomBytes(32)
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, MK_USAGES)
  raw.fill(0)
  return key
}

export const wrapKeyWithKEK = async (kek, keyToWrap) => {
  const subtle = assertCrypto()
  const iv = randomBytes(IV_BYTES)
  const wrapped = await subtle.wrapKey('raw', keyToWrap, kek, { name: 'AES-GCM', iv })
  return concatBytes(iv, new Uint8Array(wrapped))
}

export const unwrapKeyWithKEK = async (kek, wrappedBytes) => {
  const subtle = assertCrypto()
  const iv = wrappedBytes.subarray(0, IV_BYTES)
  const ciphertext = wrappedBytes.subarray(IV_BYTES)
  return subtle.unwrapKey(
    'raw',
    ciphertext,
    kek,
    { name: 'AES-GCM', iv },
    { name: 'AES-GCM', length: 256 },
    true,
    MK_USAGES
  )
}

const VAULT_KEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

/** One-key vault credential: `NovaCloud22-` + 32 random alphanumeric chars. */
export const generateVaultKey = () => {
  const chars = new Uint8Array(32)
  const raw = new Uint8Array(64)
  let filled = 0
  while (filled < 32) {
    globalThis.crypto.getRandomValues(raw)
    for (const b of raw) {
      if (b < 248 && filled < 32) chars[filled++] = VAULT_KEY_ALPHABET.charCodeAt(b % 62)
    }
  }
  return `NovaCloud22-${new TextDecoder().decode(chars)}`
}

/** Wrap the master key with the account password (daily sign-in unlock). */
export const wrapMasterForAccount = async (masterKey, accountPassword) => {
  const salt = randomBytes(16)
  const kek = await deriveKEK(accountPassword, salt, KDF_ITERATIONS)
  const wrapped = await wrapKeyWithKEK(kek, masterKey)
  return {
    e2ee_salt_acct: toBase64(salt),
    e2ee_wrapped_master_key_acct: toBase64(wrapped),
    e2ee_auth_mode: 'onekey',
  }
}

/** Try unlocking the master key with the account password via its wrap. */
export const unlockWithAccountWrap = async (accountPassword, record) => {
  if (!accountPassword || !record?.e2ee_wrapped_master_key_acct || !record?.e2ee_salt_acct) return null
  try {
    const iterations = Number(record.e2ee_kdf_iterations) || KDF_ITERATIONS
    const kek = await deriveKEK(accountPassword, fromBase64(record.e2ee_salt_acct), iterations)
    return await unwrapKeyWithKEK(kek, fromBase64(record.e2ee_wrapped_master_key_acct))
  } catch {
    return null
  }
}

/**
 * Create a brand-new vault. Returns the server-safe record plus the unwrapped
 * master key (kept in memory) and a one-time recovery key to show the user.
 */
export const createVault = async (vaultKey) => {
  const salt = randomBytes(16)

  const kek = await deriveKEK(vaultKey, salt, KDF_ITERATIONS)

  const masterKey = await generateMasterKey()
  const wrappedMaster = await wrapKeyWithKEK(kek, masterKey)

  // Asymmetric identity keypair: public key is shareable, private key is
  // wrapped by the Master Key and never leaves the device unwrapped.
  const keyPair = await generateUserKeyPair()
  const publicKey = await exportPublicKey(keyPair.publicKey)
  const wrappedPrivateKey = await wrapPrivateKeyForStorage(keyPair.privateKey, masterKey)

  // Signing keypair (ECDSA P-256) for signed file manifests.
  const signingPair = await generateSigningKeyPair()
  const signingPublicKey = await exportSigningPublicKey(signingPair.publicKey)
  const wrappedSigningPrivateKey = await wrapSigningPrivateKey(signingPair.privateKey, masterKey)

  const now = new Date().toISOString()
  const record = {
    e2ee_enabled: true,
    e2ee_version: E2EE_VERSION,
    e2ee_kdf_algo: KDF_ALGO,
    e2ee_kdf_iterations: KDF_ITERATIONS,
    e2ee_salt: toBase64(salt),
    e2ee_wrapped_master_key: toBase64(wrappedMaster),
    e2ee_public_key: publicKey,
    e2ee_wrapped_private_key: wrappedPrivateKey,
    e2ee_signing_public_key: signingPublicKey,
    e2ee_wrapped_signing_private_key: wrappedSigningPrivateKey,
    e2ee_signing_public_key_fingerprint: await computeFingerprint(signingPublicKey),
    e2ee_created_at: now,
    e2ee_updated_at: now,
  }

  return { record, masterKey, recoveryKey: null }
}

export const unlockVault = async (vaultKey, record) => {
  if (!record?.e2ee_salt || !record?.e2ee_wrapped_master_key) {
    throw new Error('This account has no E2EE vault yet.')
  }
  const salt = fromBase64(record.e2ee_salt)
  const iterations = Number(record.e2ee_kdf_iterations) || KDF_ITERATIONS
  const kek = await deriveKEK(vaultKey, salt, iterations)
  try {
    return await unwrapKeyWithKEK(kek, fromBase64(record.e2ee_wrapped_master_key))
  } catch {
    throw new Error('Incorrect vault key.')
  }
}



/**
 * Re-wrap the existing master key with a new vault key (used when rotating
 * the vault key). Returns the fields to PATCH to the server.
 */
export const rewrapMasterKey = async (newVaultKey, masterKey) => {
  const salt = randomBytes(16)
  const kek = await deriveKEK(newVaultKey, salt, KDF_ITERATIONS)
  const wrappedMaster = await wrapKeyWithKEK(kek, masterKey)
  return {
    e2ee_kdf_algo: KDF_ALGO,
    e2ee_kdf_iterations: KDF_ITERATIONS,
    e2ee_salt: toBase64(salt),
    e2ee_wrapped_master_key: toBase64(wrappedMaster),
    e2ee_updated_at: new Date().toISOString(),
  }
}


