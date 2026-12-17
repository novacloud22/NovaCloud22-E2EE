// Note E2EE helpers built on the vault and file crypto primitives.
//
// Key hierarchy:
//   Master Key (vault) -> wraps -> Note Key (per note, AES-256-GCM)
//   Recipient public key (RSA-OAEP) -> wraps -> Note Key (account share)
//   Share Key (in #k= fragment) -> wraps -> Note Key (public link)

import {
  generateFileKey,
  wrapFileKey,
  unwrapFileKey,
  encryptJSON,
  decryptJSON,
  importShareKey,
} from './fileCrypto.js'
import {
  importPublicKey,
  wrapFileKeyForRecipient,
  unwrapFileKeyFromRecipient,
} from './vault.js'
import { assertCrypto, randomBytes, toBase64, fromBase64, concatBytes, utf8Encode } from './utils.js'

const PASSWORD_CONTEXT = utf8Encode('novacloud-share-password:v1')
export const PASSWORD_KDF_ITERATIONS = 600_000

const noteContext = (noteId, version = 1) => `novacloud-note:v${version}`

export const generateNoteKey = () => generateFileKey()

export const wrapNoteKeyWithMaster = (masterKey, noteKey) => wrapFileKey(masterKey, noteKey)
export const unwrapNoteKeyWithMaster = (masterKey, wrapped) => unwrapFileKey(masterKey, wrapped)

export const wrapNoteKeyWithShareKeyFragment = async (noteKey) => {
  const { generateShareKey, exportShareKey } = await import('./fileCrypto.js')
  const shareKey = await generateShareKey()
  const wrapped = await wrapFileKey(shareKey, noteKey)
  return { wrapped, fragment: await exportShareKey(shareKey) }
}

/** Create a Share Key and its URL-fragment representation. */
export const createShareKey = async () => {
  const { generateShareKey, exportShareKey } = await import('./fileCrypto.js')
  const shareKey = await generateShareKey()
  return { shareKey, fragment: await exportShareKey(shareKey) }
}

// Note key (DEK) is wrapped by the Share Key, never directly by a recipient.
export const wrapNoteKeyWithShareKey = (shareKey, noteKey) => wrapFileKey(shareKey, noteKey)
export const unwrapNoteKeyWithShareKeyObject = (shareKey, wrapped) => unwrapFileKey(shareKey, wrapped)
export const importShareKeyFragment = (fragment) => importShareKey(fragment)

export const unwrapNoteKeyWithShareKey = async (fragment, wrapped) => {
  const shareKey = await importShareKey(fragment)
  return unwrapFileKey(shareKey, wrapped)
}

export const wrapNoteKeyForRecipient = async (recipientPublicKeyB64, noteKey) => {
  const publicKey = await importPublicKey(recipientPublicKeyB64)
  return wrapFileKeyForRecipient(publicKey, noteKey)
}

export const unwrapNoteKeyFromRecipient = (privateKey, wrapped) =>
  unwrapFileKeyFromRecipient(privateKey, wrapped)

/** Encrypt {title, content} into one authenticated blob. */
export const encryptNotePayload = (noteId, noteKey, { title, content }, version = 1) =>
  encryptJSON({ title, content }, noteKey, noteContext(noteId, version))

export const decryptNotePayload = (noteId, noteKey, blob, version = 1) =>
  decryptJSON(blob, noteKey, noteContext(noteId, version))

// Password-derived Share Key protection:
// Password -> PBKDF2-SHA256 -> KEK (wraps the Share Key).
// The password and KEK never leave the browser; the server stores only the
// wrapped packet and the public KDF parameters.

export const derivePasswordKey = async (password, saltB64, iterations = PASSWORD_KDF_ITERATIONS) => {
  const subtle = assertCrypto()
  const base = await subtle.importKey(
    'raw',
    utf8Encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  )
  return subtle.deriveKey(
    { name: 'PBKDF2', salt: fromBase64(saltB64), iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  )
}

export const newPasswordSalt = () => toBase64(randomBytes(16))

export const wrapShareKeyWithPassword = async (password, shareKey, saltB64, iterations = PASSWORD_KDF_ITERATIONS) => {
  const kek = await derivePasswordKey(password, saltB64, iterations)
  const iv = randomBytes(12)
  const wrapped = await assertCrypto().wrapKey('raw', shareKey, kek, {
    name: 'AES-GCM',
    iv,
    additionalData: PASSWORD_CONTEXT,
  })
  return toBase64(concatBytes(iv, new Uint8Array(wrapped)))
}

export const unwrapShareKeyWithPassword = async (password, wrappedB64, saltB64, iterations = PASSWORD_KDF_ITERATIONS) => {
  const kek = await derivePasswordKey(password, saltB64, iterations)
  const bytes = fromBase64(wrappedB64)
  return assertCrypto().unwrapKey(
    'raw',
    bytes.subarray(12),
    kek,
    { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: PASSWORD_CONTEXT },
    { name: 'AES-GCM', length: 256 },
    true,
    ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
  )
}
