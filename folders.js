// Folder-tree E2EE helpers.
//
// Every folder has its own random Folder Key:
//   Root folder key  -> wrapped by Master Key
//   Child folder key -> wrapped by Parent folder key
//   Folder name      -> encrypted by the folder's own key
//
// The server stores only: placeholder name ("Encrypted folder"),
// name_enc (ciphertext) and the wrapped folder key. Legacy folders keep
// plaintext names until renamed/migrated from the Drive UI.

import {
  wrapFileKey,
  encryptJSON,
  decryptJSON,
} from './fileCrypto.js'
import { assertCrypto, fromBase64 } from './utils.js'
import { AES_LENGTH } from './constants.js'
import { unwrapFileKeyFromRecipient } from './vault.js'

export const FOLDER_NAME_CONTEXT = 'novacloud-folder-name:v1'

// Folder keys both wrap their children and encrypt their own name, so they
// need wrap/unwrap usages in addition to encrypt/decrypt (unlike file keys).
const FOLDER_KEY_USAGES = ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']

export const generateFolderKey = () =>
  assertCrypto().generateKey({ name: 'AES-GCM', length: AES_LENGTH }, true, FOLDER_KEY_USAGES)

export const wrapFolderKey = (parentKey, folderKey) => wrapFileKey(parentKey, folderKey)

export const unwrapFolderKey = async (parentKey, wrappedB64) => {
  const bytes = fromBase64(wrappedB64)
  return assertCrypto().unwrapKey(
    'raw',
    bytes.subarray(12),
    parentKey,
    { name: 'AES-GCM', iv: bytes.subarray(0, 12) },
    { name: 'AES-GCM', length: AES_LENGTH },
    true,
    FOLDER_KEY_USAGES
  )
}

export const encryptFolderName = (name, folderKey) =>
  encryptJSON({ name }, folderKey, FOLDER_NAME_CONTEXT)

export const decryptFolderName = async (nameEnc, folderKey) => {
  const { name } = await decryptJSON(nameEnc, folderKey, FOLDER_NAME_CONTEXT)
  return name
}

export const REQUEST_FOLDER_NAME_CONTEXT = 'novacloud-request-folder-name:v1'

/** Decrypt a request-folder display name encrypted to the owner's public key. */
export const decryptOwnerFolderName = async (privateKey, entry) => {
  if (!privateKey || !entry?.name_enc_owner || !entry?.wrapped_name_key_owner) return null
  try {
    const dek = await unwrapFileKeyFromRecipient(privateKey, entry.wrapped_name_key_owner)
    const { name } = await decryptJSON(entry.name_enc_owner, dek, REQUEST_FOLDER_NAME_CONTEXT)
    return name || null
  } catch { return null }
}

/** Create keys + payload for a brand-new E2EE folder. */
export const createFolderE2EE = async (name, parentKey) => {
  const folderKey = await generateFolderKey()
  return {
    folderKey,
    name_enc: await encryptFolderName(name, folderKey),
    wrapped_folder_key: await wrapFolderKey(parentKey, folderKey),
  }
}

/**
 * Decrypt one folder listing entry. Returns the entry with a real name
 * when possible and caches the unwrapped folder key by folder id.
 * Legacy entries (no wrapped key) pass through unchanged.
 */
export const decryptFolderEntry = async (entry, parentKey, cache) => {
  if (!entry?.is_e2ee_folder || !entry?.e2ee_wrapped_folder_key || !entry?.name_enc) return entry
  try {
    let folderKey = cache?.get(entry.id)
    if (!folderKey) {
      if (!parentKey) return entry
      folderKey = await unwrapFolderKey(parentKey, entry.e2ee_wrapped_folder_key)
      cache?.set(entry.id, folderKey)
    }
    const name = await decryptFolderName(entry.name_enc, folderKey)
    return { ...entry, name: name || entry.name }
  } catch {
    return entry
  }
}

/** Decorate a listing: decrypt folder names, cache folder keys. */
export const decorateFolderEntries = async (entries, parentKey, cache, privateKey = null) => {
  if (!parentKey && !privateKey) return entries
  return Promise.all((entries || []).map(async (e) => {
    if (e?.mimeType !== 'application/vnd.google-apps.folder') return e
    const dec = parentKey ? await decryptFolderEntry(e, parentKey, cache) : e
    if (dec !== e && dec?.name && dec.name !== e.name) return dec
    if (privateKey) {
      const ownerName = await decryptOwnerFolderName(privateKey, e)
      if (ownerName) return { ...e, name: ownerName }
    }
    return dec
  }))
}
