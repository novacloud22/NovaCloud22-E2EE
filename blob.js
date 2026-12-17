// Generic item-level E2EE helpers.
// Used for calendar events, bookmarks, and similar per-record data.
//
// Key hierarchy:
//   Master Key (vault) -> wraps -> Item Key (per record, AES-256-GCM)
//
// The server stores only:
//   { e2ee_payload: <AES-GCM ciphertext, base64>, e2ee_wrapped_key: <wrapped Item Key, base64>, e2ee_version }
// It never receives the Master Key or plaintext.

import {
  generateFileKey,
  wrapFileKey,
  unwrapFileKey,
  encryptJSON,
  decryptJSON,
} from './fileCrypto.js'
import { E2EE_VERSION } from './constants.js'

export const newItemKey = () => generateFileKey()

export const wrapItemKey = (masterKey, itemKey) => wrapFileKey(masterKey, itemKey)
export const unwrapItemKey = (masterKey, wrappedKey) => unwrapFileKey(masterKey, wrappedKey)

export const encryptItemPayload = (context, itemKey, payload, version = E2EE_VERSION) =>
  encryptJSON(payload, itemKey, `${context}:v${version}`)

export const decryptItemPayload = (context, itemKey, payload, version = E2EE_VERSION) =>
  decryptJSON(payload, itemKey, `${context}:v${version}`)

/**
 * Encrypt a plaintext record with a fresh item key wrapped by the master key.
 * Returns the exact fields the server should persist.
 */
export const encryptRecord = async (masterKey, context, payload, version = E2EE_VERSION) => {
  if (!masterKey) throw new Error('Vault is locked.')
  const itemKey = await newItemKey()
  const e2ee_payload = await encryptItemPayload(context, itemKey, payload, version)
  const e2ee_wrapped_key = await wrapItemKey(masterKey, itemKey)
  return { e2ee_payload, e2ee_wrapped_key, e2ee_version: version, is_e2ee: true }
}

/**
 * Decrypt a server record previously produced by encryptRecord().
 * Returns the original plaintext object.
 */
export const decryptRecord = async (masterKey, context, record, version) => {
  if (!masterKey) throw new Error('Vault is locked.')
  if (!record?.e2ee_payload || !record?.e2ee_wrapped_key) {
    throw new Error('Record is not E2EE-encrypted.')
  }
  const v = version ?? record.e2ee_version ?? E2EE_VERSION
  const itemKey = await unwrapItemKey(masterKey, record.e2ee_wrapped_key)
  return decryptItemPayload(context, itemKey, record.e2ee_payload, v)
}

export const isE2EERecord = (record) =>
  Boolean(record?.is_e2ee && record?.e2ee_payload && record?.e2ee_wrapped_key)

/** Decrypt a list of records, preserving server-provided metadata (ids, timestamps). */
export const decryptRecords = async (masterKey, context, records = []) => {
  const out = []
  for (const record of records) {
    if (!isE2EERecord(record)) {
      out.push(record)
      continue
    }
    try {
      const payload = await decryptRecord(masterKey, context, record)
      out.push({ ...record, ...payload })
    } catch {
      out.push({ ...record, _decryptError: true })
    }
  }
  return out
}
