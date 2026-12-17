// Per-file encryption.
// Each file gets a random File Key (FK). File content, filename/metadata and
// thumbnail are encrypted with that FK. The FK is wrapped with the Master Key
// and only the wrapped FK + ciphertext are uploaded.

import {
  assertCrypto,
  randomBytes,
  concatBytes,
  toBase64,
  fromBase64,
  toBase64Url,
  fromBase64Url,
  utf8Encode,
  utf8Decode,
} from './utils.js'
import { FILE_MAGIC, FILE_CHUNK_SIZE, FILE_HEADER_BYTES, IV_BYTES, AES_LENGTH } from './constants.js'

const FK_USAGES = ['encrypt', 'decrypt']

export const u32 = (n) => {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, n, false)
  return b
}
export const u64 = (n) => {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false)
  return b
}
export const readU32 = (b, o) => new DataView(b.buffer, b.byteOffset + o, 4).getUint32(0, false)
export const readU64 = (b, o) => Number(new DataView(b.buffer, b.byteOffset + o, 8).getBigUint64(0, false))

export const chunkNonce = (baseNonce, index) => {
  const nonce = new Uint8Array(IV_BYTES)
  nonce.set(baseNonce.subarray(0, 8), 0)
  nonce.set(u32(index), 8)
  return nonce
}

export const generateFileKey = async () =>
  assertCrypto().generateKey({ name: 'AES-GCM', length: AES_LENGTH }, true, FK_USAGES)

export const exportFileKeyRaw = async (fileKey) =>
  new Uint8Array(await assertCrypto().exportKey('raw', fileKey))

export const importFileKeyRaw = async (raw) =>
  assertCrypto().importKey('raw', raw, { name: 'AES-GCM' }, true, FK_USAGES)

// Wrap/unwrap a File Key with any AES-GCM wrapping key (Master Key or Share Key).
export const wrapFileKey = async (wrappingKey, fileKey) => {
  const iv = randomBytes(IV_BYTES)
  const wrapped = await assertCrypto().wrapKey('raw', fileKey, wrappingKey, { name: 'AES-GCM', iv })
  return toBase64(concatBytes(iv, new Uint8Array(wrapped)))
}

export const unwrapFileKey = async (wrappingKey, wrappedB64) => {
  const bytes = fromBase64(wrappedB64)
  const iv = bytes.subarray(0, IV_BYTES)
  const ciphertext = bytes.subarray(IV_BYTES)
  return assertCrypto().unwrapKey(
    'raw',
    ciphertext,
    wrappingKey,
    { name: 'AES-GCM', iv },
    { name: 'AES-GCM', length: AES_LENGTH },
    true,
    FK_USAGES
  )
}

export const buildHeader = (chunkSize, baseNonce, totalSize) =>
  concatBytes(utf8Encode(FILE_MAGIC), Uint8Array.of(1), u32(chunkSize), baseNonce, u64(totalSize))

/**
 * Encrypt a File/Blob into the E2EE container. Processes one chunk at a time so
 * peak memory stays close to a single chunk plus the output Blob parts.
 */
export const encryptBlob = async (blob, fileKey, onProgress, onChunkHash) => {
  const subtle = assertCrypto()
  const chunkSize = FILE_CHUNK_SIZE
  const baseNonce = randomBytes(IV_BYTES)
  const totalSize = blob.size
  const parts = [buildHeader(chunkSize, baseNonce, totalSize)]

  let index = 0
  let offset = 0
  while (offset < totalSize) {
    const slice = blob.slice(offset, offset + chunkSize)
    const plain = new Uint8Array(await slice.arrayBuffer())
    if (onChunkHash) {
      const digest = new Uint8Array(await subtle.digest('SHA-256', plain))
      const hex = Array.from(digest).map(b => b.toString(16).padStart(2, '0')).join('')
      await onChunkHash(index, hex, plain.length)
    }
    const cipher = await subtle.encrypt(
      { name: 'AES-GCM', iv: chunkNonce(baseNonce, index), additionalData: u32(index) },
      fileKey,
      plain
    )
    parts.push(new Uint8Array(cipher))
    plain.fill(0)
    offset += chunkSize
    index += 1
    onProgress?.(Math.min(1, offset / totalSize))
  }

  return new Blob(parts, { type: 'application/octet-stream' })
}

export const decryptContainer = async (buffer, fileKey, onProgress) => {
  const subtle = assertCrypto()
  const data = new Uint8Array(buffer)
  const magic = utf8Decode(data.subarray(0, 7))
  if (magic !== FILE_MAGIC) {
    throw new Error('Not a NovaCloud E2EE file.')
  }
  const chunkSize = readU32(data, 8)
  const baseNonce = data.subarray(12, 24)
  const totalSize = readU64(data, 24)

  const out = new Uint8Array(totalSize)
  let outOffset = 0
  let inOffset = 32
  let index = 0

  while (outOffset < totalSize) {
    const plainLen = Math.min(chunkSize, totalSize - outOffset)
    const encLen = plainLen + 16 // GCM tag
    const cipher = data.subarray(inOffset, inOffset + encLen)
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: chunkNonce(baseNonce, index), additionalData: u32(index) },
      fileKey,
      cipher
    )
    out.set(new Uint8Array(plain), outOffset)
    inOffset += encLen
    outOffset += plainLen
    index += 1
    onProgress?.(Math.min(1, outOffset / totalSize))
  }
  return out
}

// Encryption helpers for small values (metadata, thumbnails, notes)

export const encryptBytes = async (bytes, key, context = '') => {
  const iv = randomBytes(IV_BYTES)
  const aad = context ? utf8Encode(context) : undefined
  const cipher = await assertCrypto().encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    bytes
  )
  return concatBytes(iv, new Uint8Array(cipher))
}

export const decryptBytes = async (payload, key, context = '') => {
  const iv = payload.subarray(0, IV_BYTES)
  const cipher = payload.subarray(IV_BYTES)
  const aad = context ? utf8Encode(context) : undefined
  const plain = await assertCrypto().decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    cipher
  )
  return new Uint8Array(plain)
}

export const encryptJSON = async (obj, key, context = '') =>
  toBase64(await encryptBytes(utf8Encode(JSON.stringify(obj)), key, context))

export const decryptJSON = async (b64, key, context = '') =>
  JSON.parse(utf8Decode(await decryptBytes(fromBase64(b64), key, context)))

// Share keys (#k= fragment)

const SHARE_USAGES = ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']

export const generateShareKey = async () =>
  assertCrypto().generateKey({ name: 'AES-GCM', length: AES_LENGTH }, true, SHARE_USAGES)

export const exportShareKey = async (shareKey) =>
  toBase64Url(new Uint8Array(await assertCrypto().exportKey('raw', shareKey)))

export const importShareKey = async (fragmentKey) =>
  assertCrypto().importKey('raw', fromBase64Url(fragmentKey), { name: 'AES-GCM' }, true, SHARE_USAGES)

// Streaming re-encryption (key rotation)

export const openTempWriter = async () => {
  try {
    if (typeof navigator !== 'undefined' && navigator.storage?.getDirectory) {
      const root = await navigator.storage.getDirectory()
      const name = `nc-rotate-${Date.now()}-${Math.floor(Math.random() * 1e9)}.bin`
      const handle = await root.getFileHandle(name, { create: true })
      const writable = await handle.createWritable({ keepExistingData: false })
      return {
        write: (chunk) => writable.write(chunk),
        finish: async () => { await writable.close(); return handle.getFile() },
        cleanup: async () => { try { await root.removeEntry(name) } catch { /* already gone */ } },
      }
    }
  } catch { /* fall back to memory parts */ }
  const parts = []
  return {
    write: async (chunk) => { parts.push(chunk) },
    finish: async () => new Blob(parts, { type: 'application/octet-stream' }),
    cleanup: async () => { parts.length = 0 },
  }
}

/**
 * Stream-re-encrypt an E2EE container Blob with a new File Key.
 * Peak RAM ≈ a few chunks (OPFS spill file when available).
 */
export const reencryptCiphertext = async (cipherBlob, oldFileKey, newFileKey, { onProgress } = {}) => {
  const subtle = assertCrypto()
  if (cipherBlob.size < FILE_HEADER_BYTES) throw new Error('Ciphertext is too small.')
  const header = new Uint8Array(await cipherBlob.slice(0, FILE_HEADER_BYTES).arrayBuffer())
  if (utf8Decode(header.subarray(0, 7)) !== FILE_MAGIC) throw new Error('Not an E2EE file.')
  const chunkSize = readU32(header, 8)
  const oldBaseNonce = header.subarray(12, 24)
  const totalSize = readU64(header, 24)
  const newBaseNonce = randomBytes(12)

  const writer = await openTempWriter()
  try {
    await writer.write(buildHeader(chunkSize, newBaseNonce, totalSize))
    let index = 0
    let plainOffset = 0
    let cipherOffset = FILE_HEADER_BYTES
    while (plainOffset < totalSize) {
      const plainLen = Math.min(chunkSize, totalSize - plainOffset)
      const cipherChunk = new Uint8Array(
        await cipherBlob.slice(cipherOffset, cipherOffset + plainLen + 16).arrayBuffer()
      )
      const plain = new Uint8Array(await subtle.decrypt(
        { name: 'AES-GCM', iv: chunkNonce(oldBaseNonce, index), additionalData: u32(index) },
        oldFileKey,
        cipherChunk
      ))
      const cipherOut = new Uint8Array(await subtle.encrypt(
        { name: 'AES-GCM', iv: chunkNonce(newBaseNonce, index), additionalData: u32(index) },
        newFileKey,
        plain
      ))
      plain.fill(0)
      await writer.write(cipherOut)
      cipherOffset += plainLen + 16
      plainOffset += plainLen
      index += 1
      onProgress?.(totalSize ? plainOffset / totalSize : 1, 'Re-encrypting')
    }
    const file = await writer.finish()
    return { file, cleanup: writer.cleanup }
  } catch (e) {
    await writer.cleanup().catch(() => {})
    throw e
  }
}

/**
 * Async generator yielding plaintext chunks one at a time (bounded memory).
 * Used for progressive MSE playback: each verified chunk can be fed to a
 * MediaSource SourceBuffer as soon as it is decrypted.
 */
export async function* streamDecryptChunks(cipherBlob, fileKey) {
  const subtle = assertCrypto()
  if (cipherBlob.size < FILE_HEADER_BYTES) throw new Error('Ciphertext is too small.')
  const header = new Uint8Array(await cipherBlob.slice(0, FILE_HEADER_BYTES).arrayBuffer())
  if (utf8Decode(header.subarray(0, 7)) !== FILE_MAGIC) throw new Error('Not an E2EE file.')
  const chunkSize = readU32(header, 8)
  const baseNonce = header.subarray(12, 24)
  const totalSize = readU64(header, 24)
  let index = 0
  let plainOffset = 0
  let cipherOffset = FILE_HEADER_BYTES
  while (plainOffset < totalSize) {
    const plainLen = Math.min(chunkSize, totalSize - plainOffset)
    const cipherChunk = new Uint8Array(
      await cipherBlob.slice(cipherOffset, cipherOffset + plainLen + 16).arrayBuffer()
    )
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: chunkNonce(baseNonce, index), additionalData: u32(index) },
      fileKey,
      cipherChunk
    )
    yield new Uint8Array(plain)
    cipherOffset += plainLen + 16
    plainOffset += plainLen
    index += 1
  }
}

/**
 * Stream-decrypt an E2EE container Blob chunk-by-chunk into a temp file
 * (OPFS when available, memory parts otherwise). Peak RAM is a few chunks,
 * regardless of total file size — a 5 GB video never needs 5 GB of memory.
 */
export const decryptBlobToFile = async (cipherBlob, fileKey, { onProgress, expectedManifest } = {}) => {
  const subtle = assertCrypto()
  if (cipherBlob.size < FILE_HEADER_BYTES) throw new Error('Ciphertext is too small.')
  const header = new Uint8Array(await cipherBlob.slice(0, FILE_HEADER_BYTES).arrayBuffer())
  if (utf8Decode(header.subarray(0, 7)) !== FILE_MAGIC) throw new Error('Not an E2EE file.')
  const chunkSize = readU32(header, 8)
  const baseNonce = header.subarray(12, 24)
  const totalSize = readU64(header, 24)
  if (expectedManifest && (expectedManifest.size !== totalSize || expectedManifest.chunkSize !== chunkSize)) {
    throw new Error('File integrity check failed — signed manifest does not match this file')
  }

  const collected = []
  const writer = await openTempWriter()
  try {
    let index = 0
    let plainOffset = 0
    let cipherOffset = FILE_HEADER_BYTES
    while (plainOffset < totalSize) {
      const plainLen = Math.min(chunkSize, totalSize - plainOffset)
      const cipherChunk = new Uint8Array(
        await cipherBlob.slice(cipherOffset, cipherOffset + plainLen + 16).arrayBuffer()
      )
      const plain = await subtle.decrypt(
        { name: 'AES-GCM', iv: chunkNonce(baseNonce, index), additionalData: u32(index) },
        fileKey,
        cipherChunk
      )
      if (expectedManifest) {
        const digest = new Uint8Array(await subtle.digest('SHA-256', plain))
        collected.push({
          h: Array.from(digest).map(b => b.toString(16).padStart(2, '0')).join(''),
          s: plain.byteLength,
        })
      }
      await writer.write(new Uint8Array(plain))
      cipherOffset += plainLen + 16
      plainOffset += plainLen
      index += 1
      onProgress?.(totalSize ? plainOffset / totalSize : 1)
    }
    if (expectedManifest) {
      const exp = expectedManifest.chunks || []
      const ok = collected.length === exp.length && collected.every((c, i) => c.h === exp[i].h && c.s === exp[i].s)
      if (!ok) throw new Error('File integrity check failed — chunks do not match signed manifest')
    }
    const file = await writer.finish()
    return { file, cleanup: writer.cleanup }
  } catch (e) {
    await writer.cleanup().catch(() => {})
    throw e
  }
}
