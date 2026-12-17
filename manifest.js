// Signed file manifests + signing keypair helpers.
//
// A manifest lists every plaintext chunk's SHA-256 hash and size, plus the
// file name/MIME/total size. It is stored inside the File-Key-encrypted
// metadata and signed with the owner's ECDSA P-256 signing key, so a server
// that swaps, truncates, or reorders chunks (or replaces the whole file) is
// detected by any recipient who checks it. Hashing alone is NOT enough — the
// signature is what binds the manifest to the owner.

import { assertCrypto, toBase64, fromBase64, utf8Encode } from './utils.js'
import { encryptBytes, decryptBytes } from './fileCrypto.js'

const SIGNING_PRIVATE_CONTEXT = 'novacloud-e2ee-signing-private-key-v1'

export const generateSigningKeyPair = () =>
  assertCrypto().generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )

export const exportSigningPublicKey = async (publicKey) =>
  toBase64(new Uint8Array(await assertCrypto().exportKey('spki', publicKey)))

export const importSigningPublicKey = async (spkiB64) =>
  assertCrypto().importKey(
    'spki',
    fromBase64(spkiB64),
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  )

export const wrapSigningPrivateKey = async (privateKey, masterKey) => {
  const pkcs8 = new Uint8Array(await assertCrypto().exportKey('pkcs8', privateKey))
  const encrypted = await encryptBytes(pkcs8, masterKey, SIGNING_PRIVATE_CONTEXT)
  pkcs8.fill(0)
  return toBase64(encrypted)
}

export const unwrapSigningPrivateKey = async (wrappedB64, masterKey) => {
  const pkcs8 = await decryptBytes(fromBase64(wrappedB64), masterKey, SIGNING_PRIVATE_CONTEXT)
  return assertCrypto().importKey(
    'pkcs8',
    pkcs8,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign']
  )
}

export const sha256Hex = async (bytes) => {
  const digest = new Uint8Array(await assertCrypto().digest('SHA-256', bytes))
  return Array.from(digest).map(b => b.toString(16).padStart(2, '0')).join('')
}

/** Build a manifest in fixed field order (canonical for signing). */
export const buildManifest = ({ name, mimeType, size, chunkSize, chunks }) => ({
  v: 1,
  name: name || '',
  mimeType: mimeType || 'application/octet-stream',
  size: size || 0,
  chunkSize: chunkSize || 0,
  chunks: (chunks || []).map(c => ({ h: c.h, s: c.s })),
})

export const manifestBytes = (m) => utf8Encode(JSON.stringify({
  v: m.v,
  name: m.name,
  mimeType: m.mimeType,
  size: m.size,
  chunkSize: m.chunkSize,
  chunks: (m.chunks || []).map(c => ({ h: c.h, s: c.s })),
}))

export const signManifest = async (privateKey, manifest) => {
  const sig = await assertCrypto().sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    manifestBytes(manifest)
  )
  return toBase64(new Uint8Array(sig))
}

export const verifyManifestSignature = async (publicKeyB64, manifest, signatureB64) => {
  if (!publicKeyB64 || !manifest || !signatureB64) return false
  try {
    const pub = await importSigningPublicKey(publicKeyB64)
    return await assertCrypto().verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pub,
      fromBase64(signatureB64),
      manifestBytes(manifest)
    )
  } catch {
    return false
  }
}

/** Verify chunk hashes collected during decrypt against the manifest. */
export const verifyChunkHashes = (collected, manifest) => {
  if (!manifest) return true
  if (!Array.isArray(manifest.chunks) || collected.length !== manifest.chunks.length) return false
  if (manifest.chunkSize && collected.some((c, i) => c.s !== manifest.chunks[i].s)) return false
  return collected.every((c, i) => c.h === manifest.chunks[i].h)
}
