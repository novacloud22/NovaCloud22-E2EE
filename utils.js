// Small browser crypto helpers shared by the E2EE modules.

export const cryptoAvailable = () =>
  (typeof window === 'undefined' || window.isSecureContext !== false) &&
  !!(globalThis.crypto && globalThis.crypto.subtle)

export const assertCrypto = () => {
  if (!cryptoAvailable()) {
    throw new Error(
      'Web Crypto is unavailable. End-to-end encryption requires a secure context (HTTPS or localhost).'
    )
  }
  return globalThis.crypto.subtle
}

export const randomBytes = (length) => {
  const bytes = new Uint8Array(length)
  globalThis.crypto.getRandomValues(bytes)
  return bytes
}

export const toBase64 = (bytes) => {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let binary = ''
  const step = 0x8000
  for (let i = 0; i < arr.length; i += step) {
    binary += String.fromCharCode.apply(null, arr.subarray(i, i + step))
  }
  return btoa(binary)
}

export const fromBase64 = (b64) => {
  const binary = atob(b64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export const toBase64Url = (bytes) =>
  toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

export const fromBase64Url = (str) => {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/')
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
  return fromBase64(b64 + pad)
}

export const utf8Encode = (text) => new TextEncoder().encode(text)
export const utf8Decode = (bytes) => new TextDecoder().decode(bytes)

export const concatBytes = (...arrays) => {
  const total = arrays.reduce((n, a) => n + a.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const a of arrays) {
    out.set(a, offset)
    offset += a.length
  }
  return out
}





