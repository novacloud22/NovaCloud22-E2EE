import { exportShareKey } from './fileCrypto.js'
import { wrapFileKeyForRecipient, unwrapFileKeyFromRecipient, importPublicKey } from './vault.js'

/**
 * Wrap a public-link Share Key to the owner's identity public key so the
 * owner can later recover the `#k=` fragment from the Shared Links page.
 * The server stores only this wrapped blob and cannot unwrap it.
 */
export const wrapShareKeyForOwner = async (ownerPublicKeyB64, shareKey) => {
  if (!ownerPublicKeyB64 || !shareKey) return null
  try {
    const pub = await importPublicKey(ownerPublicKeyB64)
    return await wrapFileKeyForRecipient(pub, shareKey)
  } catch {
    return null
  }
}

/** Recover the `#k=` fragment from an owner-wrapped Share Key. */
export const recoverShareFragment = async (ownerPrivateKey, wrappedShareKeyB64) => {
  if (!ownerPrivateKey || !wrappedShareKeyB64) return null
  try {
    const shareKey = await unwrapFileKeyFromRecipient(ownerPrivateKey, wrappedShareKeyB64)
    return await exportShareKey(shareKey)
  } catch {
    return null
  }
}
