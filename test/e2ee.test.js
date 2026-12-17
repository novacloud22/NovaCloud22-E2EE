import test from 'node:test'
import assert from 'node:assert/strict'

import {
  generateVaultKey,
  createVault,
  unlockVault,
  rewrapMasterKey,
} from '../vault.js'
import {
  generateFileKey,
  wrapFileKey,
  unwrapFileKey,
  encryptBlob,
  decryptContainer,
  encryptJSON,
  decryptJSON,
  generateShareKey,
  exportShareKey,
  importShareKey,
} from '../fileCrypto.js'
import { FILE_MAGIC } from '../constants.js'

test('vault create, unlock, and wrong-key rejection', async () => {
  const vaultKey = generateVaultKey()
  assert.ok(vaultKey.startsWith('NovaCloud22-'))
  assert.equal(vaultKey.length, 'NovaCloud22-'.length + 32)

  const { record, masterKey } = await createVault(vaultKey)
  assert.equal(record.e2ee_enabled, true)
  assert.equal(record.e2ee_kdf_algo, 'PBKDF2-SHA256')
  assert.equal(record.e2ee_kdf_iterations, 600_000)

  const unlocked = await unlockVault(vaultKey, record)
  assert.ok(unlocked)

  await assert.rejects(
    () => unlockVault('NovaCloud22-WrongKey000000000000000000', record),
    /Incorrect vault key/
  )

  const newVaultKey = generateVaultKey()
  const updatedFields = await rewrapMasterKey(newVaultKey, masterKey)
  const unlockedAfterRotate = await unlockVault(newVaultKey, {
    ...record,
    ...updatedFields,
  })
  assert.ok(unlockedAfterRotate)
})

test('file container AES-256-GCM encrypt/decrypt round-trip', async () => {
  const fileKey = await generateFileKey()
  const plaintext = new TextEncoder().encode('NovaCloud22 zero-knowledge file payload')
  const blob = new Blob([plaintext], { type: 'text/plain' })

  const encryptedBlob = await encryptBlob(blob, fileKey)
  const encryptedBuf = await encryptedBlob.arrayBuffer()
  const magic = new TextDecoder().decode(new Uint8Array(encryptedBuf, 0, 7))
  assert.equal(magic, FILE_MAGIC)

  const decrypted = await decryptContainer(encryptedBuf, fileKey)
  assert.deepEqual(decrypted, plaintext)
})

test('share link #k= fragment key wrap and unwrap round-trip', async () => {
  const fileKey = await generateFileKey()
  const shareKey = await generateShareKey()
  const wrappedFileKey = await wrapFileKey(shareKey, fileKey)
  const fragment = await exportShareKey(shareKey)

  const importedShareKey = await importShareKey(fragment)
  const recoveredFileKey = await unwrapFileKey(importedShareKey, wrappedFileKey)

  const payload = { name: 'secret.txt', size: 1234 }
  const encryptedMeta = await encryptJSON(payload, fileKey, 'novacloud-meta')
  const decryptedMeta = await decryptJSON(encryptedMeta, recoveredFileKey, 'novacloud-meta')
  assert.deepEqual(decryptedMeta, payload)
})
