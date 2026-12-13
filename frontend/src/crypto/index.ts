export {
  createVaultKeyEnvelope,
  decode64,
  decryptVaultRecord,
  decryptVaultRecords,
  encode64,
  encryptVaultRecord,
  encryptVaultRecords,
  makeRecoveryKey,
  rewrapVaultKeyEnvelope,
  rotateEncryptedRecords,
  unlockVaultDataKey,
  unlockVaultDataKeyWithRecovery,
} from './vault'

export const cryptoStatus = 'Argon2id key derivation and AES-GCM vault encryption run in the browser.'
