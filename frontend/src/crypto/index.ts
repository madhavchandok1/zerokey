export {
  createVault,
  decode64,
  encode64,
  rewrapVaultKey,
  unlockVault,
  unlockWithRecovery,
  updateVault,
} from './vault'

export const cryptoStatus = 'Argon2id key derivation and AES-GCM vault encryption run in the browser.'
