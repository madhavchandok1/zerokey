import type { VaultItem, ItemKind } from '../types'
import { DEFAULT_KDF, decode64, deriveBackupAesKey, encode64 } from './vault'

export type BackupMode = 'account-master' | 'backup-password'
export type VaultExport = { format: 'zerokey-json'; version: 1; exportedAt: string; folders: string[]; items: VaultItem[] }
export type BackupEnvelope = {
  format: 'zerokey.zkbackup'; version: 1; key_mode: BackupMode; account_email?: string
  encryption: 'AES-256-GCM'; kdf: 'argon2id'; kdf_memory_kib: number; kdf_iterations: number; kdf_parallelism: number
  salt: string; iv: string; ciphertext: string
}

export const csvFields: (keyof VaultItem)[] = [
  'id','title','kind','domain','username','password','notes','favorite','createdAt','updated','passwordHistory','color','icon','tags','trashed','trashedAt','archived','folder','totpSecret',
  'cardType','cardholderName','cardNumber','cardBrand','expiryMonth','expiryYear','billingAddress','cvv',
  'firstName','middleName','lastName','dateOfBirth','phone','email','addressLine1','addressLine2','city','region','postalCode','country','passportNumber','driversLicenseNumber','nationalIdNumber',
  'keyName','serviceHost','environment','scopes','expiresAt','networkName','wifiSecurity','routerName','routerAdminUrl','routerAdminUsername','routerAdminPassword'
]
const itemKinds: ItemKind[] = ['Login','Secure Note','Card','Identity','API Key','Wi-Fi Password']
const encoder = new TextEncoder()
const decoder = new TextDecoder()
const source = (bytes: Uint8Array) => bytes as unknown as BufferSource
const randomBytes = (size: number) => crypto.getRandomValues(new Uint8Array(size))

export function makeVaultExport(items: VaultItem[], folders: string[]): VaultExport {
  return { format: 'zerokey-json', version: 1, exportedAt: new Date().toISOString(), folders: [...new Set(folders)], items }
}

export function encodeCsv(items: VaultItem[], folders: string[] = []): string {
  const quote = (value: unknown) => {
    const text = value == null ? '' : typeof value === 'string' ? value : JSON.stringify(value)
    return /[",\r\n]/.test(text) ? `"${text.replaceAll('"','""')}"` : text
  }
  return [`#zerokey-csv,1,${quote(folders)}`, csvFields.join(','), ...items.map(item => csvFields.map(field => quote(item[field])).join(','))].join('\r\n')
}

function parseCsv(text: string): string[][] {
  const rows: string[][] = []; let row: string[] = [], value = '', quoted = false
  const input = text.replace(/^\uFEFF/, '')
  for (let i = 0; i < input.length; i++) {
    const char = input[i]
    if (quoted) {
      if (char === '"' && input[i + 1] === '"') { value += '"'; i++ }
      else if (char === '"') quoted = false
      else value += char
    } else if (char === '"' && value.length === 0) quoted = true
    else if (char === ',') { row.push(value); value = '' }
    else if (char === '\n' || char === '\r') {
      if (char === '\r' && input[i + 1] === '\n') i++
      row.push(value); value = ''
      if (row.some(cell => cell !== '')) rows.push(row)
      row = []
    } else value += char
  }
  if (quoted) throw new Error('The CSV file has an unfinished quoted field.')
  if (value.length || row.length) { row.push(value); if (row.some(cell => cell !== '')) rows.push(row) }
  if (!rows.length) throw new Error('The CSV file is empty.')
  return rows
}

function parseCsvValue(field: string, value: string): unknown {
  if (value === '') return undefined
  if (field === 'favorite' || field === 'trashed' || field === 'archived') return value.toLowerCase() === 'true'
  if (field === 'tags' || field === 'passwordHistory') {
    try { return JSON.parse(value) } catch { throw new Error(`The ${field} column must contain valid JSON.`) }
  }
  return value
}

export function parseCsvExport(text: string): VaultExport {
  const rows = parseCsv(text)
  let folders: string[] = [], headerIndex = 0
  if (rows[0][0] === '#zerokey-csv') {
    if (rows[0][1] !== '1') throw new Error('This CSV export version is not supported.')
    try { const parsed: unknown = JSON.parse(rows[0][2] ?? '[]'); if (Array.isArray(parsed) && parsed.every(folder => typeof folder === 'string')) folders = parsed }
    catch { throw new Error('The CSV folder metadata is damaged.') }
    headerIndex = 1
  }
  const headers = rows[headerIndex].map(value => value.trim())
  if (headers.join(',') !== csvFields.join(',')) throw new Error('This CSV does not use the ZeroKey export columns. Import a ZeroKey CSV export.')
  const items = rows.slice(headerIndex + 1).map((cells, index) => {
    const raw: Record<string, unknown> = {}
    headers.forEach((header, column) => { raw[header] = parseCsvValue(header, cells[column] ?? '') })
    return validateItem(raw, index + 1)
  })
  return { format: 'zerokey-json', version: 1, exportedAt: new Date().toISOString(), folders, items }
}

function validateItem(value: unknown, index: number): VaultItem {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Item ${index} is not a valid object.`)
  const raw = value as Record<string, unknown>
  if (typeof raw.title !== 'string' || !raw.title.trim()) throw new Error(`Item ${index} needs a title.`)
  if (!itemKinds.includes(raw.kind as ItemKind)) throw new Error(`Item ${index} has an unsupported item type.`)
  const allowed = new Set(csvFields)
  const item: Record<string, unknown> = {}
  for (const key of allowed) if (raw[key] !== undefined) item[key] = raw[key]
  for (const key of csvFields) {
    if (key in item && ['id','title','kind','domain','username','password','notes','createdAt','updated','color','icon','trashedAt','folder','totpSecret','cardType','cardholderName','cardNumber','cardBrand','expiryMonth','expiryYear','billingAddress','cvv','firstName','middleName','lastName','dateOfBirth','phone','email','addressLine1','addressLine2','city','region','postalCode','country','passportNumber','driversLicenseNumber','nationalIdNumber','keyName','serviceHost','environment','scopes','expiresAt','networkName','wifiSecurity','routerName','routerAdminUrl','routerAdminUsername','routerAdminPassword'].includes(key) && typeof item[key] !== 'string') throw new Error(`Item ${index} has an invalid ${key} field.`)
  }
  if (item.tags !== undefined && (!Array.isArray(item.tags) || item.tags.some(tag => typeof tag !== 'string'))) throw new Error(`Item ${index} has invalid tags.`)
  if (item.passwordHistory !== undefined && (!Array.isArray(item.passwordHistory) || item.passwordHistory.some(entry => !entry || typeof entry !== 'object' || typeof (entry as {password?:unknown}).password !== 'string' || typeof (entry as {savedAt?:unknown}).savedAt !== 'string'))) throw new Error(`Item ${index} has invalid password history.`)
  for (const key of ['favorite','trashed','archived'] as const) if (item[key] !== undefined && typeof item[key] !== 'boolean') throw new Error(`Item ${index} has an invalid ${key} value.`)
  return { ...item, title: raw.title.trim(), id: crypto.randomUUID(), favorite: item.favorite === true, tags: (item.tags as string[] | undefined) ?? [], color: (item.color as string | undefined) || '#a78bfa', icon: (item.icon as string | undefined) || raw.title.trim().slice(0,1).toUpperCase(), createdAt: (item.createdAt as string | undefined) || new Date().toISOString(), updated: (item.updated as string | undefined) || new Date().toISOString(), trashed: item.trashed === true, archived: item.archived === true } as VaultItem
}

export function parseJsonExport(text: string): VaultExport {
  let value: unknown
  try { value = JSON.parse(text) } catch { throw new Error('This file is not valid JSON.') }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('The JSON file has an invalid format.')
  const raw = value as Record<string, unknown>
  if (raw.format !== 'zerokey-json' || raw.version !== 1 || !Array.isArray(raw.items)) throw new Error('This is not a supported ZeroKey JSON export.')
  const items = raw.items.map((item, index) => validateItem(item, index + 1))
  const folders = Array.isArray(raw.folders) && raw.folders.every(folder => typeof folder === 'string') ? raw.folders as string[] : []
  return { format: 'zerokey-json', version: 1, exportedAt: typeof raw.exportedAt === 'string' ? raw.exportedAt : new Date().toISOString(), folders, items }
}

function aad(mode: BackupMode, email?: string) { return encoder.encode(`zerokey.zkbackup:v1:${mode}:${email ?? ''}`) }

export async function encryptBackup(data: VaultExport, passphrase: string, mode: BackupMode, email?: string): Promise<BackupEnvelope> {
  const salt = randomBytes(16), iv = randomBytes(12), key = await deriveBackupAesKey(passphrase, salt)
  const normalizedEmail = mode === 'account-master' ? email?.trim().toLowerCase() : undefined
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: source(iv), additionalData: source(aad(mode, normalizedEmail)) }, key, source(encoder.encode(JSON.stringify(data))))
  return { format: 'zerokey.zkbackup', version: 1, key_mode: mode, ...(normalizedEmail ? { account_email: normalizedEmail } : {}), encryption: 'AES-256-GCM', kdf: 'argon2id', kdf_memory_kib: DEFAULT_KDF.memory, kdf_iterations: DEFAULT_KDF.iterations, kdf_parallelism: DEFAULT_KDF.parallelism, salt: encode64(salt), iv: encode64(iv), ciphertext: encode64(new Uint8Array(ciphertext)) }
}

export function parseBackupEnvelope(text: string): BackupEnvelope {
  let raw: unknown
  try { raw = JSON.parse(text) } catch { throw new Error('This backup file is not valid JSON.') }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('The encrypted backup has an invalid format.')
  const value = raw as Record<string, unknown>
  if (value.format !== 'zerokey.zkbackup' || value.version !== 1 || !['account-master','backup-password'].includes(String(value.key_mode)) || value.encryption !== 'AES-256-GCM' || value.kdf !== 'argon2id') throw new Error('This is not a supported ZeroKey encrypted backup.')
  if (value.kdf_memory_kib !== DEFAULT_KDF.memory || value.kdf_iterations !== DEFAULT_KDF.iterations || value.kdf_parallelism !== DEFAULT_KDF.parallelism) throw new Error('This backup uses unsupported key-derivation settings.')
  for (const key of ['salt','iv','ciphertext']) if (typeof value[key] !== 'string') throw new Error('The encrypted backup is incomplete.')
  if (value.key_mode === 'account-master' && typeof value.account_email !== 'string') throw new Error('This account-bound backup is missing its account identifier.')
  return value as BackupEnvelope
}

export async function decryptBackup(backup: BackupEnvelope, passphrase: string): Promise<VaultExport> {
  const email = backup.key_mode === 'account-master' ? backup.account_email!.trim().toLowerCase() : undefined
  const key = await deriveBackupAesKey(passphrase, decode64(backup.salt))
  let clear: ArrayBuffer
  try { clear = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: source(decode64(backup.iv)), additionalData: source(aad(backup.key_mode, email)) }, key, source(decode64(backup.ciphertext))) }
  catch { throw new Error('The password is incorrect or this backup is damaged.') }
  return parseJsonExport(decoder.decode(clear))
}

export function downloadText(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type })), link = document.createElement('a')
  link.href = url; link.download = name; link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
