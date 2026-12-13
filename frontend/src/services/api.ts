import type { VaultItem } from '../types'

const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
const TOKEN_KEY = 'zerokey.session'
export type PublicUser = { id: string; full_name: string; email: string; mfa_enabled: boolean; email_verified: boolean; created_at: string }
export type EmailVerificationStart = { email: string; delivery_sent: boolean; message: string }
export type SessionResponse = { access_token: string; token_type: 'bearer'; expires_at: string; user: PublicUser }
export type VaultKeyEnvelope={version:2;algorithm:'AES-256-GCM';kdf:'argon2id';kdf_memory_kib:number;kdf_iterations:number;kdf_parallelism:number;salt:string;wrapped_key:string;wrap_iv:string;recovery_wrapped_key?:string|null;recovery_iv?:string|null}
export type EncryptedVaultRecord={id:string;ciphertext:string;iv:string;version:number;updated_at?:string|null}
export type VaultState={storage_format:'empty'|'records';key_envelope:VaultKeyEnvelope|null;records:EncryptedVaultRecord[];version:number;updated_at:string|null}
export type VaultMutationResult={vault_version:number;updated_at:string}
export type ServerSettings = { theme: 'light'|'dark'; density: 'comfortable'|'compact'; auto_lock_minutes: number; lock_on_inactivity: boolean; clipboard_clear_seconds: number }
export type Device = { id:string; device_name:string; created_at:string; last_active_at:string; current:boolean }
export type ActivityEvent = { id:number; action:string; created_at:string }

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly mfaRequired = false, readonly emailVerificationRequired = false) { super(message); this.name = 'ApiError' }
}

async function request<T>(path: string, options: RequestInit = {}, token = getToken()): Promise<T> {
  const headers = new Headers(options.headers)
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  let response: Response
  try { response = await fetch(`${API_BASE}${path}`, { ...options, headers, signal: options.signal ?? AbortSignal.timeout(15000) }) }
  catch (error) {
    if (error instanceof DOMException && error.name === 'TimeoutError') throw new ApiError('The ZeroKey API did not respond within 15 seconds. Check that the backend is running.', 0)
    throw new ApiError('Cannot reach the ZeroKey API. Start the backend and try again.', 0)
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try { message = (await response.json()).detail || message } catch { /* response had no JSON body */ }
    const mfaRequired = response.headers.get('X-MFA-Required') === 'true' || (response.status === 401 && message === 'A verification code is required')
    const emailVerificationRequired = response.headers.get('X-Email-Verification-Required') === 'true'
    throw new ApiError(message, response.status, mfaRequired, emailVerificationRequired)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function getToken(): string | null { return sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY) }
export function saveToken(token: string, remember = false): void { clearToken();(remember?localStorage:sessionStorage).setItem(TOKEN_KEY,token) }
export function clearToken(): void { sessionStorage.removeItem(TOKEN_KEY);localStorage.removeItem(TOKEN_KEY) }
export function registerAccount(input: {full_name:string;email:string;account_password:string;device_name?:string}): Promise<EmailVerificationStart> {
  return request('/api/auth/register', { method:'POST', body:JSON.stringify(input) }, null)
}
export function loginAccount(input: {email:string;account_password:string;device_name?:string;totp_code?:string;recovery_code?:string;remember?:boolean}): Promise<SessionResponse> {
  return request('/api/auth/login', { method:'POST', body:JSON.stringify(input) }, null)
}
export const requestAccountPasswordReset = (email:string) => request<{message:string}>('/api/auth/password-reset/request',{method:'POST',body:JSON.stringify({email})},null)
export const confirmAccountPasswordReset = (input:{email:string;code:string;new_password:string}) => request<void>('/api/auth/password-reset/confirm',{method:'POST',body:JSON.stringify(input)},null)
export const requestEmailVerification = (email:string) => request<{message:string}>('/api/auth/email-verification/request',{method:'POST',body:JSON.stringify({email})},null)
export const confirmEmailVerification = (email:string,code:string) => request<void>('/api/auth/email-verification/confirm',{method:'POST',body:JSON.stringify({email,code})},null)
export const resendEmailVerification = () => request<{message:string}>('/api/auth/email-verification/resend',{method:'POST'})
export const getProfile = () => request<PublicUser>('/api/auth/me')
export const logoutAccount = () => request<void>('/api/auth/logout', {method:'POST'})
export const updateProfile = (input:{full_name:string;email:string}) => request<PublicUser>('/api/auth/profile',{method:'PATCH',body:JSON.stringify(input)})
export const changeAccountPassword = (current_password:string,new_password:string) => request<void>('/api/auth/change-password',{method:'POST',body:JSON.stringify({current_password,new_password})})
export const deleteAccount = (current_password:string) => request<void>('/api/auth/account',{method:'DELETE',body:JSON.stringify({current_password})})
export const getVault = () => request<VaultState>('/api/vault')
export const bootstrapVaultRecords=(input:{key_envelope:VaultKeyEnvelope;records:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[]})=>request<VaultMutationResult>('/api/vault/records/bootstrap',{method:'POST',body:JSON.stringify(input)})
export const putVaultRecord=(id:string,input:{ciphertext:string;iv:string;expected_version?:number})=>request<EncryptedVaultRecord>(`/api/vault/records/${encodeURIComponent(id)}`,{method:'PUT',body:JSON.stringify(input)})
export const deleteVaultRecord=(id:string,expected_version?:number)=>request<void>(`/api/vault/records/${encodeURIComponent(id)}${expected_version?`?expected_version=${expected_version}`:''}`,{method:'DELETE'})
export const saveVaultRecordsBatch=(input:{upserts:{id:string;ciphertext:string;iv:string;expected_version?:number}[];deletes:{id:string;expected_version?:number}[]})=>request<{records:EncryptedVaultRecord[];vault_version:number}>('/api/vault/records/batch',{method:'PUT',body:JSON.stringify(input)})
export const saveVaultKeyEnvelope=(key_envelope:VaultKeyEnvelope)=>request<VaultMutationResult>('/api/vault/key-envelope',{method:'PUT',body:JSON.stringify(key_envelope)})
export const rotateVaultRecords=(input:{key_envelope:VaultKeyEnvelope;records:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[];expected_vault_version:number})=>request<VaultMutationResult>('/api/vault/rotate-records',{method:'PUT',body:JSON.stringify(input)})
export const getSettings = () => request<ServerSettings>('/api/settings')
export const saveSettings = (settings:Partial<ServerSettings>) => request<ServerSettings>('/api/settings',{method:'PATCH',body:JSON.stringify(settings)})
export const getDevices = () => request<Device[]>('/api/devices')
export const revokeDevice = (id:string) => request<void>(`/api/devices/${encodeURIComponent(id)}`,{method:'DELETE'})
export const getActivity = () => request<ActivityEvent[]>('/api/security/activity')
export const startMfa = (current_password:string) => request<{secret:string;provisioning_uri:string;enabled:boolean}>('/api/auth/mfa/setup',{method:'POST',body:JSON.stringify({current_password})})
export const cancelMfaSetup = () => request<void>('/api/auth/mfa/cancel',{method:'POST'})
export const confirmMfa = (code:string) => request<{recovery_codes:string[]}>('/api/auth/mfa/confirm',{method:'POST',body:JSON.stringify({code})})
export const disableMfa = (code:string) => request<void>('/api/auth/mfa/disable',{method:'POST',body:JSON.stringify(/^\d{6}$/.test(code)?{code}:{recovery_code:code})})
export const getMfaStatus = () => request<{enabled:boolean}>('/api/auth/mfa/status')

// Useful for confirming the client and server share the same item contract.
export type ClientVault = VaultItem[]
