import type { VaultItem } from '../types'

const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
const TOKEN_KEY = 'zerokey.session'
export type PublicUser = { id: string; full_name: string; email: string; mfa_enabled: boolean; created_at: string }
export type SessionResponse = { access_token: string; token_type: 'bearer'; expires_at: string; user: PublicUser }
export type VaultEnvelope = {
  version: 1; algorithm: 'AES-256-GCM'; kdf: 'argon2id'; kdf_memory_kib: number; kdf_iterations: number; kdf_parallelism: number
  salt: string; wrapped_key: string; wrap_iv: string; ciphertext: string; vault_iv: string
  recovery_wrapped_key?: string | null; recovery_iv?: string | null
}
export type ServerSettings = { theme: 'light'|'dark'; density: 'comfortable'|'compact'; auto_lock_minutes: number; lock_on_inactivity: boolean; clipboard_clear_seconds: number }
export type Device = { id:string; device_name:string; created_at:string; last_active_at:string; current:boolean }
export type ActivityEvent = { id:number; action:string; created_at:string }

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly mfaRequired = false) { super(message); this.name = 'ApiError' }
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
    throw new ApiError(message, response.status, response.headers.get('X-MFA-Required') === 'true')
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function getToken(): string | null { return sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY) }
export function saveToken(token: string, remember = false): void { clearToken();(remember?localStorage:sessionStorage).setItem(TOKEN_KEY,token) }
export function clearToken(): void { sessionStorage.removeItem(TOKEN_KEY);localStorage.removeItem(TOKEN_KEY) }
export function registerAccount(input: {full_name:string;email:string;account_password:string;device_name?:string}): Promise<SessionResponse> {
  return request('/api/auth/register', { method:'POST', body:JSON.stringify(input) }, null)
}
export function loginAccount(input: {email:string;account_password:string;device_name?:string;totp_code?:string;remember?:boolean}): Promise<SessionResponse> {
  return request('/api/auth/login', { method:'POST', body:JSON.stringify(input) }, null)
}
export const getProfile = () => request<PublicUser>('/api/auth/me')
export const logoutAccount = () => request<void>('/api/auth/logout', {method:'POST'})
export const updateProfile = (input:{full_name:string;email:string}) => request<PublicUser>('/api/auth/profile',{method:'PATCH',body:JSON.stringify(input)})
export const changeAccountPassword = (current_password:string,new_password:string) => request<void>('/api/auth/change-password',{method:'POST',body:JSON.stringify({current_password,new_password})})
export const getVault = () => request<{envelope:VaultEnvelope|null;version:number;updated_at:string|null}>('/api/vault')
export const saveVault = (envelope:VaultEnvelope) => request<{version:number;updated_at:string}>('/api/vault',{method:'PUT',body:JSON.stringify(envelope)})
export const getSettings = () => request<ServerSettings>('/api/settings')
export const saveSettings = (settings:Partial<ServerSettings>) => request<ServerSettings>('/api/settings',{method:'PATCH',body:JSON.stringify(settings)})
export const getDevices = () => request<Device[]>('/api/devices')
export const revokeDevice = (id:string) => request<void>(`/api/devices/${encodeURIComponent(id)}`,{method:'DELETE'})
export const getActivity = () => request<ActivityEvent[]>('/api/security/activity')
export const startMfa = () => request<{secret:string;provisioning_uri:string;enabled:boolean}>('/api/auth/mfa/setup',{method:'POST'})
export const confirmMfa = (code:string) => request<void>('/api/auth/mfa/confirm',{method:'POST',body:JSON.stringify({code})})
export const disableMfa = (code:string) => request<void>('/api/auth/mfa/disable',{method:'POST',body:JSON.stringify({code})})
export const getMfaStatus = () => request<{enabled:boolean}>('/api/auth/mfa/status')

// Useful for confirming the client and server share the same item contract.
export type ClientVault = VaultItem[]
