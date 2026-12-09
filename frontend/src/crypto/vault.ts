import type { VaultEnvelope } from '../services/api'
import type { VaultItem } from '../types'

export const DEFAULT_KDF: {memory:number;iterations:number;parallelism:number} = { memory: 65536, iterations: 3, parallelism: 1 }
const encoder = new TextEncoder()
const decoder = new TextDecoder()

export function encode64(bytes: Uint8Array): string { let binary='';for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));return btoa(binary) }
export function decode64(value: string): Uint8Array { const normalized=value.replaceAll('-','+').replaceAll('_','/');return Uint8Array.from(atob(normalized+'='.repeat((4-normalized.length%4)%4)),c=>c.charCodeAt(0)) }
function randomBytes(size:number):Uint8Array { const bytes=new Uint8Array(size);crypto.getRandomValues(bytes);return bytes }

async function deriveArgon2(password:string,salt:Uint8Array,params={memory:DEFAULT_KDF.memory,iterations:DEFAULT_KDF.iterations,parallelism:DEFAULT_KDF.parallelism}):Promise<Uint8Array> {
  const worker=new Worker(new URL('./kdf.worker.ts',import.meta.url),{type:'module'})
  const passwordBytes=encoder.encode(password),saltBytes=salt.slice()
  return new Promise((resolve,reject)=>{
    const timeout=setTimeout(()=>{worker.terminate();passwordBytes.fill(0);saltBytes.fill(0);reject(new Error('Key derivation timed out. Refresh the page and try again.'))},90000)
    const cleanup=()=>{clearTimeout(timeout);worker.terminate();try{passwordBytes.fill(0);saltBytes.fill(0)}catch{/* Buffers transferred to the worker are detached here. */}}
    worker.onmessage=(event:MessageEvent<{ok:boolean;key?:ArrayBuffer;error?:string}>)=>{
      cleanup()
      event.data.ok&&event.data.key?resolve(new Uint8Array(event.data.key)):reject(new Error(event.data.error||'Key derivation failed'))
    }
    worker.onerror=event=>{cleanup();reject(new Error(event.message||'Key derivation worker failed'))}
    worker.onmessageerror=()=>{cleanup();reject(new Error('The key derivation worker returned an unreadable response.'))}
    try{worker.postMessage({password:passwordBytes.buffer,salt:saltBytes.buffer,memory:params.memory,iterations:params.iterations,parallelism:params.parallelism},[passwordBytes.buffer,saltBytes.buffer])}catch(error){cleanup();reject(error instanceof Error?error:new Error('Unable to start key derivation'))}
  })
}

const source=(bytes:Uint8Array)=>bytes as unknown as BufferSource
async function importAes(raw:Uint8Array,extractable=false):Promise<CryptoKey>{return crypto.subtle.importKey('raw',source(raw),{name:'AES-GCM'},extractable,['encrypt','decrypt'])}
async function deriveRecoveryKey(recoveryKey:string,salt:Uint8Array):Promise<CryptoKey>{
  const material=await crypto.subtle.importKey('raw',source(encoder.encode(recoveryKey)),'HKDF',false,['deriveKey'])
  return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:source(salt),info:source(encoder.encode('zerokey-recovery-v1'))},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}

export type NewVault = {envelope:VaultEnvelope;dataKey:CryptoKey;recoveryKey?:string}
export type VaultContents = {items:VaultItem[];folders:string[]}
function parseContents(value:unknown):VaultContents{
  if(Array.isArray(value)){const items=value as VaultItem[];return {items,folders:[...new Set(items.map(item=>item.folder).filter((folder):folder is string=>!!folder))]}}
  if(value&&typeof value==='object'&&'items' in value&&Array.isArray(value.items)){
    const contents=value as {items:VaultItem[];folders?:unknown}
    return {items:contents.items,folders:Array.isArray(contents.folders)?contents.folders.filter((folder):folder is string=>typeof folder==='string'):[]}
  }
  throw new Error('The decrypted vault format is invalid')
}
export async function createVault(masterPassword:string,items:VaultItem[],enableRecovery:boolean,folders:string[]=[]):Promise<NewVault>{
  const salt=randomBytes(16),wrapIv=randomBytes(12),vaultIv=randomBytes(12),rawDek=randomBytes(32)
  const kdf=await deriveArgon2(masterPassword,salt)
  const wrappingKey=await importAes(kdf)
  const dataKey=await importAes(rawDek)
  const wrapped=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(wrapIv)},wrappingKey,source(rawDek))
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(vaultIv)},dataKey,source(encoder.encode(JSON.stringify({items,folders}))))
  kdf.fill(0)
  const envelope:VaultEnvelope={version:1,algorithm:'AES-256-GCM',kdf:'argon2id',kdf_memory_kib:DEFAULT_KDF.memory,kdf_iterations:DEFAULT_KDF.iterations,kdf_parallelism:DEFAULT_KDF.parallelism,salt:encode64(salt),wrapped_key:encode64(new Uint8Array(wrapped)),wrap_iv:encode64(wrapIv),ciphertext:encode64(new Uint8Array(ciphertext)),vault_iv:encode64(vaultIv)}
  let recoveryKey:string|undefined
  if(enableRecovery){
    recoveryKey=encode64(randomBytes(32)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
    const key=await deriveRecoveryKey(recoveryKey,salt),iv=randomBytes(12)
    const wrappedRecovery=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(iv)},key,source(rawDek))
    envelope.recovery_wrapped_key=encode64(new Uint8Array(wrappedRecovery));envelope.recovery_iv=encode64(iv)
  }
  rawDek.fill(0)
  salt.fill(0)
  return {envelope,dataKey,recoveryKey}
}

export async function unlockVault(masterPassword:string,envelope:VaultEnvelope):Promise<VaultContents&{dataKey:CryptoKey}>{
  const salt=decode64(envelope.salt)
  const kdf=await deriveArgon2(masterPassword,salt,{memory:envelope.kdf_memory_kib,iterations:envelope.kdf_iterations,parallelism:envelope.kdf_parallelism})
  const wrappingKey=await importAes(kdf)
  const rawDek=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(envelope.wrap_iv))},wrappingKey,source(decode64(envelope.wrapped_key))))
  const dataKey=await importAes(rawDek)
  const cleartext=await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(envelope.vault_iv))},dataKey,source(decode64(envelope.ciphertext)))
  const contents=parseContents(JSON.parse(decoder.decode(cleartext)) as unknown)
  rawDek.fill(0);kdf.fill(0);salt.fill(0)
  return {...contents,dataKey}
}

export async function unlockWithRecovery(recoveryKey:string,envelope:VaultEnvelope):Promise<VaultContents&{dataKey:CryptoKey}>{
  if(!envelope.recovery_wrapped_key||!envelope.recovery_iv)throw new Error('No recovery key is configured for this vault')
  const salt=decode64(envelope.salt),key=await deriveRecoveryKey(recoveryKey,salt)
  const rawDek=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(envelope.recovery_iv))},key,source(decode64(envelope.recovery_wrapped_key))) )
  const dek=await importAes(rawDek)
  const cleartext=await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(envelope.vault_iv))},dek,source(decode64(envelope.ciphertext)))
  const contents=parseContents(JSON.parse(decoder.decode(cleartext)) as unknown)
  rawDek.fill(0);salt.fill(0)
  return {...contents,dataKey:dek}
}

export async function rewrapVaultKey(currentPassword:string,nextPassword:string,envelope:VaultEnvelope):Promise<VaultEnvelope>{
  const salt=decode64(envelope.salt)
  const previous=await deriveArgon2(currentPassword,salt,{memory:envelope.kdf_memory_kib,iterations:envelope.kdf_iterations,parallelism:envelope.kdf_parallelism})
  let rawKey:Uint8Array|undefined
  try{
    const previousKey=await importAes(previous)
    try{rawKey=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(envelope.wrap_iv))},previousKey,source(decode64(envelope.wrapped_key))))}catch{throw new Error('Current master password is incorrect')}
    const next=await deriveArgon2(nextPassword,salt,{memory:envelope.kdf_memory_kib,iterations:envelope.kdf_iterations,parallelism:envelope.kdf_parallelism})
    try{
      const wrappingKey=await importAes(next),iv=randomBytes(12)
      const wrapped=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(iv)},wrappingKey,source(rawKey))
      return {...envelope,wrapped_key:encode64(new Uint8Array(wrapped)),wrap_iv:encode64(iv)}
    }finally{next.fill(0)}
  }finally{previous.fill(0);salt.fill(0);rawKey?.fill(0)}
}

export async function updateVault(envelope:VaultEnvelope,dataKey:CryptoKey,items:VaultItem[],folders:string[]=[]):Promise<VaultEnvelope>{
  const vaultIv=randomBytes(12)
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(vaultIv)},dataKey,source(encoder.encode(JSON.stringify({items,folders}))))
  return {...envelope,ciphertext:encode64(new Uint8Array(ciphertext)),vault_iv:encode64(vaultIv)}
}

export function makeRecoveryKey():string{return encode64(randomBytes(32)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')}
