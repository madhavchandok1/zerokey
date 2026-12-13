import type { EncryptedVaultRecord, VaultKeyEnvelope } from '../services/api'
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

export async function deriveBackupAesKey(passphrase:string,salt:Uint8Array):Promise<CryptoKey>{
  const material=await deriveArgon2(passphrase,salt)
  try{return await importAes(material)}finally{material.fill(0)}
}

const source=(bytes:Uint8Array)=>bytes as unknown as BufferSource
async function importAes(raw:Uint8Array,extractable=false):Promise<CryptoKey>{return crypto.subtle.importKey('raw',source(raw),{name:'AES-GCM'},extractable,['encrypt','decrypt'])}
async function deriveRecoveryKey(recoveryKey:string,salt:Uint8Array):Promise<CryptoKey>{
  const material=await crypto.subtle.importKey('raw',source(encoder.encode(recoveryKey)),'HKDF',false,['deriveKey'])
  return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:source(salt),info:source(encoder.encode('zerokey-recovery-v1'))},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}

export type NewRecordVault={keyEnvelope:VaultKeyEnvelope;dataKey:CryptoKey;recoveryKey?:string}
export type VaultContents = {items:VaultItem[];folders:string[]}

export async function createVaultKeyEnvelope(masterPassword:string,enableRecovery:boolean,recoveryCode?:string):Promise<NewRecordVault>{
  const salt=randomBytes(16),wrapIv=randomBytes(12),rawDek=randomBytes(32)
  let kdf:Uint8Array|undefined,recoveryKey:string|undefined
  try{
    kdf=await deriveArgon2(masterPassword,salt)
    const wrappingKey=await importAes(kdf),dataKey=await importAes(rawDek)
    const wrapped=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(wrapIv)},wrappingKey,source(rawDek))
    const keyEnvelope:VaultKeyEnvelope={version:2,algorithm:'AES-256-GCM',kdf:'argon2id',kdf_memory_kib:DEFAULT_KDF.memory,kdf_iterations:DEFAULT_KDF.iterations,kdf_parallelism:DEFAULT_KDF.parallelism,salt:encode64(salt),wrapped_key:encode64(new Uint8Array(wrapped)),wrap_iv:encode64(wrapIv)}
    if(enableRecovery){
      recoveryKey=recoveryCode??makeRecoveryKey()
      const recoveryWrappingKey=await deriveRecoveryKey(recoveryKey,salt),iv=randomBytes(12)
      const recoveryWrapped=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(iv)},recoveryWrappingKey,source(rawDek))
      keyEnvelope.recovery_wrapped_key=encode64(new Uint8Array(recoveryWrapped));keyEnvelope.recovery_iv=encode64(iv)
    }
    return {keyEnvelope,dataKey,recoveryKey}
  }finally{kdf?.fill(0);rawDek.fill(0);salt.fill(0)}
}

export async function unlockVaultDataKey(masterPassword:string,keyEnvelope:VaultKeyEnvelope):Promise<CryptoKey>{
  const salt=decode64(keyEnvelope.salt)
  let kdf:Uint8Array|undefined,rawDek:Uint8Array|undefined
  try{
    kdf=await deriveArgon2(masterPassword,salt,{memory:keyEnvelope.kdf_memory_kib,iterations:keyEnvelope.kdf_iterations,parallelism:keyEnvelope.kdf_parallelism})
    const wrappingKey=await importAes(kdf)
    rawDek=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(keyEnvelope.wrap_iv))},wrappingKey,source(decode64(keyEnvelope.wrapped_key))))
    return await importAes(rawDek)
  }finally{kdf?.fill(0);rawDek?.fill(0);salt.fill(0)}
}

export async function unlockVaultDataKeyWithRecovery(recoveryKey:string,keyEnvelope:VaultKeyEnvelope):Promise<CryptoKey>{
  if(!keyEnvelope.recovery_wrapped_key||!keyEnvelope.recovery_iv)throw new Error('No vault recovery key is configured')
  const salt=decode64(keyEnvelope.salt),wrappingKey=await deriveRecoveryKey(recoveryKey,salt)
  try{
    const rawDek=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(keyEnvelope.recovery_iv))},wrappingKey,source(decode64(keyEnvelope.recovery_wrapped_key))))
    try{return await importAes(rawDek)}finally{rawDek.fill(0)}
  }finally{salt.fill(0)}
}

export async function encryptVaultRecord(id:string,value:unknown,dataKey:CryptoKey):Promise<Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>>{
  const iv=randomBytes(12),additionalData=encoder.encode(`zerokey-record-v2:${id}`)
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(iv),additionalData:source(additionalData)},dataKey,source(encoder.encode(JSON.stringify(value))))
  return {id,ciphertext:encode64(new Uint8Array(ciphertext)),iv:encode64(iv)}
}

export async function decryptVaultRecord<T>(record:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>,dataKey:CryptoKey):Promise<T>{
  const additionalData=encoder.encode(`zerokey-record-v2:${record.id}`)
  const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(record.iv)),additionalData:source(additionalData)},dataKey,source(decode64(record.ciphertext)))
  return JSON.parse(decoder.decode(clear)) as T
}

export async function encryptVaultRecords(items:VaultItem[],folders:string[],dataKey:CryptoKey,onProgress:(completed:number,total:number)=>void=()=>{}):Promise<Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[]>{
  const total=items.length+1,records:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[]=[]
  records.push(await encryptVaultRecord('__meta__',{folders},dataKey));onProgress(1,total)
  for(const item of items){records.push(await encryptVaultRecord(item.id,item,dataKey));onProgress(records.length,total)}
  return records
}

export async function decryptVaultRecords(records:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[],dataKey:CryptoKey):Promise<VaultContents>{
  const items:VaultItem[]=[],seen=new Set<string>();let folders:string[]=[]
  for(const record of records){
    if(seen.has(record.id))throw new Error('The vault contains duplicate encrypted record IDs')
    seen.add(record.id)
    if(record.id==='__meta__'){
      const metadata=await decryptVaultRecord<{folders?:unknown}>(record,dataKey)
      folders=Array.isArray(metadata.folders)?metadata.folders.filter((folder):folder is string=>typeof folder==='string'):[]
    }else items.push(await decryptVaultRecord<VaultItem>(record,dataKey))
  }
  return {items,folders}
}
export async function rewrapVaultKeyEnvelope(currentPassword:string,nextPassword:string,envelope:VaultKeyEnvelope):Promise<VaultKeyEnvelope>{
  const salt=decode64(envelope.salt)
  const previous=await deriveArgon2(currentPassword,salt,{memory:envelope.kdf_memory_kib,iterations:envelope.kdf_iterations,parallelism:envelope.kdf_parallelism})
  let rawKey:Uint8Array|undefined,next:Uint8Array|undefined
  try{
    const previousKey=await importAes(previous)
    try{rawKey=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:source(decode64(envelope.wrap_iv))},previousKey,source(decode64(envelope.wrapped_key))))}catch{throw new Error('Current master password is incorrect')}
    next=await deriveArgon2(nextPassword,salt,{memory:envelope.kdf_memory_kib,iterations:envelope.kdf_iterations,parallelism:envelope.kdf_parallelism})
    const wrappingKey=await importAes(next),iv=randomBytes(12)
    const wrapped=await crypto.subtle.encrypt({name:'AES-GCM',iv:source(iv)},wrappingKey,source(rawKey))
    return {...envelope,wrapped_key:encode64(new Uint8Array(wrapped)),wrap_iv:encode64(iv)}
  }finally{previous.fill(0);next?.fill(0);salt.fill(0);rawKey?.fill(0)}
}

export type RecordRotationStage='verify'|'generate'|'encrypt'|'recovery'
export async function rotateEncryptedRecords(masterPassword:string,recoveryKey:string|undefined,keyEnvelope:VaultKeyEnvelope,items:VaultItem[],folders:string[],onProgress:(stage:RecordRotationStage,completed:number,total:number)=>void=()=>{}):Promise<{keyEnvelope:VaultKeyEnvelope;records:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[];dataKey:CryptoKey}>{
  const total=items.length+1
  onProgress('verify',0,total)
  try{await unlockVaultDataKey(masterPassword,keyEnvelope)}catch{throw new Error('Could not unlock the vault with that master password. Check it and try again.')}
  const hasRecovery=Boolean(keyEnvelope.recovery_wrapped_key)
  if(hasRecovery){
    if(!recoveryKey?.trim())throw new Error('Enter your vault recovery key to preserve recovery access during rotation.')
    try{await unlockVaultDataKeyWithRecovery(recoveryKey.trim(),keyEnvelope)}catch{throw new Error('That vault recovery key is incorrect or does not match this vault.')}
  }
  onProgress('generate',0,total)
  const fresh=await createVaultKeyEnvelope(masterPassword,hasRecovery,recoveryKey?.trim())
  onProgress('encrypt',0,total)
  const records:Pick<EncryptedVaultRecord,'id'|'ciphertext'|'iv'>[]=[]
  for(let index=0;index<items.length;index++){
    records.push(await encryptVaultRecord(items[index].id,items[index],fresh.dataKey))
    onProgress('encrypt',index+1,total)
  }
  records.push(await encryptVaultRecord('__meta__',{folders},fresh.dataKey))
  onProgress(hasRecovery?'recovery':'encrypt',total,total)
  return {keyEnvelope:fresh.keyEnvelope,records,dataKey:fresh.dataKey}
}

export function makeRecoveryKey():string{return encode64(randomBytes(32)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')}
