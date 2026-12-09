import { argon2idAsync } from '@noble/hashes/argon2.js'

const workerScope=self as unknown as {onmessage:((event:MessageEvent<{password:ArrayBuffer;salt:ArrayBuffer;memory:number;iterations:number;parallelism:number}>)=>void)|null;postMessage:(message:unknown,transfer?:Transferable[])=>void}
workerScope.onmessage = async (event: MessageEvent<{password:ArrayBuffer;salt:ArrayBuffer;memory:number;iterations:number;parallelism:number}>) => {
  const {password,salt,memory,iterations,parallelism}=event.data
  const passwordBytes=new Uint8Array(password),saltBytes=new Uint8Array(salt)
  try {
    const output=await argon2idAsync(passwordBytes,saltBytes,{m:memory,t:iterations,p:parallelism,dkLen:32})
    const key=output.slice().buffer as ArrayBuffer
    workerScope.postMessage({ok:true,key},[key])
  } catch (error) {
    workerScope.postMessage({ok:false,error:error instanceof Error?error.message:'Key derivation failed'})
  } finally {
    passwordBytes.fill(0)
    saltBytes.fill(0)
  }
}
