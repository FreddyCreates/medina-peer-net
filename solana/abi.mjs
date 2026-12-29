// Offline Solana instruction SDK. No wallet access, RPC, signing or submission.
import {createHash} from 'node:crypto';
import {PublicKey,SystemProgram,TransactionInstruction} from '@solana/web3.js';
export const AGENT_SPACE=240;
export const MAX_LEASE_SLOTS=7200n;
const SEED=Buffer.from('mpn-agent-v1');
const MAGIC=Buffer.from('MPNAGT01');
const Z=Buffer.alloc(32);
function bytes32(value,name){
 if(typeof value==='string'&&!/^[0-9a-f]{64}$/.test(value))throw new TypeError(name+' must be exact 32-byte hex');
 const v=typeof value==='string'?Buffer.from(value,'hex'):value instanceof Uint8Array?Buffer.from(value):null;
 if(!v||v.length!==32||v.equals(Z))throw new TypeError(name+' must be a nonzero 32-byte value');
 return v;
}
function u64(value){
 if(typeof value!=='bigint' || value<0n || value>0xffffffffffffffffn)throw new TypeError('u64 requires exact bigint');
 const b=Buffer.alloc(8);b.writeBigUInt64LE(value);return b;
}
const raw=key=>new PublicKey(key).toBuffer();
export function stableAgentId(namespace,genesis,deployment,agent){
 // This is a versioned application adapter, not consensus proof.
 if(typeof agent!=='string'||! /^[A-Za-z0-9_-]{1,64}$/.test(agent))throw new TypeError('invalid agent identifier');
 const a=Buffer.from(agent,'ascii');
 return createHash('sha256').update(Buffer.from('medina-peer-net:stable-agent-id:v1\0','ascii'))
  .update(bytes32(namespace,'namespace')).update(bytes32(genesis,'genesis')).update(bytes32(deployment,'deployment'))
  .update(Buffer.from([a.length])).update(a).digest();
}
export function agentAddress(program,owner,agent){
 return PublicKey.findProgramAddressSync([SEED,raw(owner),bytes32(agent,'agent')],new PublicKey(program));
}
const signer=(key,isWritable=false)=>({pubkey:new PublicKey(key),isSigner:true,isWritable});
const writable=key=>({pubkey:new PublicKey(key),isSigner:false,isWritable:true});
function instruction(program,keys,parts){
 return new TransactionInstruction({programId:new PublicKey(program),keys,data:Buffer.concat(parts)});
}
export function initAgent(program,owner,agent,genesis){
 const [pda]=agentAddress(program,owner,agent);
 return instruction(program,[signer(owner,true),writable(pda),{pubkey:SystemProgram.programId,isSigner:false,isWritable:false}],
  [Buffer.from([0]),bytes32(agent,'agent'),bytes32(genesis,'genesis checkpoint')]);
}
export function leaseAgent(program,owner,agent,expectedEpoch,delegate,untilSlot){
 const [pda]=agentAddress(program,owner,agent);
 return instruction(program,[signer(owner),writable(pda)],[Buffer.from([1]),u64(expectedEpoch),raw(delegate),u64(untilSlot)]);
}
export function revokeAgent(program,owner,agent,expectedEpoch){
 const [pda]=agentAddress(program,owner,agent);
 return instruction(program,[signer(owner),writable(pda)],[Buffer.from([2]),u64(expectedEpoch)]);
}
export function checkpointAgent(program,owner,agent,worker,epoch,sequence,previous,checkpoint,receipt){
 const [pda]=agentAddress(program,owner,agent);
 return instruction(program,[signer(worker),writable(pda)],
  [Buffer.from([3]),u64(epoch),u64(sequence),bytes32(previous,'previous'),bytes32(checkpoint,'checkpoint'),bytes32(receipt,'receipt')]);
}
export function decodeAgent(data,program,address,accountOwner){
 const b=Buffer.from(data);
 if(b.length!==AGENT_SPACE||!b.subarray(0,8).equals(MAGIC)||b[8]!==1||!b.subarray(10,16).equals(Buffer.alloc(6)))
  throw new Error('invalid agent state layout');
 const owner=new PublicKey(b.subarray(16,48)),agent=b.subarray(48,80),delegate=new PublicKey(b.subarray(80,112));
 const [expected,bump]=agentAddress(program,owner,agent);
 if(!expected.equals(new PublicKey(address))||bump!==b[9]||!new PublicKey(accountOwner).equals(new PublicKey(program)))
  throw new Error('invalid agent identity/account owner');
 const epoch=b.readBigUInt64LE(112),leaseUntil=b.readBigUInt64LE(120),sequence=b.readBigUInt64LE(128),lastCommitSlot=b.readBigUInt64LE(136);
 const previous=b.subarray(144,176),checkpoint=b.subarray(176,208),receipt=b.subarray(208,240);
 const zeroDelegate=delegate.toBuffer().equals(Z);
 if(owner.toBuffer().equals(Z)||delegate.equals(owner)||checkpoint.equals(Z)||zeroDelegate!==(leaseUntil===0n)||
    (epoch===0n&&(!zeroDelegate||sequence!==0n))||
    (sequence===0n&&(!previous.equals(Z)||!receipt.equals(Z)))||
    (sequence>0n&&(previous.equals(Z)||previous.equals(checkpoint)||receipt.equals(Z))))
  throw new Error('invalid agent invariants');
 return {owner,agent:Buffer.from(agent),delegate,bump,epoch,leaseUntil,sequence,lastCommitSlot,
  previous:Buffer.from(previous),checkpoint:Buffer.from(checkpoint),receipt:Buffer.from(receipt)};
}
