import test from 'node:test';
import assert from 'node:assert/strict';
import {PublicKey,SystemProgram} from '@solana/web3.js';
import {stableAgentId,agentAddress,initAgent,leaseAgent,revokeAgent,checkpointAgent,decodeAgent,AGENT_SPACE} from '../abi.mjs';
const b=n=>Buffer.alloc(32,n), k=n=>new PublicKey(b(n));
test('exact deterministic namespace/genesis/deployment identity and PDA separation',()=>{
 const id=stableAgentId(b(1),b(2),b(3),'builder');
 assert.equal(id.length,32);assert.deepEqual(id,stableAgentId(b(1),b(2),b(3),'builder'));
 for(const candidate of [stableAgentId(b(2),b(2),b(3),'builder'),stableAgentId(b(1),b(2),b(4),'builder'),stableAgentId(b(1),b(2),b(3),'Builder')])assert.notDeepEqual(candidate,id);
 assert.throws(()=>stableAgentId(b(1),b(2),b(3),'bad/agent'));
 assert.notEqual(agentAddress(k(8),k(9),id)[0].toBase58(),agentAddress(k(8),k(10),id)[0].toBase58());
});
test('exact instruction lengths, account metadata and BigInt ABI',()=>{
 const [program,owner,worker]=[k(8),k(9),k(10)],id=b(1),root=b(2),pda=agentAddress(program,owner,id)[0];
 const init=initAgent(program,owner,id,root);
 assert.equal(init.data.length,65);assert.deepEqual(init.data,Buffer.concat([Buffer.from([0]),id,root]));
 assert.deepEqual(init.keys.map(x=>[x.pubkey.toBase58(),x.isSigner,x.isWritable]),[[owner.toBase58(),true,true],[pda.toBase58(),false,true],[SystemProgram.programId.toBase58(),false,false]]);
 const lease=leaseAgent(program,owner,id,1n,worker,42n);
 assert.equal(lease.data.length,49);assert.equal(lease.data.readBigUInt64LE(1),1n);assert.equal(lease.data.readBigUInt64LE(41),42n);
 const revoke=revokeAgent(program,owner,id,2n);assert.equal(revoke.data.length,9);
 const commit=checkpointAgent(program,owner,id,worker,3n,4n,root,b(3),b(4));
 assert.equal(commit.data.length,113);assert.equal(commit.data.readBigUInt64LE(1),3n);assert.equal(commit.data.readBigUInt64LE(9),4n);
 assert.equal(commit.keys[0].pubkey.toBase58(),worker.toBase58());assert.deepEqual(commit.data.subarray(81),b(4));
 assert.throws(()=>revokeAgent(program,owner,id,1));assert.throws(()=>revokeAgent(program,owner,id,2n**64n));
});
test('decode real fixed ABI and validate owner/PDA/version/invariants',()=>{
 const program=k(8),owner=k(9),id=b(1),[pda,bump]=agentAddress(program,owner,id);
 const state=Buffer.alloc(AGENT_SPACE);
 state.write('MPNAGT01');state[8]=1;state[9]=bump;owner.toBuffer().copy(state,16);id.copy(state,48);b(2).copy(state,176);
 const initial=decodeAgent(state,program,pda,program);
 assert.equal(initial.sequence,0n);assert.deepEqual(initial.checkpoint,b(2));
 assert.throws(()=>decodeAgent(state,program,pda,k(6)));
 assert.throws(()=>decodeAgent(state,program,k(6),program));
 for(const at of [0,8,9,10,16,80,120,128,144,208]){
  const changed=Buffer.from(state);changed[at]^=1;assert.throws(()=>decodeAgent(changed,program,pda,program));
 }
});
