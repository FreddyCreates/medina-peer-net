// Local-only SBF integration. The program is loaded in a fresh genesis,
// the owner receives fixture SOL in genesis, and no public RPC is contacted.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,rm,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {createServer} from 'node:net';
import {setTimeout as sleep} from 'node:timers/promises';
import {Connection,Keypair,PublicKey,SystemProgram,Transaction,ComputeBudgetProgram} from '@solana/web3.js';
import {agentAddress,initAgent,leaseAgent,revokeAgent,checkpointAgent,decodeAgent} from '../abi.mjs';
const b=n=>Buffer.alloc(32,n);
async function port(){
 const s=createServer();
 await new Promise((accept,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',accept)});
 const p=s.address().port;await new Promise(r=>s.close(r));return p;
}
test('real Agave local SBF state transitions, signer/epoch/parent/slot checks, and pre-funded PDA', {timeout:150000}, async()=>{
 const validator=process.env.SOLANA_TEST_VALIDATOR;
 const binary=resolve(process.env.SOLANA_SBF_BINARY||'target/deploy/medina_peer_net_solana.so');
 assert.ok(validator,'SOLANA_TEST_VALIDATOR must identify installed local Agave executable');
 assert.ok((await stat(binary)).isFile());
 const program=Keypair.generate().publicKey,owner=Keypair.generate(),worker=Keypair.generate(),worker2=Keypair.generate(),stranger=Keypair.generate();
 const agent=b(10),[address]=agentAddress(program,owner.publicKey,agent);
 const ledger=await mkdtemp(join(tmpdir(),'mpn-sbf-local-'));
 const rpcPort=await port(),faucetPort=await port(),gossipPort=await port();
 const rpc=new Connection('http://127.0.0.1:'+rpcPort,'confirmed');
 const proc=spawn(validator,['--ledger',ledger,'--reset','--quiet','--bind-address','127.0.0.1','--gossip-host','127.0.0.1',
   '--rpc-port',String(rpcPort),'--faucet-port',String(faucetPort),'--gossip-port',String(gossipPort),'--mint',owner.publicKey.toBase58(),'--bpf-program',program.toBase58(),binary],
   {stdio:['ignore','pipe','pipe'],env:{...process.env,HOME:ledger,RUST_LOG:'error'}});
 let log='';for(const out of [proc.stdout,proc.stderr])out.on('data',chunk=>{log=(log+chunk.toString()).slice(-16000)});
 try{
  let online=false;
  for(let i=0;i<150;i++){if(proc.exitCode!==null)throw Error('local validator exited: '+log);
   try{await rpc.getVersion();const account=await rpc.getAccountInfo(program);if(account?.executable){online=true;break}}catch{}
   await sleep(250);
  }
  assert.ok(online,'local SBF program not loaded: '+log);
  let nonce=0;const measured=[];
  // HTTP polling avoids leaving a reconnecting WebSocket open when the
  // isolated local validator exits. No RPC origin is supplied by a caller.
  const send=async(ix,actor=owner)=>{
   const {blockhash}=await rpc.getLatestBlockhash('confirmed');
   const tx=new Transaction({feePayer:owner.publicKey,recentBlockhash:blockhash}).add(ComputeBudgetProgram.setComputeUnitLimit({units:200000+(nonce++)}),ix);
   tx.sign(...(actor===owner?[owner]:[owner,actor]));
   const signature=await rpc.sendRawTransaction(tx.serialize(),{skipPreflight:false,preflightCommitment:'confirmed',maxRetries:0});
   for(let attempt=0;attempt<150;attempt++){
    const result=(await rpc.getSignatureStatuses([signature])).value[0];
    if(result?.err)throw new Error('Fixture transaction failed: '+JSON.stringify(result.err));
    if(['confirmed','finalized'].includes(result?.confirmationStatus)){
     if(ix.programId.equals(program)){
      const r=await rpc.getTransaction(signature,{commitment:'confirmed',maxSupportedTransactionVersion:0});
      if(Number.isSafeInteger(r?.meta?.computeUnitsConsumed))measured.push([ix.data[0],r.meta.computeUnitsConsumed]);
     }
     return signature;
    }
    await sleep(100);
   }
   throw Error('local fixture transaction confirmation timed out');
  };
  const read=async()=>{const account=await rpc.getAccountInfo(address);assert.ok(account);return decodeAgent(account.data,program,address,account.owner)};
  const reject=async(ix,actor,expected)=>{const before=await read();await assert.rejects(()=>send(ix,actor),(error)=>{assert.match(String(error),expected);return true});assert.deepEqual(await read(),before)};
  // These are local validator fixture balances only, never external funds.
  for(const actor of [worker,worker2,stranger])await send(SystemProgram.transfer({fromPubkey:owner.publicKey,toPubkey:actor.publicKey,lamports:2_000_000}));
  await send(initAgent(program,owner.publicKey,agent,b(1)));
  let s=await read();assert.equal(s.epoch,0n);assert.equal(s.sequence,0n);assert.deepEqual(s.checkpoint,b(1));
  await reject(initAgent(program,owner.publicKey,agent,b(1)),owner,/custom program error: 0xb/);
  // Wrong signer at selected PDA, without changing owner-derived address.
  const wrongOwner=leaseAgent(program,owner.publicKey,agent,0n,worker.publicKey,BigInt(await rpc.getSlot())+120n);
  wrongOwner.keys[0].pubkey=stranger.publicKey;
  await reject(wrongOwner,stranger,/custom program error: 0x3/);
  const until=BigInt(await rpc.getSlot())+120n;
  await send(leaseAgent(program,owner.publicKey,agent,0n,worker.publicKey,until));
  assert.equal((await read()).epoch,1n);
  await reject(checkpointAgent(program,owner.publicKey,agent,stranger.publicKey,1n,1n,b(1),b(2),b(3)),stranger,/custom program error: 0x3/);
  await reject(checkpointAgent(program,owner.publicKey,agent,worker.publicKey,1n,1n,b(4),b(2),b(3)),worker,/custom program error: 0x8/);
  await reject(checkpointAgent(program,owner.publicKey,agent,worker.publicKey,1n,2n,b(1),b(2),b(3)),worker,/custom program error: 0x7/);
  await send(checkpointAgent(program,owner.publicKey,agent,worker.publicKey,1n,1n,b(1),b(2),b(3)),worker);
  s=await read();assert.equal(s.sequence,1n);assert.deepEqual(s.previous,b(1));assert.deepEqual(s.checkpoint,b(2));assert.deepEqual(s.receipt,b(3));
  await reject(checkpointAgent(program,owner.publicKey,agent,worker.publicKey,1n,1n,b(1),b(2),b(3)),worker,/custom program error: 0x7/);
  await send(revokeAgent(program,owner.publicKey,agent,1n));assert.equal((await read()).epoch,2n);
  await reject(checkpointAgent(program,owner.publicKey,agent,worker.publicKey,1n,2n,b(2),b(4),b(5)),worker,/custom program error: 0x4/);
  await send(leaseAgent(program,owner.publicKey,agent,2n,worker2.publicKey,BigInt(await rpc.getSlot())+120n));
  await send(checkpointAgent(program,owner.publicKey,agent,worker2.publicKey,3n,2n,b(2),b(4),b(5)),worker2);
  assert.equal((await read()).sequence,2n);
  const expires=BigInt(await rpc.getSlot())+16n;
  await send(leaseAgent(program,owner.publicKey,agent,3n,worker.publicKey,expires));
  while(BigInt(await rpc.getSlot('confirmed'))<expires)await sleep(200);
  await reject(checkpointAgent(program,owner.publicKey,agent,worker.publicKey,4n,3n,b(4),b(6),b(7)),worker,/custom program error: 0x6/);
  const second=b(11),[prefunded]=agentAddress(program,owner.publicKey,second);
  await send(SystemProgram.transfer({fromPubkey:owner.publicKey,toPubkey:prefunded,lamports:2_000_000}));
  await send(initAgent(program,owner.publicKey,second,b(8)));
  const p=await rpc.getAccountInfo(prefunded);
  assert.deepEqual(decodeAgent(p.data,program,prefunded,p.owner).checkpoint,b(8));
  console.log('Actual SBF validator verified local initialization, write fencing, exact receipt roots, replay, revoke, exclusive expiry, and pre-funded recovery.');
  console.log('Local transaction compute units by opcode:',JSON.stringify(measured));
 }finally{
  proc.kill('SIGTERM');await Promise.race([new Promise(r=>proc.once('exit',r)),sleep(4000)]);
  if(proc.exitCode===null)proc.kill('SIGKILL');
  await rm(ledger,{recursive:true,force:true});
 }
});
