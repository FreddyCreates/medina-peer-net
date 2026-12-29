"""Optional actual Agave SBF + two independent signed worker HTTP integration.

Only the fresh locally spawned validator and temporary loopback servers are
contacted. The adversarial proxy perturbs responses for negative tests only.
"""
import base64,copy,hashlib,json,os,pathlib,socket,sqlite3,struct,subprocess,tempfile,threading,time,unittest,urllib.request
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from chain import canonical,hash_obj,public
from active_state import signable
import compact_checkpoint as compact
from active_resource import delegate
from compute_gateway import Gateway,solana_grant_message,b58encode
from solana_authority import stable_id,address,programdata_address,UPGRADEABLE_LOADER,ZERO
import test_active_resource as fixtures
from test_compute_gateway import signed,port

BINARY=os.environ.get('MPN_SOLANA_SBF_BINARY')
VALIDATOR=os.environ.get('MPN_SOLANA_TEST_VALIDATOR')

@unittest.skipUnless(BINARY and VALIDATOR,'set local Agave SBF fixture paths')
class SolanaGateway(unittest.TestCase):
    def test_real_finalized_authority_fencing_and_worker_handoff(self):
        from solders.keypair import Keypair
        from solders.hash import Hash
        from solders.pubkey import Pubkey
        from solders.instruction import Instruction,AccountMeta
        from solders.transaction import Transaction
        from solders.system_program import ID as SYSTEM
        f=fixtures.Combined();f.setup_case();validator=None;proxy=None;vlog=None
        try:
            binary=pathlib.Path(BINARY).resolve();self.assertTrue(binary.is_file())
            # All keys are temporary test fixtures. VQCHAIN genesis owner is
            # deliberately the same Ed25519 key as the fixture's Solana owner.
            def sol_key(key):return Keypair.from_seed(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
            owner,a,b=map(sol_key,(f.f.owner,f.a,f.b));program=Keypair().pubkey()
            rpc_port=port();faucet_port=port();gossip_port=port()
            direct=f'http://127.0.0.1:{rpc_port}'
            vlog=open(f.r/'validator.log','w+b')
            validator=subprocess.Popen([VALIDATOR,'--ledger',str(f.r/'solana-ledger'),'--quiet','--bind-address','127.0.0.1','--gossip-host','127.0.0.1',
              '--rpc-port',str(rpc_port),'--faucet-port',str(faucet_port),'--gossip-port',str(gossip_port),'--ticks-per-slot','16',
              '--mint',str(owner.pubkey()),'--upgradeable-program',str(program),str(binary),str(owner.pubkey())],cwd=f.r,
              env={**os.environ,'HOME':str(f.r),'RUST_LOG':'error'},stdout=vlog,stderr=vlog)
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            def rpc(method,params=None):
                q={'jsonrpc':'2.0','id':1,'method':method,'params':params or []}
                req=urllib.request.Request(direct,data=canonical(q),headers={'Content-Type':'application/json'})
                with opener.open(req,timeout=3) as response:r=json.load(response)
                if 'error' in r:raise RuntimeError(str(r['error']))
                return r['result']
            until=time.monotonic()+35
            while True:
                try:
                    account=rpc('getAccountInfo',[str(program),{'encoding':'base64','commitment':'finalized'}])['value']
                    if account and account['executable'] and rpc('getSlot',[{'commitment':'finalized'}])>=10:break
                except Exception:pass
                if validator.poll() is not None or time.monotonic()>until:
                    vlog.seek(0);self.fail('local validator not ready: '+vlog.read().decode(errors='replace')[-3000:])
                time.sleep(.1)
            agent=stable_id(f.ns,hash_obj(f.f.g),f.f.deployment,'builder');pda,_=address(str(program),str(owner.pubkey()),agent)
            # Cross-language SDK stable ID and canonical PDA parity.
            js="""import {stableAgentId,agentAddress} from './solana/abi.mjs'; const [n,g,d,p,o]=process.argv.slice(1);const a=stableAgentId(n,g,d,'builder');console.log(a.toString('hex')+' '+agentAddress(p,o,a)[0].toBase58())"""
            jsout=subprocess.check_output(['node','--input-type=module','-e',js,f.ns,hash_obj(f.f.g),f.f.deployment,str(program),str(owner.pubkey())],text=True).strip()
            self.assertEqual(jsout,f'{agent.hex()} {pda}')
            config={'rpc_url':'','genesis_hash':rpc('getGenesisHash'),'program':str(program),'program_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
                    'owner':str(owner.pubkey()),'max_age_seconds':60,'max_lag_slots':32}
            def head():return dict(f.active._head('builder'))
            def transition(who):
                ticket=f.active.delegate('builder',public(who),f.epoch,'state',10,1024,55000,'review_required')
                state={'step':head()['version']+1};ev={'reason':'fixture','counterfactual':'fixture','recovery':'fixture','telemetry':'fixture'}
                f.active.transition(ticket,state,1,ev,who.sign(signable(ticket,state,1,ev)).hex())
                return head()
            h0=head();f.active.handoff('builder',public(f.a),1,60000);f.epoch=2
            h1=transition(f.a)
            def u(n):return struct.pack('<Q',n)
            def ix(op,raw,actor=owner):
                accounts=[AccountMeta(actor.pubkey(),True,op==0),AccountMeta(pda,False,True)]
                if op==0:accounts.append(AccountMeta(SYSTEM,False,False))
                return Instruction(program,bytes([op])+raw,accounts)
            def lease(epoch,actor):return ix(1,u(epoch)+bytes(actor.pubkey())+u(rpc('getSlot',[{'commitment':'processed'}])+5000))
            def checkpoint(epoch,h,parent,actor,receipt=None):
                return ix(3,u(epoch)+u(h['version'])+bytes.fromhex(parent['root'])+bytes.fromhex(h['root'])+(receipt or bytes.fromhex(h['receipt'])),actor)
            nonce=0
            def transact(instructions,actor=owner):
                nonlocal nonce
                from solders.compute_budget import set_compute_unit_limit
                nonce+=1;instructions=[set_compute_unit_limit(200000+nonce),*instructions]
                bh=rpc('getLatestBlockhash',[{'commitment':'confirmed'}])['value']['blockhash']
                tx=Transaction.new_signed_with_payer(instructions,owner.pubkey(),[owner] if actor==owner else [owner,actor],Hash.from_string(bh))
                sig=rpc('sendTransaction',[base64.b64encode(bytes(tx)).decode(),{'encoding':'base64','preflightCommitment':'confirmed'}])
                until=time.monotonic()+20
                while time.monotonic()<until:
                    status=rpc('getSignatureStatuses',[[sig]])['value'][0]
                    if status and status.get('err'):raise RuntimeError(str(status['err']))
                    if status and status.get('confirmationStatus')=='finalized':return
                    time.sleep(.1)
                self.fail('local test transaction not finalized')
            # Only isolated genesis fixture lamports are used; no public RPC.
            from solders.system_program import transfer,TransferParams
            transact([transfer(TransferParams(from_pubkey=owner.pubkey(),to_pubkey=actor.pubkey(),lamports=2_000_000)) for actor in (a,b)])
            transact([ix(0,agent+bytes.fromhex(h0['root'])),lease(0,a),checkpoint(1,h1,h0,a)],a)
            class Proxy(BaseHTTPRequestHandler):
                def log_message(self,*_):pass
                def do_POST(self):
                    q=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                    method=q['method'];mode=control['mode']
                    if method not in ('getGenesisHash','getSlot','getMultipleAccounts','getBlockTime'):
                        self.send_error(400);return
                    result=rpc(method,q['params'])
                    if method=='getMultipleAccounts':
                        if mode=='stale' and control['saved'] is not None:result=copy.deepcopy(control['saved'])
                        elif mode=='missing':result['value'][2]=None
                        elif mode=='bad-owner':result['value'][2]['owner']=str(program)+'x'
                        elif mode=='bad-image':
                            account=result['value'][1] or result['value'][0];raw=bytearray(base64.b64decode(account['data'][0]));raw[-1]^=1
                            account['data'][0]=base64.b64encode(raw).decode()
                        elif mode=='mutable':
                            if result['value'][1]:
                                account=result['value'][1];raw=bytearray(base64.b64decode(account['data'][0]));raw[12]=1;account['data'][0]=base64.b64encode(raw).decode()
                            else:result['value'][0]['owner']='BPFLoaderUpgradeab1e11111111111111111111111'
                        elif mode=='malformed':result['context']['slot']='bad'
                        elif mode=='normal' and control['capture']:control['saved']=copy.deepcopy(result)
                    elif method=='getGenesisHash' and mode=='wrong-net':result=str(Pubkey.new_unique())
                    elif method=='getBlockTime' and mode=='old-time':result=1
                    out={'jsonrpc':'2.0','id':q['id'],'result':result}
                    if mode=='rpc-error':out={'jsonrpc':'2.0','id':q['id'],'error':{'code':-32000,'message':'controlled fixture failure'}}
                    body=canonical(out);self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            control={'mode':'normal','capture':True,'saved':None}
            proxy=ThreadingHTTPServer(('127.0.0.1',0),Proxy);threading.Thread(target=proxy.serve_forever,daemon=True).start()
            config['rpc_url']=f'http://127.0.0.1:{proxy.server_port}';cfg=f.r/'solana-config.json';cfg.write_bytes(canonical(config))
            f.args+=['--solana-authority-config',str(cfg)];f.start()
            def grant(who,nonce,chain_epoch,local_epoch=None):
                binding={k:config[k] for k in ('genesis_hash','program','program_sha256','owner')}
                binding.update(agent_id=agent.hex(),pda=str(pda),chain_epoch=chain_epoch,local_epoch=f.epoch if local_epoch is None else local_epoch)
                now=int(time.time());msg=solana_grant_message(f.ns,binding,hash_obj(f.f.g),'builder','teamA',f.f.deployment,
                  b58encode(bytes.fromhex(public(who))),f.route,nonce,now,now+120,4,4096)
                return signed(f.f.owner,'grant',msg)
            def run(g,who,op,mode='execute'):
                t=f.ticket(g,who,op,mode);return f.result(f.worker(g,t,who,mode))
            g1=grant(f.a,'chain-first',1);self.assertNotEqual(g1['grant']['solana']['local_epoch'],1)
            # Real initialized upgradeable program with SOME authority is
            # denied. Relinquish the temporary fixture authority through the
            # actual local loader SetAuthority(None) instruction, then wait
            # for that transaction to finalize. This never touches devnet/mainnet.
            self.assertEqual(run(g1,f.a,'actual-mutable')['http'],403);self.assertEqual(f.hits,[])
            loader=Pubkey.from_string(UPGRADEABLE_LOADER);pd=programdata_address(str(program))
            transact([Instruction(loader,struct.pack('<I',4),[AccountMeta(pd,False,True),AccountMeta(owner.pubkey(),True,False)])])
            raw_pd=base64.b64decode(rpc('getAccountInfo',[str(pd),{'commitment':'finalized','encoding':'base64'}])['value']['data'][0])
            self.assertEqual(raw_pd[12],0,'local loader did not actually remove upgrade authority')
            self.assertEqual(hashlib.sha256(raw_pd[45:]).hexdigest(),config['program_sha256'])
            for bad in ('wrong-net','missing','bad-owner','bad-image','mutable','malformed','old-time','rpc-error'):
                control['mode']=bad;self.assertEqual(run(g1,f.a,'bad-'+bad)['http'],403,bad)
            self.assertEqual(f.hits,[])
            control['mode']='normal'
            # The local checkpoint moves ahead of Solana; exact chain/local
            # sequence and roots must match before any egress can begin.
            opt=f.active.enable_compact('builder');self.assertEqual(opt['first_version'],2)
            h2=transition(f.a)
            cp_ticket=f.active.delegate('builder',public(f.a),f.epoch,'compact-cp',10,1024,55000,'review_required')
            cp=f.active.checkpoint_bundle(cp_ticket,[],f.a.sign(compact.transfer_message(cp_ticket,[])).hex())
            self.assertEqual(hash_obj(cp['manifest']),h2['root'])
            self.assertEqual(compact.restore_bundle(f.active.key,cp,h2['root'],'builder',opt['scope'],h2['version'],h1['root']),{'step':2})
            self.assertEqual(run(g1,f.a,'ahead')['http'],403);self.assertEqual(f.hits,[])
            transact([checkpoint(1,h2,h1,a)],a)
            t=f.ticket(g1,f.a,'first','execute');first=f.worker(g1,t,f.a,'execute')
            if not f.entered.wait(8):
                got=f.result(first)
                gw=Gateway(f.f.g,f.f.base/'blocks',f.db,[f.route],active_namespace=f.ns,solana_config=config)
                ob=gw.solana.observe(g1['grant'],gw.db)
                with gw.db() as db:
                    db.execute('BEGIN IMMEDIATE')
                    gw.solana.admit(db,g1['grant'],{'host':t['host'],'epoch':t['epoch']},t,ob)
                self.fail('no actual admitted egress: '+str(got))
            control['capture']=False
            # Finalized owner revocation during an admitted external operation:
            # record the actual effect, never disclose bytes to the old lease.
            transact([ix(2,u(1))]);f.release.set();got=f.result(first)
            self.assertEqual(got,{'http':200,'body':{'state':'withheld','request_id':'first'}})
            self.assertEqual(run(g1,f.a,'later')['http'],403)
            self.assertEqual(run(g1,f.a,'first','receipt')['http'],403)
            self.assertEqual(len(f.hits),1)
            control['mode']='stale';self.assertEqual(run(g1,f.a,'stale')['http'],403);control['mode']='normal'
            with sqlite3.connect(f.db) as db:
                observed=json.loads(db.execute('SELECT state FROM solana_observations').fetchone()[0])
                self.assertEqual(observed['epoch'],2);self.assertEqual(observed['delegate'],ZERO.hex())
            # Restarting with no configuration cannot reopen the local-only path.
            with self.assertRaises(ValueError):Gateway(f.f.g,f.f.base/'blocks',f.db,[f.route],active_namespace=f.ns)
            # Deliberately different local epoch: rotation must bind the
            # explicit mapping, not assume local wallclock epoch equals Solana.
            f.active.handoff('builder',public(f.b),2,60000);f.epoch=3
            f.active.handoff('builder',public(f.b),3,60000);f.epoch=4
            with self.assertRaises(ValueError):f.active.checkpoint_bundle(cp_ticket,[],f.a.sign(compact.transfer_message(cp_ticket,[])).hex())
            recipient=f.active.delegate('builder',public(f.b),f.epoch,'compact-recipient',10,1024,55000,'review_required')
            portable=f.active.checkpoint_bundle(recipient,[],f.b.sign(compact.transfer_message(recipient,[])).hex())
            self.assertEqual(compact.restore_bundle(f.active.key,portable,h2['root'],'builder',opt['scope'],h2['version'],h1['root']),{'step':2})
            transact([lease(2,b)])
            self.assertEqual(run(g1,f.b,'first','receipt')['http'],403)
            bad=grant(f.b,'wrong-epoch',2);self.assertEqual(run(bad,f.b,'wrong-epoch')['http'],403)
            g2=grant(f.b,'chain-second',3)
            # Current ordinary grant cannot recover a different grant's
            # previous receipt; separate owner authorization is required.
            self.assertEqual(run(g2,f.b,'first','receipt')['http'],403)
            self.assertEqual(run(g2,f.b,'first','execute')['http'],403)
            self.assertEqual(len(f.hits),1)
            ticket=f.ticket(g2,f.b,'first','receipt')
            with sqlite3.connect(f.db) as db:
                old_request,old_state,raw_rec,raw_body=db.execute("SELECT request_hash,state,receipt,body FROM operations WHERE id='first'").fetchone()
            self.assertEqual(old_state,'committed')
            rec=json.loads(raw_rec);now=int(time.time())
            auth={'domain':'MEDINA/4:receipt-recovery','genesis':hash_obj(f.f.g),'namespace':f.ns,'agent':'builder','tenant':'teamA',
               'deployment':f.f.deployment,'route':hash_obj(f.route),'operation':'first',
               'prior_grant':hash_obj(g1['grant']),'prior_request':old_request,'prior_receipt':hash_obj(rec),
               'prior_body':hashlib.sha256(raw_body).hexdigest(),'prior_host':public(f.a),
               'prior_local_epoch':g1['grant']['solana']['local_epoch'],'prior_chain_epoch':1,
               'recipient_grant':hash_obj(g2['grant']),'recipient_host':public(f.b),'recipient_local_epoch':4,
               'recipient_chain_epoch':3,'recipient_ticket':hash_obj(ticket),'nonce':'recovery-one','issued':now,'expires':now+60}
            def recover(a=auth,g=g2,t=ticket,who=f.b,signer=f.f.owner):
                return f.result(f.worker(g,t,who,'recover',signed(signer,'recovery',a)))
            for field,value in [('namespace','0'*64),('prior_body','c'*64),('prior_receipt','d'*64),
                                ('prior_chain_epoch',2),('recipient_host',public(f.a)),('operation','second')]:
                self.assertEqual(recover(dict(auth,**{field:value}))['http'],403,field)
            self.assertEqual(recover(who=f.a)['http'],403)
            self.assertEqual(recover(signer=f.a)['http'],403)
            with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM solana_receipt_recovery').fetchone()[0],0)
            # Force actual gateway process loss after the durable recovery
            # commit but before any HTTP success bytes are sent. Test wrapper
            # changes only transport timing, not the authorization function.
            f.gateway.terminate();f.gateway.wait(5)
            normal_args=f.args;marker=f.r/'recovery-committed-before-response'
            wrapper='''
import pathlib,time,compute_gateway
send=compute_gateway.API.send_json
def guarded(self,status,data):
 if data.get('state')=='recovered':
  pathlib.Path(MARKER).write_text('committed')
  time.sleep(30)
 return send(self,status,data)
compute_gateway.API.send_json=guarded
compute_gateway.main()
'''
            f.args=[normal_args[0],'-c',wrapper.replace('MARKER',repr(str(marker))),*normal_args[2:]]
            f.start();lost=f.worker(g2,ticket,f.b,'recover',signed(f.f.owner,'recovery',auth))
            until=time.monotonic()+10
            while not marker.exists():
                self.assertLess(time.monotonic(),until,'committed recovery did not reach response gate')
                time.sleep(.02)
            with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM solana_receipt_recovery').fetchone()[0],1)
            f.gateway.kill();f.gateway.wait(5);lost.kill();lost.wait(5)
            f.args=normal_args;f.start()
            # Independent receiver processes concurrently retry the same authorization.
            rworkers=[f.worker(g2,ticket,f.b,'recover',signed(f.f.owner,'recovery',auth)) for _ in range(2)]
            results=[f.result(w) for w in rworkers]
            valid=[r for r in results if r['http']==200]
            self.assertTrue(valid,results);out=valid[0]
            self.assertTrue(all(v==out for v in valid))
            self.assertEqual(out['body']['state'],'recovered')
            self.assertEqual(out['body']['receipt'],rec)
            self.assertEqual(base64.b64decode(out['body']['body_base64']),raw_body)
            with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM solana_receipt_recovery').fetchone()[0],1)
            # Exact retry keeps the same evidence, no work re-dispatch.
            self.assertEqual(recover(),out);self.assertEqual(len(f.hits),1)
            self.assertEqual(recover(dict(auth,nonce='other-nonce'))['http'],403)
            replacement_ticket=f.ticket(g2,f.b,'first','receipt')
            self.assertEqual(recover(dict(auth,recipient_ticket=hash_obj(replacement_ticket)),t=replacement_ticket)['http'],403)
            self.assertEqual(recover(dict(auth,expires=now-1))['http'],403)
            from active_resource import revoke
            revoke(f.active,ticket);self.assertEqual(recover()['http'],403)
            self.assertEqual(len(f.hits),1)
            good=run(g2,f.b,'second')
            self.assertEqual(good['http'],200);self.assertEqual(good['body']['state'],'committed')
            ev=good['body']['receipt']['solana_authority']
            self.assertEqual((ev['chain_epoch'],ev['local_epoch'],ev['sequence']),(3,4,2))
            self.assertEqual((ev['checkpoint_root'],ev['receipt_root']),(h2['root'],h2['receipt']))
            self.assertEqual(len(f.hits),2)
            self.assertEqual(run(g2,f.b,'second','receipt'),good)
            # Actual slot expiry must deny even while the local resource
            # lease remains valid and the checkpoint still matches.
            expiry=rpc('getSlot',[{'commitment':'processed'}])+65
            transact([ix(1,u(3)+bytes(b.pubkey())+u(expiry))])
            short=grant(f.b,'short-chain-lease',4)
            until=time.monotonic()+20
            while rpc('getSlot',[{'commitment':'finalized'}])<expiry:
                self.assertLess(time.monotonic(),until,'short local chain lease did not expire')
                time.sleep(.1)
            self.assertEqual(run(short,f.b,'expired-chain')['http'],403);self.assertEqual(len(f.hits),2)
            # Re-authorize both independently before testing an actual
            # checkpoint with matching sequence/root but wrong receipt.
            f.active.handoff('builder',public(f.b),4,60000);f.epoch=5
            transact([lease(4,b)])
            renewed=grant(f.b,'renewed-chain-lease',5)
            h3=transition(f.b);transact([checkpoint(5,h3,h2,b,b'\xe1'*32)],b)
            self.assertEqual(run(renewed,f.b,'wrong-receipt')['http'],403);self.assertEqual(len(f.hits),2)
            self.assertEqual(run(f.grant(f.b,'local-only-downgrade'),f.b,'legacy')['http'],403)
            print('Real finalized Solana program + two distinct workers: sequence catch-up, in-flight revoke withheld, stale/malformed/wrong-network denied, asymmetric epoch handoff, compact encrypted checkpoint handoff, explicit owner recovery, actual gateway loss after commit before response, exact restart receipt, actual slot expiry, no extra egress.')
        finally:
            if proxy:proxy.shutdown();proxy.server_close()
            if validator:
                validator.terminate()
                try:validator.wait(7)
                except subprocess.TimeoutExpired:validator.kill();validator.wait(5)
            if vlog:vlog.close()
            f.teardown_case()

if __name__=='__main__':unittest.main()
