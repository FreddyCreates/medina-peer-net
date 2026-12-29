"""Independent controlled RPC and worker security regressions.
No public network, real user key, or production program action.
"""
import base64,hashlib,json,os,pathlib,sqlite3,struct,subprocess,sys,threading,time,unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from chain import canonical,hash_obj,public
from compute_gateway import Gateway,solana_grant_message,b58encode,active_invocation
from solana_authority import Authority,AuthorityDenied,MODE,QUARANTINED,LOADER,address,stable_id,ZERO
from test_compute_gateway import signed
import test_active_resource as fixtures

class Controlled:
    def __init__(self,f):
        from solders.pubkey import Pubkey
        self.f=f;self.program=str(Pubkey.from_bytes(b'P'*32));self.network=str(Pubkey.from_bytes(b'N'*32));self.owner=b58encode(bytes.fromhex(public(f.f.owner)))
        self.image=b'\x7fELF-exact-controlled-unit-image';self.slot=100;self.slot_queue=[];self.account_slot_queue=[];self.block_offset=0;self.epoch=1;self.revoked=False;self.who=f.a;self.delay=0;self.calls=[];self.account_slot=None;self.malformed=False
        a=stable_id(f.ns,hash_obj(f.f.g),f.f.deployment,'builder');pda,bump=address(self.program,self.owner,a);self.agent=a;self.pda=str(pda);self.bump=bump
        outer=self
        class RPC(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                q=json.loads(self.rfile.read(int(self.headers['Content-Length'])));method=q['method'];p=q['params'];outer.calls.append((method,p))
                if method=='getGenesisHash':result=outer.network
                elif method=='getSlot':result=outer.slot_queue.pop(0) if outer.slot_queue else outer.slot
                elif method=='getBlockTime':result=int(time.time())+outer.block_offset
                elif method=='getMultipleAccounts':
                    if outer.delay:time.sleep(outer.delay)
                    slot=outer.account_slot_queue.pop(0) if outer.account_slot_queue else (outer.account_slot if outer.account_slot is not None else outer.slot)
                    result={'context':{'slot':slot},'value':[outer.account(LOADER,outer.image,True),None,outer.agent_account()]}
                    if outer.malformed:result['value'][2]=None
                else:self.send_error(400);return
                payload=canonical({'jsonrpc':'2.0','id':q['id'],'result':result})
                try:self.send_response(200);self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
                except OSError:pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),RPC);threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.cfg={'rpc_url':f'http://127.0.0.1:{self.server.server_port}','genesis_hash':self.network,'program':self.program,
                  'program_sha256':hashlib.sha256(self.image).hexdigest(),'owner':self.owner,'max_age_seconds':60,'max_lag_slots':8}
    def account(self,owner,data,executable=False):return {'owner':owner,'executable':executable,'lamports':1,'data':[base64.b64encode(data).decode(),'base64'],'space':len(data)}
    def agent_account(self):
        with sqlite3.connect(self.f.db) as db:root=db.execute("SELECT root FROM lineage WHERE agent='builder'").fetchone()[0]
        d=bytearray(240);d[:8]=b'MPNAGT01';d[8]=1;d[9]=self.bump;d[16:48]=bytes.fromhex(public(self.f.f.owner));d[48:80]=self.agent
        if not self.revoked:d[80:112]=bytes.fromhex(public(self.who))
        struct.pack_into('<QQQQ',d,112,self.epoch,0 if self.revoked else 1000,0,0)
        d[176:208]=bytes.fromhex(root)
        return self.account(self.program,d)
    def grant(self,nonce='audit',ttl=120,who=None,chain_epoch=1):
        f=self.f;who=who or f.a;now=int(time.time())
        binding={k:self.cfg[k] for k in ('genesis_hash','program','program_sha256','owner')}
        binding.update(agent_id=self.agent.hex(),pda=self.pda,chain_epoch=chain_epoch,local_epoch=f.epoch)
        msg=solana_grant_message(f.ns,binding,hash_obj(f.f.g),'builder','teamA',f.f.deployment,b58encode(bytes.fromhex(public(who))),f.route,nonce,now,now+ttl,4,4096)
        return signed(f.f.owner,'grant',msg)
    def close(self):self.server.shutdown();self.server.server_close()

class IndependentAudit(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.Combined();self.f.setup_case();self.rpc=Controlled(self.f)
    def tearDown(self):self.rpc.close();self.f.teardown_case()
    def gateway(self):
        return Gateway(self.f.f.g,self.f.f.base/'blocks',self.f.db,[self.f.route],active_namespace=self.f.ns,solana_config=self.rpc.cfg,
                       observer_tokens={'fixture':self.f.env['MPN_VLAPTOP_OBSERVER_fixture']})
    def invoke(self,gw,g,t,who,mode):
        return gw.use(g,signed(who,'request',active_invocation(hash_obj(g['grant']),mode,t['op_id'],t)),ticket=t)
    def floor(self):
        with sqlite3.connect(self.f.db) as db:return db.execute('SELECT slot FROM solana_authority').fetchone()[0]
    def test_failed_account_read_does_not_forget_newer_credible_finalized_slot(self):
        gw=self.gateway();g=self.rpc.grant()['grant'];self.rpc.slot_queue=[100,105];self.rpc.account_slot=100;self.rpc.malformed=True
        with self.assertRaises(ValueError):gw.solana.observe(g,gw.db)
        self.assertEqual(self.floor(),105,'observed latest finalized slot must survive malformed account')
        self.rpc.malformed=False;self.rpc.account_slot=100;self.rpc.slot=100
        with self.assertRaises(ValueError):gw.solana.observe(g,gw.db)
    def test_same_finalized_context_equivocation_durably_withholds_old_state(self):
        gw=self.gateway();signed_g=self.rpc.grant();g=signed_g['grant'];snapshot=gw.solana.observe(g,gw.db);t=self.f.ticket(signed_g,self.f.a,'quarantine','execute')
        self.rpc.epoch=2;self.rpc.revoked=True
        with self.assertRaises(ValueError):gw.solana.observe(g,gw.db)
        self.rpc.epoch=1;self.rpc.revoked=False
        replacement=self.gateway()
        with sqlite3.connect(self.f.db) as db:self.assertEqual(db.execute('SELECT mode FROM solana_authority').fetchone()[0],QUARANTINED)
        with self.assertRaises(ValueError):replacement.solana.observe(g,replacement.db)
        with replacement.db() as db:
            db.execute('BEGIN IMMEDIATE')
            with self.assertRaises(ValueError):replacement.solana.admit(db,g,{'epoch':t['epoch'],'host':t['host']},t,snapshot)

    def test_receipt_expiry_during_rpc_does_not_disclose(self):
        f=self.f;gw=self.gateway();g=self.rpc.grant(ttl=4);f.release.set()
        execute=f.ticket(g,f.a,'expiry','execute');r=self.invoke(gw,g,execute,f.a,'execute');self.assertEqual(r['state'],'committed')
        self.assertLess(time.time(),g['grant']['expires'])
        receipt=f.ticket(g,f.a,'expiry','receipt');self.rpc.delay=5
        with self.assertRaises(ValueError):self.invoke(gw,g,receipt,f.a,'receipt')
        self.assertEqual(len(f.hits),1)
    def test_context_catchup_does_not_admit_known_older_pda(self):
        gw=self.gateway();g=self.rpc.grant()['grant'];self.rpc.slot_queue=[100,105];self.rpc.account_slot=100;self.rpc.slot=105
        with self.assertRaises(ValueError):gw.solana.observe(g,gw.db)
        self.assertEqual(self.floor(),105)
    def test_context_catchup_exact_latest_admission(self):
        gw=self.gateway();g=self.rpc.grant()['grant'];self.rpc.slot_queue=[100,105,105];self.rpc.account_slot_queue=[100,105];self.rpc.slot=105
        obs=gw.solana.observe(g,gw.db)
        self.assertEqual((obs['context_slot'],obs['latest_slot'],self.floor()),(105,105,105))
        mins=[p[1]['minContextSlot'] for m,p in self.rpc.calls if m=='getMultipleAccounts']
        self.assertEqual(mins,[100,105])
    def test_actual_cross_process_superseded_snapshot_never_admits(self):
        f=self.f;self.gateway();g=self.rpc.grant();t=f.ticket(g,f.a,'cross','execute')
        spec=f.r/'audit-spec.json';spec.write_bytes(canonical({'genesis':f.f.g,'ledger':str(f.f.base/'blocks'),'db':str(f.db),'ns':f.ns,'route':f.route,'config':self.rpc.cfg,'grant':g['grant'],'ticket':t}))
        ready=f.r/'old-observed';go=f.r/'new-observed'
        script="""
import json,sys,time,pathlib
from compute_gateway import Gateway
d=json.load(open(sys.argv[1]));gw=Gateway(d['genesis'],d['ledger'],d['db'],[d['route']],active_namespace=d['ns'],solana_config=d['config']);t=d['ticket'];obs=gw.solana.observe(d['grant'],gw.db)
if sys.argv[2]=='old':
 pathlib.Path(sys.argv[3]).write_text(str(obs['latest_slot']))
 until=time.monotonic()+2.5
 while not pathlib.Path(sys.argv[4]).exists() and time.monotonic()<until:time.sleep(.01)
try:
 with gw.db() as db:
  db.execute('BEGIN IMMEDIATE');e=gw.solana.admit(db,d['grant'],{'host':t['host'],'epoch':t['epoch']},t,obs)
 print(json.dumps({'accepted':True,'slot':e['finalized_slot']}),flush=True)
except ValueError:print(json.dumps({'accepted':False,'slot':obs['latest_slot']}),flush=True)
"""
        args=[sys.executable,'-c',script,str(spec)]
        a=subprocess.Popen(args+['old',str(ready),str(go)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            until=time.monotonic()+5
            while not ready.exists():
                self.assertLess(time.monotonic(),until);time.sleep(.02)
            self.assertEqual(ready.read_text(),'100')
            self.rpc.slot=101
            newer=json.loads(subprocess.check_output(args+['new',str(ready),str(go)],text=True,timeout=5))
            self.assertEqual(newer,{'accepted':True,'slot':101});go.write_text('go')
            stdout,stderr=a.communicate(timeout=5);self.assertEqual(a.returncode,0,stderr)
            self.assertEqual(json.loads(stdout),{'accepted':False,'slot':100})
            self.assertEqual(self.floor(),101);self.assertEqual(f.hits,[])
        finally:
            if a.poll() is None:a.kill();a.communicate(timeout=5)
    def test_promotion_refuses_unresolved_legacy_intent(self):
        f=self.f
        def lost(*_):raise OSError('prior local request outcome unknown')
        old=Gateway(f.f.g,f.f.base/'blocks',f.db,[f.route],active_namespace=f.ns,transport=lost)
        g=f.grant(f.a,'pending');t=f.ticket(g,f.a,'pending','execute')
        self.assertEqual(self.invoke(old,g,t,f.a,'execute')['state'],'uncertain')
        with self.assertRaises(ValueError):self.gateway()
        with sqlite3.connect(f.db) as db:
            self.assertEqual(db.execute('SELECT mode FROM solana_authority').fetchone()[0],'local-only')
            self.assertEqual(db.execute('SELECT state FROM operations').fetchone()[0],'pending')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM solana_withheld_legacy').fetchone()[0],0)
    def test_prior_chain_aware_binary_version_pin(self):
        path=os.environ.get('MPN_AUDIT_PREV_CHAIN_SOURCE')
        if not path:self.skipTest('exact previous chain-aware source path not supplied')
        f=self.f;g=self.rpc.grant('previous-chain');t=f.ticket(g,f.a,'previous-op','execute');f.release.set()
        spec=f.r/'prev-chain.json';spec.write_bytes(canonical({'g':f.f.g,'ledger':str(f.f.base/'blocks'),'db':str(f.db),'route':f.route,'ns':f.ns,'cfg':self.rpc.cfg,
            'token':f.env['MPN_VLAPTOP_OBSERVER_fixture'],'grant':g,'ticket':t,'request':signed(f.a,'request',active_invocation(hash_obj(g['grant']),'execute','previous-op',t))}))
        script="""import json,sys;from compute_gateway import Gateway
d=json.load(open(sys.argv[1]))
try:
 gw=Gateway(d['g'],d['ledger'],d['db'],[d['route']],{'fixture':d['token']},active_namespace=d['ns'],solana_config=d['cfg'])
 print(json.dumps(gw.use(d['grant'],d['request'],ticket=d['ticket'])))
except ValueError:print(json.dumps({'state':'denied'}))
"""
        def old():
            return json.loads(subprocess.check_output([sys.executable,'-c',script,str(spec)],cwd=path,text=True,
              env={**os.environ,'PYTHONPATH':path+':'+str(pathlib.Path(path)/'.chain-deps'),'PYTHONDONTWRITEBYTECODE':'1'}))
        prior=old();self.assertEqual(prior['state'],'committed')
        with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT mode FROM solana_authority').fetchone()[0],'chain-bound')
        gw=self.gateway();self.assertEqual(old(),{'state':'denied'})
        with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT mode FROM solana_authority').fetchone()[0],MODE)
        current=f.ticket(g,f.a,'previous-op','receipt')
        self.assertEqual(self.invoke(gw,g,current,f.a,'receipt'),prior)
        self.assertEqual(f.hits,['/v1/screen/see'])
    def test_actual_v2_chain_binary_pin(self):
        path=os.environ.get('MPN_AUDIT_PREV_V2_SOURCE')
        if not path:self.skipTest('exact previous chain-aware source path not supplied')
        f=self.f;g=self.rpc.grant('previous-chain');t=f.ticket(g,f.a,'previous-op','execute');f.release.set()
        spec=f.r/'prev-chain.json';spec.write_bytes(canonical({'g':f.f.g,'ledger':str(f.f.base/'blocks'),'db':str(f.db),'route':f.route,'ns':f.ns,'cfg':self.rpc.cfg,
            'token':f.env['MPN_VLAPTOP_OBSERVER_fixture'],'grant':g,'ticket':t,'request':signed(f.a,'request',active_invocation(hash_obj(g['grant']),'execute','previous-op',t))}))
        script="""import json,sys;from compute_gateway import Gateway
d=json.load(open(sys.argv[1]))
try:
 gw=Gateway(d['g'],d['ledger'],d['db'],[d['route']],{'fixture':d['token']},active_namespace=d['ns'],solana_config=d['cfg'])
 print(json.dumps(gw.use(d['grant'],d['request'],ticket=d['ticket'])))
except ValueError:print(json.dumps({'state':'denied'}))
"""
        def old():
            return json.loads(subprocess.check_output([sys.executable,'-c',script,str(spec)],cwd=path,text=True,
              env={**os.environ,'PYTHONPATH':path+':'+str(pathlib.Path(path)/'.chain-deps'),'PYTHONDONTWRITEBYTECODE':'1'}))
        prior=old();self.assertEqual(prior['state'],'committed')
        with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT mode FROM solana_authority').fetchone()[0],'chain-bound-v2')
        gw=self.gateway();self.assertEqual(old(),{'state':'denied'})
        with sqlite3.connect(f.db) as db:self.assertEqual(db.execute('SELECT mode FROM solana_authority').fetchone()[0],MODE)
        current=f.ticket(g,f.a,'previous-op','receipt')
        self.assertEqual(self.invoke(gw,g,current,f.a,'receipt'),prior)
        self.assertEqual(f.hits,['/v1/screen/see'])
    def test_actual_old_binary_rollback_blocked_without_erasing_legacy_receipt(self):
        # Produce a real local MEDINA/2 operation using the actual preceding
        # integrated Gateway module in separate source tree, then promote.
        f=self.f
        legacy_path=os.environ.get('MPN_AUDIT_LEGACY_SOURCE')
        if not legacy_path:self.skipTest('exact prior gateway source path not supplied')
        fixture=pathlib.Path(legacy_path)
        old_g=f.grant(f.a,'legacy')
        old_t=f.ticket(old_g,f.a,'old','execute');f.release.set()
        spec=f.r/'legacy.json';spec.write_bytes(canonical({'g':f.f.g,'ledger':str(f.f.base/'blocks'),'db':str(f.db),'route':f.route,'ns':f.ns,'token':f.env['MPN_VLAPTOP_OBSERVER_fixture'],'grant':old_g,'ticket':old_t,'request':signed(f.a,'request',active_invocation(hash_obj(old_g['grant']),'execute','old',old_t))}))
        snippet='''import json,sys;from compute_gateway import Gateway
d=json.load(open(sys.argv[1]));g=Gateway(d['g'],d['ledger'],d['db'],[d['route']],{'fixture':d['token']},active_namespace=d['ns'])
try: print(json.dumps(g.use(d['grant'],d['request'],ticket=d['ticket'])))
except ValueError as e: print(json.dumps({'state':'denied'}))
except Exception as e: print(json.dumps({'state':'denied'}))
'''
        def old(spec):
            return json.loads(subprocess.check_output([sys.executable,'-c',snippet,str(spec)],cwd=fixture,text=True,env={**os.environ,'PYTHONPATH':str(fixture),'PYTHONDONTWRITEBYTECODE':'1'}))
        before=old(spec);self.assertEqual(before['state'],'committed')
        self.gateway();self.gateway()
        self.assertEqual(old(spec)['state'],'denied')
        with sqlite3.connect(f.db) as db:
            r=db.execute('SELECT body,receipt FROM solana_withheld_legacy WHERE grant_id=? AND id=?',(hash_obj(old_g['grant']),'old')).fetchone()
            self.assertEqual(r[0],base64.b64decode(before['body_base64']));self.assertEqual(json.loads(r[1]),before['receipt'])
        new_g=f.grant(f.a,'legacy-new');new_t=f.ticket(new_g,f.a,'new','execute')
        d=json.loads(spec.read_bytes());d.update(grant=new_g,ticket=new_t,request=signed(f.a,'request',active_invocation(hash_obj(new_g['grant']),'execute','new',new_t)));spec.write_bytes(canonical(d))
        self.assertEqual(old(spec)['state'],'denied');self.assertEqual(len(f.hits),1)

if __name__=='__main__':unittest.main()
