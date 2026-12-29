"""Opt-in encrypted chunk checkpoint lifecycle, exact legacy comparison, and actual process interruption."""
import base64,copy,hashlib,json,os,pathlib,random,sqlite3,subprocess,sys,tempfile,time,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
from active_state import ActiveState,agent_key,canonical,digest,restore,signable
import compact_checkpoint as cc

MASTER=b'\x94'*32 # isolated deterministic fixture, not production custody
EVIDENCE=dict(reason='fixture',counterfactual='fixture',recovery='fixture',telemetry='fixture')
def public(key):return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def high_entropy(n=24576,seed=8):return {"blob":base64.b64encode(random.Random(seed).randbytes(n)).decode()}
def sig(key,t,state):return key.sign(signable(t,state,1,EVIDENCE)).hex()

class Compact(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=pathlib.Path(self.tmp.name)/'journal.sqlite'
        self.clock=[2000];self.a=Ed25519PrivateKey.generate();self.b=Ed25519PrivateKey.generate()
        self.k=ActiveState(self.path,MASTER,clock=lambda:self.clock[0]);self.state=high_entropy()
        self.k.create('agent',self.state,compact_enabled=True);self.k.handoff('agent',public(self.a),0,60000);self.epoch=1
        self.scope=cc.policy(self.k.db,'agent')[0]
    def tearDown(self):
        self.k.close();self.tmp.cleanup()
    def ticket(self,who=None,agent='agent',limit=cc.MAX_STATE,ttl=55000):
        return self.k.delegate(agent,public(who or self.a),self.epoch,'work',4,limit,ttl,'retry_same_ticket')
    def get(self,t,who=None,known=None):
        known=[] if known is None else known
        return self.k.checkpoint_bundle(t,known,(who or self.a).sign(cc.transfer_message(t,known)).hex())
    def transition(self,t,state,who=None):
        return self.k.transition(t,state,1,EVIDENCE,sig(who or self.a,t,state))
    def decode(self,bundle,t,cache=None,agent='agent',scope=None):
        p=bundle['manifest'];return cc.restore_bundle(MASTER,bundle,t['root'],agent,scope or self.scope,t['version'],p['aad']['parent'],cache)
    def count(self):
        return self.k.db.execute('SELECT COUNT(*) FROM compact_checkpoint_chunks').fetchone()[0]
    def test_40_sparse_versions_exact_restore_and_transfer(self):
        # > 200 individual correctness assertions; all actual encrypted paths.
        cache={};states=[self.state];roots=set();manifests=set()
        for i in range(40):
            t=self.ticket();known=sorted({ident for scope,ident in cache if scope==self.scope})
            before=self.get(t,known=known)
            self.assertEqual(self.decode(before,t,cache),states[-1])
            self.assertEqual(self.k.restore_at('agent',i),states[-1])
            self.assertNotIn(t['root'],roots);roots.add(t['root'])
            self.assertNotIn(before['manifest']['nonce'],manifests);manifests.add(before['manifest']['nonce'])
            if i: self.assertEqual(len(before['chunks']),1)
            state=dict(states[-1]);blob=state['blob'];idx=100+i*17
            state['blob']=blob[:idx]+('A' if blob[idx]!='A' else 'B')+blob[idx+1:]
            result=self.transition(t,state);self.assertFalse(result['replay']);self.assertEqual(self.transition(t,state)['receipt'],result['receipt'])
            self.assertEqual(self.k._head('agent')['version'],i+1);states.append(state)
        self.assertEqual(self.k.verify('agent')['state'],states[-1]);self.assertEqual(self.count(),len(roots)+9)
        for i in (0,5,20,40):self.assertEqual(self.k.restore_at('agent',i),states[i])
    def test_separate_scope_equal_state_no_equality_dedup(self):
        self.k.create('other',self.state,compact_enabled=True);self.k.handoff('other',public(self.a),0,55000)
        other=cc.policy(self.k.db,'other')[0];self.assertNotEqual(self.scope,other)
        t1=self.ticket();t2=self.ticket(agent='other');p1=self.get(t1);p2=self.get(t2)
        ids1={r['id'] for r in p1['chunks']};ids2={r['id'] for r in p2['chunks']}
        self.assertFalse(ids1 & ids2);self.assertEqual(self.count(),len(ids1)+len(ids2))
        self.assertTrue({r['ciphertext'] for r in p1['chunks']}.isdisjoint({r['ciphertext'] for r in p2['chunks']}))
        self.assertEqual(self.decode(p1,t1),self.state);self.assertEqual(self.decode(p2,t2,agent='other',scope=other),self.state)
        self.transition(t1,self.state);self.transition(t2,self.state)
        a=self.k.history('agent')[1]['record'];b=self.k.history('other')[1]['record']
        self.assertEqual(a['state_digest_mode'],'scope-hmac-sha256');self.assertEqual(b['state_digest_mode'],'scope-hmac-sha256')
        self.assertNotEqual(a['state_digest'],b['state_digest']);self.assertNotEqual(a['state_digest'],digest(self.state));self.assertNotEqual(b['state_digest'],digest(self.state))
        self.assertEqual(self.k.verify('agent')['state'],self.state);self.assertEqual(self.k.verify('other')['state'],self.state)
        with self.assertRaises(Exception):self.decode(p1,t1,agent='other',scope=other)
        self.k.close();self.k=ActiveState(self.path,b'\x11'*32,clock=lambda:self.clock[0])
        with self.assertRaises(Exception):self.k.restore_at('agent',0)
    def test_wrong_recipient_tamper_replay_and_revocation(self):
        t=self.ticket();p=self.get(t);self.assertEqual(self.decode(p,t),self.state)
        with self.assertRaises(ValueError):self.k.checkpoint(t)
        with self.assertRaises(Exception):self.get(t,who=self.b)
        with self.assertRaises(Exception):self.k.checkpoint_bundle(t,['0'*64],self.a.sign(cc.transfer_message(t,[])).hex())
        with self.assertRaises(Exception):self.get(dict(t,host=public(self.b)),who=self.b)
        self.k.revoke_compact_ticket(t)
        with self.assertRaises(ValueError):self.get(t)
        with self.assertRaises(ValueError):self.transition(t,{"value":1})
        t=self.ticket();r=self.transition(t,{"value":2});self.assertFalse(r['replay'])
        self.k.handoff('agent',public(self.b),1,60000);self.epoch=2
        with self.assertRaises(ValueError):self.transition(t,{"value":2})
        with self.assertRaises(ValueError):self.get(t)
        tb=self.ticket(self.b);self.assertEqual(self.decode(self.get(tb,self.b),tb),{"value":2})
        self.clock[0]+=60001
        with self.assertRaises(ValueError):self.get(tb,self.b)
    def test_bundle_tamper_missing_order_and_cache_are_fail_closed(self):
        t=self.ticket();p=self.get(t);cache={};self.assertEqual(self.decode(p,t,cache),self.state)
        for key,value in [('nonce','0'*24),('ciphertext',base64.b64encode(b'bad').decode())]:
            b=copy.deepcopy(p);b['manifest'][key]=value
            with self.assertRaises(Exception):self.decode(b,t)
        for key,value in [('nonce','0'*24),('ciphertext',base64.b64encode(b'bad').decode()),('length',1),('id','0'*64)]:
            b=copy.deepcopy(p);b['chunks'][0][key]=value
            with self.assertRaises(Exception):self.decode(b,t)
        b=copy.deepcopy(p);b['chunks'].pop()
        with self.assertRaises(Exception):self.decode(b,t)
        self.assertEqual(self.decode(b,t,cache),self.state)
        b=copy.deepcopy(p);b['chunks'].append(b['chunks'][0])
        with self.assertRaises(ValueError):self.decode(b,t)
        b=copy.deepcopy(p);b['chunks'].reverse() # transfer order irrelevant; manifest order authoritative
        self.assertEqual(self.decode(b,t),self.state)
        b=copy.deepcopy(p);b['manifest']['aad']['version']=1
        with self.assertRaises(Exception):self.decode(b,t)
        b=copy.deepcopy(p);b['manifest']['aad']['parent']='a'*64
        with self.assertRaises(Exception):self.decode(b,t)
        self.assertEqual(self.decode(p,t,cache),self.state)
        # Missing chunks and corrupt cache don't modify caller cache on failure.
        corrupt=copy.deepcopy(cache);k=next(iter(corrupt));corrupt[k]['nonce']='0'*24;snapshot=copy.deepcopy(corrupt)
        empty={'domain':p['domain'],'manifest':p['manifest'],'chunks':[]}
        with self.assertRaises(Exception):self.decode(empty,t,corrupt)
        self.assertEqual(corrupt,snapshot)
        for known in (['f'*64,'0'*64],['0'*64,'0'*64],['x'],['0'*64]*(cc.MAX_CHUNKS+1)):
            with self.assertRaises(ValueError):self.get(t,known=known)
    def test_authenticated_manifest_order_and_payload_digest(self):
        t=self.ticket();b=self.get(t);p=b['manifest'];aad=p['aad']
        m,keys=cc.manifest(MASTER,p,t['root'],'agent',self.scope,0,None)
        self.assertGreater(len(m['chunks']),2)
        for altered in (dict(m,chunks=[m['chunks'][1],m['chunks'][0],*m['chunks'][2:]]),
                        dict(m,payload_mac='0'*64),
                        dict(m,total_bytes=m['total_bytes']-1),
                        dict(m,chunks=[dict(m['chunks'][0],length=1),*m['chunks'][1:]])):
            nonce=os.urandom(12);q={'aad':aad,'nonce':nonce.hex(),
                'ciphertext':cc.b64(AESGCM(keys[2]).encrypt(nonce,canonical(altered),canonical(aad)))}
            bad=dict(b,manifest=q)
            with self.assertRaises(Exception):cc.restore_bundle(MASTER,bad,digest(q),'agent',self.scope,0,None)
    def test_two_independently_signed_worker_handoff_and_competing_writes(self):
        # Child worker receives only its own ephemeral signing key and scoped
        # request data, never the checkpoint master.
        worker_script="""import json,sys,pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from active_state import signable
from compact_checkpoint import transfer_message
d=json.load(open(sys.argv[1]));k=Ed25519PrivateKey.from_private_bytes(pathlib.Path(sys.argv[2]).read_bytes())
print(json.dumps({'transfer':k.sign(transfer_message(d['ticket'],[])).hex(),
                  'transition':k.sign(signable(d['ticket'],d['state'],1,d['evidence'])).hex()}))
"""
        def worker(who,t,state,index):
            folder=pathlib.Path(self.tmp.name);spec=folder/f'spec-{index}.json';key=folder/f'worker-{index}.key'
            spec.write_bytes(canonical({'ticket':t,'state':state,'evidence':EVIDENCE}))
            with os.fdopen(os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as out:
                out.write(who.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
            return json.loads(subprocess.check_output([sys.executable,'-c',worker_script,str(spec),str(key)],text=True))
        a=self.ticket();state_a=high_entropy(seed=111);sg=worker(self.a,a,state_a,1)
        self.assertEqual(self.decode(self.k.checkpoint_bundle(a,[],sg['transfer']),a),self.state)
        self.k.handoff('agent',public(self.b),1,60000);self.epoch=2
        with self.assertRaises(ValueError):self.k.transition(a,state_a,1,EVIDENCE,sg['transition'])
        b=self.ticket(self.b);state_b=high_entropy(seed=222);state_c=high_entropy(seed=333)
        s1=worker(self.b,b,state_b,2);s2=worker(self.b,b,state_c,3)
        self.assertEqual(self.decode(self.k.checkpoint_bundle(b,[],s1['transfer']),b),self.state)
        initial=self.count()
        controller="""import json,sys
from active_state import ActiveState
d=json.load(open(sys.argv[1]));k=ActiveState(d['db'],bytes.fromhex(d['master']),clock=lambda:2000)
try:print(json.dumps(k.transition(d['ticket'],d['state'],1,d['evidence'],d['signature'])))
except Exception:print(json.dumps({'denied':True}))
finally:k.close()
"""
        processes=[]
        for i,(state,sign) in enumerate(((state_b,s1),(state_c,s2))):
            spec=pathlib.Path(self.tmp.name)/f'controller-{i}.json'
            spec.write_bytes(canonical({'db':str(self.path),'master':MASTER.hex(),'ticket':b,'state':state,'evidence':EVIDENCE,'signature':sign['transition']}))
            processes.append(subprocess.Popen([sys.executable,'-c',controller,str(spec)],stdout=subprocess.PIPE,text=True))
        results=[json.loads(p.communicate(timeout=10)[0]) for p in processes]
        self.assertEqual(sum('receipt' in r for r in results),1);self.assertEqual(sum(r.get('denied',False) for r in results),1)
        winning=state_b if 'receipt' in results[0] else state_c
        self.assertEqual(self.k.restore_at('agent',1),winning);self.assertEqual(self.count(),initial*2)
        self.assertEqual(self.k.verify('agent')['state'],winning)
    def test_db_missing_corruption_and_nonce_collision_fence(self):
        row=self.k.db.execute("SELECT id,nonce,ciphertext FROM compact_checkpoint_chunks WHERE scope=? LIMIT 1",(self.scope,)).fetchone()
        original=bytes(row[2]);self.k.db.execute("UPDATE compact_checkpoint_chunks SET ciphertext=? WHERE scope=? AND id=?",(b'bad',self.scope,row[0]))
        with self.assertRaises(Exception):self.k.restore_at('agent',0)
        with self.assertRaises(Exception):self.get(self.ticket())
        self.k.db.execute("UPDATE compact_checkpoint_chunks SET ciphertext=? WHERE scope=? AND id=?",(original,self.scope,row[0]))
        with self.k.tx():
            with patch('compact_checkpoint.secrets.token_hex',return_value=row[1]):
                with self.assertRaises(ValueError):cc.fresh_nonce(self.k.db,self.scope)
        self.assertEqual(self.k.restore_at('agent',0),self.state)
        self.k.db.execute("DELETE FROM compact_checkpoint_chunks WHERE scope=? AND id=?",(self.scope,row[0]))
        with self.assertRaises(Exception):self.k.verify('agent')
    def test_opt_in_legacy_packet_exact_and_old_writer_denial(self):
        self.k.create('legacy',self.state);self.k.handoff('legacy',public(self.a),0,55000)
        t=self.ticket(agent='legacy');old=self.k.checkpoint(t);root=t['root']
        self.assertEqual(restore(agent_key(MASTER,'legacy'),old,root,'legacy',0,None),self.state)
        before=self.k.db.execute('SELECT packet FROM checkpoints WHERE root=?',(root,)).fetchone()[0]
        start=self.k.enable_compact('legacy');self.assertEqual(start['first_version'],1)
        self.assertEqual(self.k.enable_compact('legacy'),start)
        path=os.environ.get('MPN_COMPACT_PREV_SOURCE')
        if not path:self.skipTest('exact previous source required')
        spec=pathlib.Path(self.tmp.name)/'old.json';next_state={"blob":"old binary cannot replace new mode"}
        spec.write_bytes(canonical({'db':str(self.path),'master':MASTER.hex(),'ticket':t,'state':next_state,'evidence':EVIDENCE,'signature':sig(self.a,t,next_state)}))
        old_script="""import json,sys
from active_state import ActiveState
d=json.load(open(sys.argv[1]));k=ActiveState(d['db'],bytes.fromhex(d['master']),clock=lambda:2000)
try:k.transition(d['ticket'],d['state'],1,d['evidence'],d['signature']);print('accepted')
except Exception:print('denied')
finally:k.close()
"""
        out=subprocess.check_output([sys.executable,'-c',old_script,str(spec)],cwd=path,
          env={**os.environ,'PYTHONPATH':path,'PYTHONDONTWRITEBYTECODE':'1'},text=True).strip()
        self.assertEqual(out,'denied');self.assertEqual(self.k._head('legacy')['version'],0)
        self.assertEqual(self.k.db.execute('SELECT packet FROM checkpoints WHERE root=?',(root,)).fetchone()[0],before)
        r=self.transition(t,next_state);self.assertFalse(r['replay'])
        self.assertEqual(self.k.restore_at('legacy',0),self.state);self.assertEqual(self.k.restore_at('legacy',1),next_state)
        self.assertEqual(self.k.verify('legacy')['state'],next_state)
        self.assertEqual(self.k.db.execute('SELECT packet FROM checkpoints WHERE root=?',(root,)).fetchone()[0],before)
        current=self.ticket(agent='legacy');state2={"blob":"old writer after v2 activation"}
        spec.write_bytes(canonical({'db':str(self.path),'master':MASTER.hex(),'ticket':current,'state':state2,'evidence':EVIDENCE,'signature':sig(self.a,current,state2)}))
        out=subprocess.check_output([sys.executable,'-c',old_script,str(spec)],cwd=path,
          env={**os.environ,'PYTHONPATH':path,'PYTHONDONTWRITEBYTECODE':'1'},text=True).strip()
        self.assertEqual(out,'denied');self.assertEqual(self.k._head('legacy')['version'],1)
        self.assertEqual(self.k.restore_at('legacy',1),next_state)
        with self.k.tx():
            nonce=self.k.db.execute("SELECT nonce FROM compact_checkpoint_nonces WHERE scope=?",(start['scope'],)).fetchone()[0]
            with patch('compact_checkpoint.secrets.token_hex',return_value=nonce):
                with self.assertRaises(ValueError):cc.fresh_nonce(self.k.db,start['scope'],True)
    def test_real_process_crash_before_and_after_commit(self):
        t=self.ticket();initial=self.count();state=high_entropy(seed=9)
        spec=pathlib.Path(self.tmp.name)/'crash.json';marker=pathlib.Path(self.tmp.name)/'marker'
        spec.write_bytes(canonical({'db':str(self.path),'master':MASTER.hex(),'ticket':t,'state':state,'evidence':EVIDENCE,'signature':sig(self.a,t,state),'marker':str(marker)}))
        script="""import json,sys,pathlib,time
from active_state import ActiveState
d=json.load(open(sys.argv[1]));mode=sys.argv[2];m=pathlib.Path(d['marker'])
class Stop(ActiveState):
 def _append(self,*args):
  result=super()._append(*args)
  if mode=='pre':m.write_text(result);time.sleep(30)
  return result
k=Stop(d['db'],bytes.fromhex(d['master']),clock=lambda:2000)
r=k.transition(d['ticket'],d['state'],1,d['evidence'],d['signature'])
if mode=='post':m.write_text(r['receipt']);time.sleep(30)
"""
        for mode in ('pre','post'):
            if marker.exists():marker.unlink()
            p=subprocess.Popen([sys.executable,'-c',script,str(spec),mode],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
            try:
                until=time.monotonic()+10
                while not marker.exists():
                    self.assertIsNone(p.poll());self.assertLess(time.monotonic(),until);time.sleep(.03)
                if mode=='pre':
                    self.assertEqual(self.k._head('agent')['version'],0);self.assertEqual(self.count(),initial)
                else:self.assertEqual(self.k._head('agent')['version'],1)
                receipt=marker.read_text()
            finally:p.kill();p.wait(5)
            if mode=='pre':
                self.assertEqual(self.k._head('agent')['version'],0);self.assertEqual(self.count(),initial)
                self.assertEqual(self.k.db.execute('SELECT COUNT(*) FROM compact_checkpoint_nonces').fetchone()[0],1)
            else:
                r=self.transition(t,state);self.assertTrue(r['replay']);self.assertEqual(r['receipt'],receipt)
                self.assertEqual(self.k.restore_at('agent',1),state)
                self.assertEqual(self.k.db.execute('SELECT COUNT(*) FROM compact_checkpoint_nonces').fetchone()[0],2)
    def test_expiry_during_encoding_rolls_back_all_storage(self):
        t=self.ticket(ttl=10);before=self.count();old=cc.store
        def delayed(*args):
            p=old(*args);self.clock[0]+=11;return p
        with patch('compact_checkpoint.store',side_effect=delayed):
            with self.assertRaises(ValueError):self.transition(t,high_entropy(seed=77))
        self.assertEqual(self.count(),before);self.assertEqual(self.k._head('agent')['version'],0)
        self.assertEqual(self.k.db.execute('SELECT COUNT(*) FROM compact_checkpoint_nonces').fetchone()[0],1)
    def test_opted_in_head_and_policy_cannot_rollback_or_skip(self):
        t=self.ticket();self.transition(t,high_entropy(seed=33));head=dict(self.k._head('agent'))
        for query,args in (("UPDATE lineage SET version=0 WHERE agent='agent'",()),
                            ("UPDATE lineage SET version=3 WHERE agent='agent'",()),
                            ("UPDATE lineage SET root=? WHERE agent='agent'",('f'*64,)),
                            ("UPDATE lineage SET receipt=? WHERE agent='agent'",('f'*64,)),
                            ("UPDATE compact_checkpoint_policy SET first_version=20 WHERE agent='agent'",()),
                            ("DELETE FROM compact_checkpoint_policy WHERE agent='agent'",())):
            with self.assertRaises(sqlite3.IntegrityError):self.k.db.execute(query,args)
        self.assertEqual(dict(self.k._head('agent')),head)
        self.assertEqual(self.k.verify('agent')['version'],1)
        t=self.ticket();bundle=self.get(t);bundle['manifest']['ciphertext']='A'*(4*cc.MAX_MANIFEST)
        with self.assertRaises(ValueError):self.decode(bundle,t)
    def test_sized_bounds_and_high_entropy_replacement(self):
        t=self.ticket();initial=self.count();state=high_entropy(seed=129)
        self.transition(t,state)
        self.assertEqual(self.count(),initial*2);self.assertEqual(self.k.restore_at('agent',1),state)
        t=self.ticket(limit=32)
        with self.assertRaises(ValueError):self.transition(t,state)
        with self.assertRaises(ValueError):self.k.create('oversize',{'x':'Z'*cc.MAX_STATE},compact_enabled=True)
        self.assertIsNone(cc.policy(self.k.db,'oversize'))
        with patch('compact_checkpoint.mac',return_value='a'*64):
            with self.assertRaises(ValueError):self.k.create('collision',{'x':'A'*cc.CHUNK+'B'*cc.CHUNK},compact_enabled=True)
        self.assertIsNone(cc.policy(self.k.db,'collision'))
        with self.assertRaises(ValueError):self.k.enable_compact('unknown')

if __name__=='__main__':unittest.main()
