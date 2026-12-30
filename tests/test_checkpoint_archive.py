"""Owner-local generated checkpoint archives; no real private data or remote actions."""
import base64,copy,json,os,pathlib,random,sqlite3,subprocess,sys,tempfile,time,unittest
from unittest.mock import patch
from contextlib import contextmanager
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from active_state import ActiveState,canonical,digest,signable
import compact_checkpoint as compact
import checkpoint_archive as archive
import active_resource as resource

MASTER=b'\x6a'*32 # test fixture only
EV={"reason":"fixture","counterfactual":"fixture","recovery":"fixture","telemetry":"fixture"}
def public(key):return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def state(seed):
    return {"payload":base64.b64encode(random.Random(seed).randbytes(16000)).decode(),"fixture":"archive-test"}

class Archive(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name);self.path=self.root/'state.sqlite'
        self.k=ActiveState(self.path,MASTER,clock=lambda:2000)
        self.a,self.b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();self.epoch=1;self.who=self.a
        self.states=[state(1)];self.k.create('agent',self.states[0]);self.k.handoff('agent',public(self.a),0,60000)
        self.advance(state(2));self.policy=self.k.enable_compact('agent')
        self.advance(state(3));self.k.handoff('agent',public(self.b),1,60000);self.epoch=2;self.who=self.b
        self.advance(state(4));self.advance(state(5));self.pin=archive.current_pin(self.k,'agent')
        resource.initialize_namespace(self.k)
        t=resource.delegate(self.k,'agent',public(self.b),2,'a'*64,'b'*64,'fixture-op','receipt',1024,5000)
        resource.revoke(self.k,t)
    def tearDown(self):self.k.close();self.tmp.cleanup()
    def advance(self,s,agent='agent'):
        t=self.k.delegate(agent,public(self.who),self.epoch,'fixture',1,compact.MAX_STATE,60000,'retry_same_ticket')
        r=self.k.transition(t,s,1,EV,self.who.sign(signable(t,s,1,EV)).hex())
        if agent=='agent':self.states.append(s)
        return r
    def export(self,first=0,last=4):
        return archive.export_archive(self.k,'agent',first,last,self.pin)
    def history(self):return self.k.history('agent')
    def authority(self):
        return {name:[tuple(x) for x in self.k.db.execute('SELECT * FROM '+name+' ORDER BY 1')]
                for name in ('lineage','evidence','tickets','compact_checkpoint_policy','compact_checkpoint_revocations','active_resource_meta','active_resource_tickets','active_resource_dispatch')}
    def snapshot_data(self):
        return {name:[tuple(x) for x in self.k.db.execute('SELECT * FROM '+name+' ORDER BY 1,2')]
                for name in ('checkpoints','compact_checkpoint_chunks','compact_checkpoint_nonces')}
    def drop_packet(self,v):
        r=self.history()[v]['record'];self.k.db.execute('DELETE FROM checkpoints WHERE root=?',(r['root'],));return r['root']
    def drop_chunk(self):
        scope=self.policy['scope'];row=self.k.db.execute('SELECT id FROM compact_checkpoint_chunks WHERE scope=? ORDER BY id LIMIT 1',(scope,)).fetchone()
        self.k.db.execute('DELETE FROM compact_checkpoint_chunks WHERE scope=? AND id=?',(scope,row[0]));return row[0]
    def assert_missing_packet(self,root):
        self.assertIsNone(self.k.db.execute('SELECT 1 FROM checkpoints WHERE root=?',(root,)).fetchone())
    def assert_missing_chunk(self,i):
        self.assertIsNone(self.k.db.execute('SELECT 1 FROM compact_checkpoint_chunks WHERE scope=? AND id=?',(self.policy['scope'],i)).fetchone())
    def rec_seal(self,h,p):
        # A fresh salt/key+nonce for authenticated malformed synthetic fixtures.
        hh=archive.envelope_header(h['agent'],h['first'],h['last'],h['snapshot'],os.urandom(32).hex(),os.urandom(12).hex())
        return archive.encode_envelope(MASTER,hh,p)
    def test_mixed_archive_offline_restore_and_atomic_exact_repair(self):
        blob=self.export();self.assertNotIn(b'archive-test',blob);self.assertNotIn(MASTER,blob)
        hist=self.history();whole=self.snapshot_data();authority=self.authority()
        for i,s in enumerate(self.states):
            self.assertEqual(archive.restore_archived_state(MASTER,blob,'agent',self.pin,i,hist[i]['receipt']),s)
        for i in (0,2):self.drop_packet(i)
        chunk=self.drop_chunk()
        p=json.loads(whole['checkpoints'][0][1])
        _,payload=archive.decode_envelope(MASTER,blob);manifest=payload['records'][2]['packet']
        self.k.db.execute('DELETE FROM compact_checkpoint_nonces WHERE scope=? AND nonce=?',(self.policy['scope'],manifest['nonce']))
        with self.assertRaises(ValueError):self.k.verify('agent')
        outcome=archive.repair_archive(self.k,'agent',blob,self.pin)
        self.assertEqual(outcome['restored'],{'packets':2,'chunks':1,'manifest_nonces':1})
        self.assertEqual(self.snapshot_data(),whole);self.assertEqual(self.authority(),authority)
        self.assertEqual(self.k.verify('agent')['state'],self.states[-1])
        for i,s in enumerate(self.states):self.assertEqual(self.k.restore_at('agent',i),s)
        self.assertEqual(archive.repair_archive(self.k,'agent',blob,self.pin)['restored'],{'packets':0,'chunks':0,'manifest_nonces':0})
        self.assertEqual(self.authority(),authority)
    def test_archive_old_snapshot_repairs_ancestor_not_newer_or_stale_pin(self):
        old_pin=self.pin;blob=self.export(1,3)
        self.advance(state(9));self.pin=archive.current_pin(self.k,'agent')
        old=self.drop_packet(2)
        with self.assertRaises(ValueError):archive.repair_archive(self.k,'agent',blob,old_pin)
        self.assert_missing_packet(old)
        response=archive.repair_archive(self.k,'agent',blob,self.pin);self.assertEqual(response['restored']['packets'],1)
        self.assertEqual(response['snapshot'],old_pin);self.assertEqual(response['current'],self.pin)
        self.assertEqual(self.k.verify('agent')['state'],self.states[-1])
    def test_legacy_only_archive_before_activation_still_restorable(self):
        self.k.create('legacy',state(7));self.k.handoff('legacy',public(self.b),0,60000)
        legacy_pin=archive.current_pin(self.k,'legacy');blob=archive.export_archive(self.k,'legacy',0,0,legacy_pin)
        self.k.enable_compact('legacy')
        t=self.k.delegate('legacy',public(self.b),1,'fixture',1,compact.MAX_STATE,60000,'retry_same_ticket')
        s=state(8);self.k.transition(t,s,1,EV,self.b.sign(signable(t,s,1,EV)).hex())
        current=archive.current_pin(self.k,'legacy')
        self.k.db.execute('DELETE FROM checkpoints WHERE root=?',(legacy_pin['root'],))
        self.assertEqual(archive.repair_archive(self.k,'legacy',blob,current)['restored']['packets'],1)
        self.assertEqual(self.k.restore_at('legacy',0),state(7));self.assertEqual(self.k.restore_at('legacy',1),s)
    def test_wrong_key_foreign_scope_header_and_target_pin_refused(self):
        blob=self.export();hist=self.history();outer=json.loads(blob)
        with self.assertRaises(Exception):archive.restore_archived_state(b'x'*32,blob,'agent',self.pin,2,hist[2]['receipt'])
        with self.assertRaises(ValueError):archive.restore_archived_state(MASTER,blob,'agent',self.pin,2,'0'*64)
        with self.assertRaises(ValueError):archive.restore_archived_state(MASTER,blob,'other',self.pin,2,hist[2]['receipt'])
        with self.assertRaises(ValueError):archive.restore_archived_state(MASTER,blob,'agent',dict(self.pin,root='0'*64),2,hist[2]['receipt'])
        for field,value in [('agent','other'),('nonce','0'*24),('ciphertext',base64.b64encode(b'bad').decode())]:
            bad=canonical(dict(outer,**{field:value}))
            with self.assertRaises(Exception):archive.repair_archive(self.k,'agent',bad,self.pin)
        # A second journal can share owner key and agent name, but has distinct
        # random packet roots/scope, and cannot accept the foreign archive.
        other=ActiveState(self.root/'other.sqlite',MASTER,clock=lambda:2000)
        try:
            other.create('agent',self.states[0],compact_enabled=True)
            with self.assertRaises(ValueError):archive.repair_archive(other,'agent',blob,archive.current_pin(other,'agent'))
        finally:other.close()
    def test_partial_conflict_rolls_back_every_insert(self):
        blob=self.export();missing=self.drop_packet(0);i=self.drop_chunk()
        other=self.k.db.execute('SELECT id FROM compact_checkpoint_chunks WHERE scope=? LIMIT 1',(self.policy['scope'],)).fetchone()[0]
        self.k.db.execute('UPDATE compact_checkpoint_chunks SET ciphertext=? WHERE scope=? AND id=?',(b'bad',self.policy['scope'],other))
        before=self.snapshot_data();authority=self.authority()
        with self.assertRaises(ValueError):archive.repair_archive(self.k,'agent',blob,self.pin)
        self.assertEqual(self.snapshot_data(),before);self.assertEqual(self.authority(),authority)
        self.assert_missing_packet(missing);self.assert_missing_chunk(i)
    def test_authentic_malformed_archive_denied_without_mutation(self):
        blob=self.export();header,payload=archive.decode_envelope(MASTER,blob)
        root=self.drop_packet(0);before=self.snapshot_data()
        variants=[]
        bad=copy.deepcopy(payload);bad['records'][1]['record']['ticks']=99;variants.append(bad)
        bad=copy.deepcopy(payload);bad['chunks'].pop();variants.append(bad)
        bad=copy.deepcopy(payload);bad['chunks'].append(bad['chunks'][0]);variants.append(bad)
        bad=copy.deepcopy(payload);bad['chunks'][0]['ciphertext']=base64.b64encode(b'\x00'*(bad['chunks'][0]['length']+16)).decode();variants.append(bad)
        bad=copy.deepcopy(payload);bad['policy']['scope']='0'*64;variants.append(bad)
        bad=copy.deepcopy(payload);bad['records'].reverse();variants.append(bad)
        for p in variants:
            bad=self.rec_seal(header,p)
            with self.assertRaises(Exception):archive.repair_archive(self.k,'agent',bad,self.pin)
            self.assertEqual(self.snapshot_data(),before);self.assert_missing_packet(root)
            with self.assertRaises(Exception):archive.restore_archived_state(MASTER,bad,'agent',self.pin,0,self.history()[0]['receipt'])
    def test_missing_evidence_cannot_be_reissued_from_archive(self):
        blob=self.export();old=self.drop_packet(0);self.k.db.execute("DELETE FROM evidence WHERE agent='agent' AND version=0")
        before=self.snapshot_data()
        with self.assertRaises(ValueError):archive.repair_archive(self.k,'agent',blob,self.pin)
        self.assert_missing_packet(old);self.assertEqual(self.snapshot_data(),before)
        self.assertIsNone(self.k.db.execute("SELECT 1 FROM evidence WHERE agent='agent' AND version=0").fetchone())
    def test_no_clobber_private_file_and_size_limits(self):
        blob=self.export();p=self.root/'archive.mpn';archive.save_new_archive(p,blob)
        self.assertEqual(p.stat().st_mode&0o777,0o600);self.assertEqual(archive.load_archive(p),blob)
        with self.assertRaises(FileExistsError):archive.save_new_archive(p,blob)
        self.assertEqual(p.read_bytes(),blob)
        symlink=self.root/'link';symlink.symlink_to(p)
        with self.assertRaises(OSError):archive.load_archive(symlink)
        fifo=self.root/'fifo';os.mkfifo(fifo,0o600)
        with self.assertRaises(ValueError):archive.load_archive(fifo)
        p.chmod(0o644)
        with self.assertRaises(ValueError):archive.load_archive(p)
        with self.assertRaises(ValueError):archive.export_archive(self.k,'agent',0,archive.MAX_VERSIONS,self.pin)
        with patch('checkpoint_archive.MAX_FILE',2):
            with self.assertRaises(ValueError):archive.parse_envelope(blob)
    def test_two_real_repair_processes_one_insert_and_one_replay(self):
        blob=self.export();p=self.root/'archive.mpn';archive.save_new_archive(p,blob)
        root=self.drop_packet(0);i=self.drop_chunk();authority=self.authority()
        spec=self.root/'race.json';spec.write_bytes(canonical({'db':str(self.path),'archive':str(p),'master':MASTER.hex(),'pin':self.pin}))
        script="""import json,sys
from active_state import ActiveState
from checkpoint_archive import repair_archive,load_archive
d=json.load(open(sys.argv[1]));k=ActiveState(d['db'],bytes.fromhex(d['master']),clock=lambda:2000)
try:print(json.dumps(repair_archive(k,'agent',load_archive(d['archive']),d['pin'])))
finally:k.close()
"""
        workers=[subprocess.Popen([sys.executable,'-c',script,str(spec)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
                   env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}) for _ in range(2)]
        results=[]
        for proc in workers:
            out,err=proc.communicate(timeout=10);self.assertEqual(proc.returncode,0,err);results.append(json.loads(out))
        self.assertEqual(sorted(x['restored']['packets'] for x in results),[0,1])
        self.assertEqual(sorted(x['restored']['chunks'] for x in results),[0,1])
        self.assertEqual(self.authority(),authority)
        self.assertEqual(self.k.verify('agent')['state'],self.states[-1])
    def test_distinct_archive_envelopes_and_manifest_nonce_conflict(self):
        a=self.export();b=self.export();aa,bb=json.loads(a),json.loads(b)
        self.assertNotEqual(aa['salt'],bb['salt']);self.assertNotEqual(aa['ciphertext'],bb['ciphertext'])
        header,payload=archive.decode_envelope(MASTER,a);p=payload['records'][2]['packet']
        duplicate=copy.deepcopy(p);duplicate['aad']['version']=999
        self.k.db.execute('INSERT INTO checkpoints VALUES(?,?)',(digest(duplicate),canonical(duplicate)))
        missing=self.drop_packet(0);before=self.snapshot_data()
        with self.assertRaises(ValueError):archive.repair_archive(self.k,'agent',a,self.pin)
        self.assertEqual(self.snapshot_data(),before);self.assert_missing_packet(missing)
    def test_actual_process_kill_before_and_after_repair_commit(self):
        blob=self.export();p=self.root/'archive.mpn';archive.save_new_archive(p,blob)
        missing=self.drop_packet(0);ident=self.drop_chunk();authority=self.authority()
        marker=self.root/'marker';spec=self.root/'spec.json'
        spec.write_bytes(canonical({'db':str(self.path),'archive':str(p),'key':MASTER.hex(),'pin':self.pin,'marker':str(marker)}))
        source="""import json,sys,pathlib,time
from contextlib import contextmanager
from active_state import ActiveState
from checkpoint_archive import repair_archive,load_archive
d=json.load(open(sys.argv[1]));mode=sys.argv[2];m=pathlib.Path(d['marker'])
class Stop(ActiveState):
 @contextmanager
 def tx(self):
  with super().tx():
   yield
   if mode=='pre':m.write_text('before-commit');time.sleep(30)
k=Stop(d['db'],bytes.fromhex(d['key']),clock=lambda:2000)
result=repair_archive(k,'agent',load_archive(d['archive']),d['pin'])
if mode=='post':m.write_text(json.dumps(result));time.sleep(30)
"""
        for mode in ('pre','post'):
            marker.unlink(missing_ok=True)
            proc=subprocess.Popen([sys.executable,'-c',source,str(spec),mode],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
            try:
                until=time.monotonic()+10
                while not marker.exists():
                    self.assertIsNone(proc.poll());self.assertLess(time.monotonic(),until);time.sleep(.02)
                if mode=='pre':
                    self.assert_missing_packet(missing);self.assert_missing_chunk(ident)
                else:
                    self.assertEqual(json.loads(marker.read_text())['restored']['packets'],1)
                    self.assertIsNotNone(self.k.db.execute('SELECT 1 FROM checkpoints WHERE root=?',(missing,)).fetchone())
            finally:proc.kill();proc.wait(5)
            if mode=='pre':self.assert_missing_packet(missing);self.assert_missing_chunk(ident)
            else:self.assertEqual(archive.repair_archive(self.k,'agent',blob,self.pin)['restored'],{'packets':0,'chunks':0,'manifest_nonces':0})
            self.assertEqual(self.authority(),authority)
        self.assertEqual(self.k.verify('agent')['state'],self.states[-1])

if __name__=='__main__':unittest.main()
