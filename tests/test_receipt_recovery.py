"""Controlled loopback checks complement the real finalized SBF lifecycle."""
import hashlib,json,sqlite3,time,unittest
from chain import canonical,hash_obj,public
from compute_gateway import Gateway,active_invocation
from test_compute_gateway import signed
from test_solana_independent_audit import Controlled
import test_active_resource as fixtures

class Recovery(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.Combined();self.f.setup_case();self.rpc=Controlled(self.f)
        self.gw=self.gateway();f=self.f
        self.old=self.rpc.grant('first')
        t=f.ticket(self.old,f.a,'first','execute');f.release.set()
        original=self.gw.use(self.old,signed(f.a,'request',active_invocation(hash_obj(self.old['grant']),'execute','first',t)),ticket=t)
        self.assertEqual(original['state'],'committed')
        f.handoff();self.rpc.slot=101;self.rpc.epoch=2;self.rpc.who=f.b
        self.new=self.rpc.grant('recipient',who=f.b,chain_epoch=2)
        self.t=f.ticket(self.new,f.b,'first','receipt')
        with sqlite3.connect(f.db) as db:h,rec,body=db.execute("SELECT request_hash,receipt,body FROM operations WHERE id='first'").fetchone()
        now=int(time.time());self.a={'domain':'MEDINA/4:receipt-recovery','genesis':hash_obj(f.f.g),'namespace':f.ns,
          'agent':'builder','tenant':'teamA','deployment':f.f.deployment,'route':hash_obj(f.route),'operation':'first',
          'prior_grant':hash_obj(self.old['grant']),'prior_request':h,'prior_receipt':hash_obj(json.loads(rec)),
          'prior_body':hashlib.sha256(body).hexdigest(),'prior_host':public(f.a),'prior_local_epoch':1,'prior_chain_epoch':1,
          'recipient_grant':hash_obj(self.new['grant']),'recipient_host':public(f.b),'recipient_local_epoch':2,
          'recipient_chain_epoch':2,'recipient_ticket':hash_obj(self.t),'nonce':'recovery','issued':now,'expires':now+60}
    def gateway(self):
        f=self.f;return Gateway(f.f.g,f.f.base/'blocks',f.db,[f.route],active_namespace=f.ns,
          solana_config=self.rpc.cfg,observer_tokens={'fixture':f.env['MPN_VLAPTOP_OBSERVER_fixture']})
    def tearDown(self):
        self.rpc.close();self.f.teardown_case()
    def recover(self,a=None):
        a=self.a if a is None else a;f=self.f
        return self.gw.recover(self.new,self.t,signed(f.f.owner,'recovery',a),
          signed(f.b,'request',{'domain':'MEDINA/4:receipt-recovery-request','authorization':hash_obj(a)}))
    def consumed(self):
        with sqlite3.connect(self.f.db) as db:return db.execute('SELECT COUNT(*) FROM solana_receipt_recovery').fetchone()[0]
    def denied(self,a=None):
        with self.assertRaises(ValueError):self.recover(a)
    def test_exact_signed_recovery_revoked_recipient_grant_denies_retry(self):
        result=self.recover();self.assertEqual(result['state'],'recovered');self.assertEqual(self.consumed(),1)
        self.gw=self.gateway();self.assertEqual(self.recover(),result)
        self.gw.revoke(signed(self.f.f.owner,'revoke',{'domain':'MEDINA/1:compute-revoke','genesis':self.a['genesis'],'grant':self.a['recipient_grant']}))
        self.denied();self.assertEqual(self.consumed(),1);self.assertEqual(len(self.f.hits),1)
    def test_current_scope_expiry_during_observation_never_consumes(self):
        a=dict(self.a,expires=int(time.time())+2)
        self.rpc.delay=3;self.denied(a);self.assertEqual(self.consumed(),0);self.assertEqual(len(self.f.hits),1)
    def test_fork_quarantine_and_stale_current_host_block_disclosure(self):
        result=self.recover();self.assertEqual(result['state'],'recovered')
        self.rpc.epoch=3;self.rpc.revoked=True # conflicting state at same finalized context
        self.denied();self.rpc.epoch=2;self.rpc.revoked=False
        self.gw=self.gateway();self.denied();self.assertEqual(self.consumed(),1);self.assertEqual(len(self.f.hits),1)
    def test_missing_terminal_evidence_never_consumes(self):
        with sqlite3.connect(self.f.db) as db:
            db.execute("UPDATE operations SET state='pending' WHERE id='first'")
        self.denied();self.assertEqual(self.consumed(),0);self.assertEqual(len(self.f.hits),1)
    def test_advanced_local_epoch_denies_old_recipient_even_with_valid_chain(self):
        self.f.active.handoff('builder',public(self.f.b),2,60000)
        self.denied();self.assertEqual(self.consumed(),0);self.assertEqual(len(self.f.hits),1)
    def test_new_recipient_cannot_reassign_already_consumed_recovery(self):
        self.assertEqual(self.recover()['state'],'recovered');f=self.f
        f.active.handoff('builder',public(f.a),2,60000);f.epoch=3
        self.rpc.slot=102;self.rpc.epoch=3;self.rpc.who=f.a
        next_grant=self.rpc.grant('next-recipient',who=f.a,chain_epoch=3)
        next_ticket=f.ticket(next_grant,f.a,'first','receipt')
        now=int(time.time())
        a=dict(self.a,recipient_grant=hash_obj(next_grant['grant']),recipient_host=public(f.a),
          recipient_local_epoch=3,recipient_chain_epoch=3,recipient_ticket=hash_obj(next_ticket),
          nonce='recovery-reader-change',issued=now,expires=now+60)
        with self.assertRaises(ValueError):
            self.gw.recover(next_grant,next_ticket,signed(f.f.owner,'recovery',a),
              signed(f.a,'request',{'domain':'MEDINA/4:receipt-recovery-request','authorization':hash_obj(a)}))
        self.assertEqual(self.consumed(),1);self.assertEqual(len(f.hits),1)
    def test_corrupted_recovery_receipt_denies_disclosure(self):
        result=self.recover();self.assertEqual(result['state'],'recovered')
        r=result['recovery_receipt'];r['recipient_host']='f'*64
        with sqlite3.connect(self.f.db) as db:
            db.execute('UPDATE solana_receipt_recovery SET receipt=?',(canonical(r),))
        self.denied();self.assertEqual(self.consumed(),1);self.assertEqual(len(self.f.hits),1)
    def test_tampered_retained_payload_never_consumes(self):
        with sqlite3.connect(self.f.db) as db:db.execute("UPDATE operations SET body=? WHERE id='first'",(b'tampered controlled payload',))
        self.denied();self.assertEqual(self.consumed(),0);self.assertEqual(len(self.f.hits),1)

if __name__=='__main__':unittest.main()
