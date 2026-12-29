import copy
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from active_state import ActiveState, agent_key, canonical, digest, restore, signable

EVIDENCE={"reason":"increment local fixture","counterfactual":"unchanged",
          "recovery":"resume committed checkpoint","telemetry":"one deterministic tick"}
WORKER=r"""
import json,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from active_state import restore, signable
k=Ed25519PrivateKey.generate()
pub=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
print(pub,flush=True)
for line in sys.stdin:
 q=json.loads(line);t=q["ticket"];p=q["packet"]
 state=restore(bytes.fromhex(q["scoped_key"]),p,t["root"],t["agent"],t["version"],p["aad"]["parent"])
 state["count"]+=q.get("delta",1)
 sig=k.sign(signable(t,state,1,q["evidence"])).hex()
 print(json.dumps({"state":state,"signature":sig}),flush=True)
"""
class Worker:
    def __init__(self):
        self.p=subprocess.Popen([sys.executable,"-u","-c",WORKER],stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
            cwd=str(Path(__file__).resolve().parents[1]))
        self.public=self.p.stdout.readline().strip()
    def respond(self,t,p,key,delta=1):
        self.p.stdin.write(json.dumps(dict(ticket=t,packet=p,scoped_key=key.hex(),
                                           evidence=EVIDENCE,delta=delta))+"\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())
    def close(self):
        if self.p.stdin: self.p.stdin.close()
        self.p.wait(timeout=5)
        self.p.stdout.close();self.p.stderr.close()

class Continuity(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=Path(self.tmp.name)/"active.db"
        self.key=os.urandom(32);self.now=10000
        self.kernel=ActiveState(self.db,self.key,lambda:self.now)
        self.genesis=self.kernel.create("agent-one",{"count":0,"memory":"original"})
        self.wa=Worker();self.wb=Worker()
    def tearDown(self):
        self.wa.close(); self.wb.close()
        self.kernel.close();self.tmp.cleanup()
    def grant(self,worker,epoch,agent="agent-one",ttl=5000,**kw):
        lease=self.kernel.handoff(agent,worker.public,epoch,ttl)
        self.assertEqual(lease["epoch"],epoch+1)
        return lease
    def ticket(self,worker,epoch,agent="agent-one",**kw):
        return self.kernel.delegate(agent,worker.public,epoch,"increment",
            kw.get("ticks",1),kw.get("bytes",200),kw.get("duration",1000),"retry_same_ticket")
    def respond(self,w,t,delta=1):
        return w.respond(t,self.kernel.checkpoint(t),agent_key(self.key,t["agent"]),delta)
    def commit(self,t,result):
        return self.kernel.transition(t,result["state"],1,EVIDENCE,result["signature"])

    def test_two_process_handoff_restart_exact_replay(self):
        self.assertNotEqual(self.wa.p.pid,self.wb.p.pid)
        self.assertNotEqual(self.wa.public,self.wb.public)
        self.grant(self.wa,0)
        old=self.ticket(self.wa,1);r=self.respond(self.wa,old)
        competing=self.ticket(self.wa,1);bad=self.respond(self.wa,competing)
        first=self.commit(old,r)
        self.assertFalse(first["replay"])
        self.grant(self.wb,1)
        self.kernel.close();self.kernel=ActiveState(self.db,self.key,lambda:self.now)
        second=self.ticket(self.wb,2);r2=self.respond(self.wb,second)
        self.assertEqual(r2["state"],{"count":2,"memory":"original"})
        second_receipt=self.commit(second,r2)
        self.assertNotEqual(first["receipt"],second_receipt["receipt"])
        # Simulated lost acknowledgement: exact old signed result returns history only.
        self.assertEqual(self.commit(old,r),dict(receipt=first["receipt"],replay=True))
        with self.assertRaises(ValueError): self.commit(competing,bad)
        with self.assertRaises(ValueError): self.kernel.checkpoint(old)
        with self.assertRaises(ValueError): self.kernel.handoff("agent-one",self.wa.public,1,1000)
        h=self.kernel.history("agent-one")
        self.assertEqual(len(h),3);self.assertEqual(h[0]["receipt"],self.genesis)
        self.assertEqual(h[2]["record"]["previous_receipt"],first["receipt"])
        self.assertEqual(self.kernel.verify("agent-one")["state"],r2["state"])
    def test_wrong_key_foreign_and_tamper(self):
        self.grant(self.wa,0);t=self.ticket(self.wa,1);p=self.kernel.checkpoint(t)
        wrong=agent_key(self.key,"other-agent")
        args=(t["root"],t["agent"],t["version"],p["aad"]["parent"])
        with self.assertRaises(InvalidTag):restore(wrong,p,*args)
        q=copy.deepcopy(p);q["ciphertext"]=("0" if q["ciphertext"][0]!="0" else "1")+q["ciphertext"][1:]
        with self.assertRaises(ValueError):restore(agent_key(self.key,t["agent"]),q,*args)
        with self.assertRaises(InvalidTag):restore(agent_key(self.key,t["agent"]),q,digest(q),*args[1:])
        foreign=copy.deepcopy(t);foreign["host"]=self.wb.public
        with self.assertRaises(ValueError):self.kernel.checkpoint(foreign)
        altered=copy.deepcopy(t);altered["ceiling"]["ticks"]=999
        with self.assertRaises(ValueError):self.kernel.checkpoint(altered)
        r=self.respond(self.wa,t)
        with self.assertRaises(InvalidSignature):
            self.kernel.transition(t,{"count":999},1,EVIDENCE,r["signature"])
        with self.assertRaises(InvalidSignature):
            self.kernel.transition(t,r["state"],1,EVIDENCE,"00"*64)
        self.assertEqual(len(self.kernel.history("agent-one")),1)
    def test_deadline_and_clock_rollback(self):
        self.grant(self.wa,0,ttl=100)
        t=self.ticket(self.wa,1,duration=30);r=self.respond(self.wa,t)
        self.now+=31
        with self.assertRaises(ValueError):self.commit(t,r)
        self.now-=20
        with self.assertRaises(ValueError):self.commit(t,r)
        self.now+=200
        with self.assertRaises(ValueError):self.ticket(self.wa,1)
        self.assertEqual(len(self.kernel.history("agent-one")),1)
    def test_resource_limit_and_evidence(self):
        self.grant(self.wa,0);t=self.ticket(self.wa,1,bytes=12);r=self.respond(self.wa,t)
        with self.assertRaises(ValueError):self.commit(t,r)
        with self.assertRaises(ValueError):self.kernel.transition(t,r["state"],1,{},r["signature"])
        self.assertEqual(len(self.kernel.history("agent-one")),1)
    def test_concurrent_transitions_single_canonical_winner(self):
        self.grant(self.wa,0)
        a=self.ticket(self.wa,1);b=self.ticket(self.wa,1)
        ar=self.respond(self.wa,a);br=self.respond(self.wa,b,delta=2)
        results=[];barrier=threading.Barrier(2)
        def run(t,r):
            k=ActiveState(self.db,self.key,lambda:self.now)
            barrier.wait()
            try: results.append(k.transition(t,r["state"],1,EVIDENCE,r["signature"]))
            except ValueError:results.append("stale")
            finally:k.close()
        ts=[threading.Thread(target=run,args=x) for x in [(a,ar),(b,br)]]
        for th in ts:th.start()
        for th in ts:th.join(10)
        self.assertEqual(len(results),2);self.assertEqual(results.count("stale"),1)
        self.assertEqual(self.kernel.verify("agent-one")["version"],1)
    def test_history_tamper_and_cross_agent_scope(self):
        self.kernel.create("agent-two",{"count":7})
        self.grant(self.wa,0);t=self.ticket(self.wa,1);r=self.respond(self.wa,t)
        self.commit(t,r)
        self.assertEqual(self.kernel.verify("agent-two")["state"],{"count":7})
        record=self.kernel.history("agent-one")[-1]["record"];record["ticks"]=2
        self.kernel.db.execute("UPDATE evidence SET record=? WHERE agent=? AND version=1",
                               (canonical(record),"agent-one"))
        with self.assertRaises(ValueError):self.kernel.verify("agent-one")
        self.assertEqual(self.kernel.verify("agent-two")["version"],0)

if __name__=="__main__":unittest.main()
