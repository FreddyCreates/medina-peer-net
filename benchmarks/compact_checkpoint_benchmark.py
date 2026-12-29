"""Local reproducible whole-v1 vs opt-in compact-v2 benchmark; no network or private data."""
import argparse,base64,hashlib,importlib.util,json,math,pathlib,random,statistics,tempfile,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from active_state import ActiveState,agent_key,canonical,restore,signable
import compact_checkpoint as cc

MASTER=b'\x89'*32 # fixture only
EVIDENCE=dict(reason='synthetic benchmark',counterfactual='fixture',recovery='fixture',telemetry='fixture')
def states(workload,count,raw_bytes):
    rng=random.Random(90210)
    text=base64.b64encode(rng.randbytes(raw_bytes)).decode()
    result=[{'blob':text}]
    for i in range(1,count):
        if workload=='replace':text=base64.b64encode(rng.randbytes(raw_bytes)).decode()
        elif workload=='insert_shift':text='X'+text[:-1]
        else:
            at=(i*16013)%len(text);text=text[:at]+('A' if text[at]!='A' else 'B')+text[at+1:]
        result.append({'blob':text})
    return result

def summary(times):
    ordered=sorted(times)
    return {'p50_ms':round(statistics.median(ordered),3),'p95_ms':round(ordered[math.ceil(.95*len(ordered))-1],3)}

def clocked(call):
    start=time.perf_counter_ns();result=call();return result,(time.perf_counter_ns()-start)/1e6

def old_historical(k,old,agent,version):
    # Exact previous source stored whole packets, but had no random-access
    # historical API. Match the new owner-local read's evidence/signature
    # checks here, using the actual old packet/reader and database.
    with k.tx():
        h=k._head(agent);item=k.db.execute("SELECT receipt,record FROM evidence WHERE agent=? AND version=?",(agent,version)).fetchone()
        r=json.loads(item["record"])
        assert version<=h["version"] and (r["agent"],r["version"],old.digest(r))==(agent,version,item["receipt"])
        if version:
            prior=k.db.execute("SELECT receipt,record FROM evidence WHERE agent=? AND version=?",(agent,version-1)).fetchone()
            pr=json.loads(prior["record"])
            assert (pr["agent"],pr["version"],old.digest(pr),pr["root"],prior["receipt"])==(agent,version-1,prior["receipt"],r["parent"],r["previous_receipt"])
        else:assert r["parent"] is None and r["previous_receipt"] is None
        if version==h["version"]:assert (r["root"],item["receipt"])==(h["root"],h["receipt"])
        p=json.loads(k.db.execute("SELECT packet FROM checkpoints WHERE root=?",(r["root"],)).fetchone()[0])
        state=old.restore(old.agent_key(MASTER,agent),p,r["root"],agent,version,r["parent"])
        if version:
            t=r["ticket"];signed=old.signable(t,state,r["ticks"],r["evidence"])
            assert (t["agent"],t["version"],t["root"],t["prior_receipt"])==(agent,version-1,r["parent"],r["previous_receipt"])
            assert old.digest(state)==r["state_digest"] and hashlib.sha256(signed).hexdigest()==r["request_hash"]
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(t["host"])).verify(bytes.fromhex(r["worker_signature"]),signed)
        return state

def run_lane(data,enabled,old=None):
    with tempfile.TemporaryDirectory() as folder:
        path=pathlib.Path(folder)/'fixture.sqlite';k=(old.ActiveState if old else ActiveState)(path,MASTER,clock=lambda:2000)
        key=Ed25519PrivateKey.generate();host=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        writes=[];restores=[];decodes=[];wire=[];requests=[];cache={};known=[];wire_chunks=[]
        _,ms=clocked(lambda:k.create('bench',data[0]) if old else k.create('bench',data[0],compact_enabled=enabled));writes.append(ms)
        k.handoff('bench',host,0,60000)
        scope=cc.policy(k.db,'bench')[0] if enabled else None
        for i,state in enumerate(data):
            t=k.delegate('bench',host,1,'fixture',1,cc.MAX_STATE,60000,'retry_same_ticket')
            got,ms=clocked(lambda:old_historical(k,old,'bench',i) if old else k.restore_at('bench',i));restores.append(ms)
            assert got==state
            if enabled:
                sign=key.sign(cc.transfer_message(t,known)).hex()
                requests.append(len(canonical({'ticket':t,'known':known,'signature':sign})))
                bundle=k.checkpoint_bundle(t,known,sign)
                wire.append(len(canonical(bundle)));wire_chunks.append(len(bundle['chunks']))
                p=bundle['manifest']
                got,ms=clocked(lambda:cc.restore_bundle(MASTER,bundle,t['root'],'bench',scope,i,p['aad']['parent'],cache))
                m,_=cc.manifest(MASTER,p,t['root'],'bench',scope,i,p['aad']['parent'])
                known=sorted({x['id'] for x in m['chunks']})
                cache={key_id:cache[key_id] for key_id in [(scope,x) for x in known]}
            else:
                requests.append(len(canonical({'ticket':t})))
                p=k.checkpoint(t);wire.append(len(canonical(p)))
                got,ms=clocked(lambda:old.restore(old.agent_key(MASTER,'bench'),p,t['root'],'bench',i,p['aad']['parent']) if old else restore(agent_key(MASTER,'bench'),p,t['root'],'bench',i,p['aad']['parent']))
            assert got==state;decodes.append(ms)
            if i+1<len(data):
                next_state=data[i+1];sig=key.sign(signable(t,next_state,1,EVIDENCE)).hex()
                _,ms=clocked(lambda:k.transition(t,next_state,1,EVIDENCE,sig));writes.append(ms)
        assert k.verify('bench')['state']==data[-1]
        packets=k.db.execute('SELECT COALESCE(SUM(length(root)+length(packet)),0) FROM checkpoints').fetchone()[0]
        chunks=(0,0) if old else k.db.execute('SELECT COUNT(*),COALESCE(SUM(length(scope)+length(id)+length(nonce)+length(ciphertext)+8),0) FROM compact_checkpoint_chunks').fetchone()
        nonces=0 if old else k.db.execute('SELECT COALESCE(SUM(length(scope)+length(nonce)),0) FROM compact_checkpoint_nonces').fetchone()[0]
        k.db.execute('PRAGMA wal_checkpoint(TRUNCATE)');k.close()
        return {'checkpoint_payload_bytes':packets+chunks[1]+nonces,'sqlite_file_bytes':path.stat().st_size,
          'chunks_stored':chunks[0],'response_cold_bytes':wire[0],'response_warm_bytes':sum(wire[1:]),
          'response_total_bytes':sum(wire),'request_total_bytes':sum(requests),
          'warm_median_response_bytes':int(statistics.median(wire[1:])),
          'warm_median_chunks_transferred':int(statistics.median(wire_chunks[1:])) if wire_chunks else None,
          'write':summary(writes),'historical_restore':summary(restores),'bundle_decode':summary(decodes)}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--versions',type=int,default=16);ap.add_argument('--raw-bytes',type=int,default=393216)
    ap.add_argument('--legacy-checkout',type=pathlib.Path,help='optional exact prior source for whole-v1 benchmark')
    args=ap.parse_args()
    if not 2<=args.versions<=64 or not 1024<=args.raw_bytes<=750000:ap.error('bounded local fixture only')
    old=None;legacy_blob=None
    if args.legacy_checkout:
        source=args.legacy_checkout/'active_state.py';raw=source.read_bytes()
        legacy_blob=hashlib.sha1(('blob '+str(len(raw))+'\0').encode()+raw).hexdigest()
        spec=importlib.util.spec_from_file_location('exact_prior_active_state',source)
        old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    output={'fixture':'deterministic generated random bytes / base64 JSON, no network','versions':args.versions,
            'legacy_source_blob':legacy_blob,'workloads':{}}
    for kind in ('sparse','replace','insert_shift'):
        data=states(kind,args.versions,args.raw_bytes)
        output['canonical_bytes_per_state']=len(canonical(data[0]))
        v1=run_lane(data,False,old);v2=run_lane(data,True)
        output['workloads'][kind]={'v1':v1,'compact':v2,
          'payload_reduction_percent':round(100*(1-v2['checkpoint_payload_bytes']/v1['checkpoint_payload_bytes']),2),
          'response_reduction_percent':round(100*(1-v2['response_total_bytes']/v1['response_total_bytes']),2),
          'roundtrip_serialized_reduction_percent':round(100*(1-(v2['response_total_bytes']+v2['request_total_bytes'])/(v1['response_total_bytes']+v1['request_total_bytes'])),2)}
    print(json.dumps(output,indent=2))
if __name__=='__main__':main()
