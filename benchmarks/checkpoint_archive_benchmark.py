"""Measure actual encrypted cold-archive files and local repair; generated data only."""
import argparse,base64,json,math,pathlib,random,statistics,tempfile,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from active_state import ActiveState,canonical,signable
import compact_checkpoint as compact
import checkpoint_archive as archive

MASTER=b'\x53'*32 # synthetic benchmark fixture only
EV={"reason":"archive fixture","counterfactual":"fixture","recovery":"fixture","telemetry":"fixture"}
def fixtures(kind,n,raw_bytes):
    rng=random.Random(7712);text=base64.b64encode(rng.randbytes(raw_bytes)).decode()
    data=[{"payload":text}]
    for i in range(1,n):
        if kind=="replace":text=base64.b64encode(rng.randbytes(raw_bytes)).decode()
        else:
            pos=i*7919%len(text);text=text[:pos]+('A' if text[pos]!='A' else 'B')+text[pos+1:]
        data.append({"payload":text})
    return data

def clocked(fn):
    start=time.perf_counter_ns();out=fn();return out,(time.perf_counter_ns()-start)/1e6

def summary(values):
    ordered=sorted(values)
    return {"p50_ms":round(statistics.median(ordered),3),"p95_ms":round(ordered[math.ceil(.95*len(ordered))-1],3)}

def lane(data,enabled,samples):
    with tempfile.TemporaryDirectory() as folder:
        root=pathlib.Path(folder);k=ActiveState(root/'fixture.sqlite',MASTER,clock=lambda:2000)
        signer=Ed25519PrivateKey.generate();public=signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        k.create('fixture',data[0],compact_enabled=enabled);k.handoff('fixture',public,0,60000)
        for s in data[1:]:
            t=k.delegate('fixture',public,1,'fixture',1,compact.MAX_STATE,60000,'retry_same_ticket')
            k.transition(t,s,1,EV,signer.sign(signable(t,s,1,EV)).hex())
        assert k.verify('fixture')['state']==data[-1]
        pin=archive.current_pin(k,'fixture');last=len(data)-1;mid=last//2;history=k.history('fixture')
        export_times=[];read_times=[];repair_times=[];lengths=[]
        for _ in range(samples):
            blob,ms=clocked(lambda:archive.export_archive(k,'fixture',0,last,pin));export_times.append(ms);lengths.append(len(blob))
        assert len(set(lengths))==1
        file=root/'cold.mpn';_,save_ms=clocked(lambda:archive.save_new_archive(file,blob))
        loaded,load_ms=clocked(lambda:archive.load_archive(file));assert loaded==blob and file.stat().st_size==lengths[-1]
        header,payload=archive.decode_envelope(MASTER,loaded);chunk_count=len(payload['chunks'])
        target=history[mid]['record']['root'];nonce=None;scope=None;ident=None
        if enabled:
            policy=compact.policy(k.db,'fixture');scope=policy[0]
            p=payload['records'][mid]['packet'];nonce=p['nonce']
            m,_=compact.manifest(MASTER,p,target,'fixture',scope,mid,history[mid]['record']['parent'])
            ident=m['chunks'][0]['id']
        for _ in range(samples):
            recovered,ms=clocked(lambda:archive.restore_archived_state(MASTER,loaded,'fixture',pin,mid,history[mid]['receipt']))
            read_times.append(ms);assert recovered==data[mid]
            # Controlled local omission for measurement; archive production code
            # never deletes anything. Compact lane additionally repairs a chunk
            # and manifest nonce entry, so repair workloads differ explicitly.
            with k.tx():
                k.db.execute('DELETE FROM checkpoints WHERE root=?',(target,))
                if enabled:
                    k.db.execute('DELETE FROM compact_checkpoint_chunks WHERE scope=? AND id=?',(scope,ident))
                    k.db.execute('DELETE FROM compact_checkpoint_nonces WHERE scope=? AND nonce=?',(scope,nonce))
            result,ms=clocked(lambda:archive.repair_archive(k,'fixture',loaded,pin));repair_times.append(ms)
            assert result['restored']=={"packets":1,"chunks":1 if enabled else 0,"manifest_nonces":1 if enabled else 0}
            assert k.restore_at('fixture',mid)==data[mid]
        assert archive.current_pin(k,'fixture')==pin and k.verify('fixture')['state']==data[-1]
        k.close()
        return {"encrypted_file_bytes":file.stat().st_size,"archived_chunk_count":chunk_count,
          "export":summary(export_times),"offline_read_full_archive":summary(read_times),"repair":summary(repair_times),
          "save_fsync_ms":round(save_ms,3),"load_parse_ms":round(load_ms,3),
          "repair_items":{"packets":1,"chunks":1 if enabled else 0,"manifest_nonces":1 if enabled else 0}}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--versions',type=int,default=16);ap.add_argument('--raw-bytes',type=int,default=196608);ap.add_argument('--samples',type=int,default=5)
    a=ap.parse_args()
    if not 2<=a.versions<=archive.MAX_VERSIONS or not 1024<=a.raw_bytes<=196608 or not 2<=a.samples<=10:ap.error('bounded synthetic benchmark only')
    out={"fixture":"generated base64 JSON; local file and SQLite only","versions":a.versions,"samples":a.samples,"workloads":{}}
    for kind in ('sparse','replace'):
        data=fixtures(kind,a.versions,a.raw_bytes);out['state_canonical_bytes']=len(canonical(data[0]))
        v1=lane(data,False,a.samples);v2=lane(data,True,a.samples)
        out['workloads'][kind]={"whole":v1,"compact":v2,"encrypted_file_reduction_percent":round(100*(1-v2['encrypted_file_bytes']/v1['encrypted_file_bytes']),2)}
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
