"""Real Qwen checkpoint certification: data transfer, signed deployment, native inference quorum.
Generates ephemeral validator/authority keys and preserves public block/validation evidence only."""
import argparse,json,pathlib,socket,subprocess,sys,tempfile,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agents import sign
from chain import initialize,hash_obj,engine,public,verify_votes
from node import network_tick,replicate,rpc
from runtime import sha
from weight_store import hydrate
from tokenizers import Tokenizer

def main():
    p=argparse.ArgumentParser();p.add_argument('weights',type=pathlib.Path);p.add_argument('tokenizer',type=pathlib.Path);p.add_argument('manifest',type=pathlib.Path);p.add_argument('--work-dir',type=pathlib.Path,default=pathlib.Path('.'))
    a=p.parse_args();m=json.loads(a.manifest.read_text());tok=Tokenizer.from_file(str(a.tokenizer))
    if sha(a.tokenizer)!=m['source_sha256']['tokenizer.json']:raise ValueError('Tokenizer digest mismatch')
    prompt='2+2=';ids=tok.encode(prompt,add_special_tokens=False).ids
    receipt={'model_sha256':m['sha256'],'model_bytes':m['bytes'],'model':m['config'],'engine':engine(),'prompt':prompt,'prompt_ids':ids,'network':'LOCAL_PRIVATE_LOOPBACK','checkpoint':'Qwen/Qwen3-4B-Instruct-2507','revision':'cdbee75f17c01a7cc42f958dc650907174af0554'}
    if sha(a.weights)!=m['sha256']:raise ValueError('Checkpoint digest mismatch')
    with tempfile.TemporaryDirectory(prefix='vq-cert-',dir=a.work_dir) as d:
        r=pathlib.Path(d);chain=r/'chain';operator=Ed25519PrivateKey.generate()
        mission={'prompt':ids,'rounds':1,'max_new':1,'context':32,'stop':[],'memory_tokens':2}
        genesis=initialize(chain,a.weights,mission,public(operator));g=json.loads((chain/'genesis.json').read_text());procs=[];peers=[];blocks=[]
        print(json.dumps({'stage':'genesis','id':genesis,'chunks':len(g['model_data']['chunks'])}),file=sys.stderr,flush=True)
        def spawn(i,model):
            with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
            peers.append(f'http://127.0.0.1:{port}')
            proc=subprocess.Popen([sys.executable,str(pathlib.Path(__file__).parent/'node.py'),'serve',str(r/f'node{i}'),str(model.resolve()),'--port',str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE);procs.append(proc)
            return proc
        def ready(p):
            line=p.stdout.readline()
            if not line:raise RuntimeError(p.stderr.read().decode())
        try:
            for i in range(4):replicate(chain,i,r/f'node{i}')
            t=time.monotonic()
            for i in range(3):spawn(i,a.weights)
            ready(procs[0])
            # Actual 2.5 GB checkpoint reconstructed from validator 0, not shared path.
            transfer=hydrate(r/'peer-model.vq',g['model_data'],genesis,[peers[0]])
            transfer['seconds']=time.monotonic()-t
            print(json.dumps({'stage':'peer model recovered','receipt':transfer}),file=sys.stderr,flush=True)
            spawn(3,r/'peer-model.vq')
            for proc in procs[1:]:ready(proc)
            # Deploy a new real persistent agent. Pause bootstrap mission; run newly deployed agent.
            for command in [sign(operator,genesis,1,'deploy','sovereign-agent',mission),sign(operator,genesis,2,'pause','genesis')]:
                block=network_tick(g,peers,command);verify_votes(g,block);blocks.append(block)
            print(json.dumps({'stage':'agent deployed by quorum','blocks':len(blocks)}),file=sys.stderr,flush=True)
            t=time.monotonic();b=network_tick(g,peers);verify_votes(g,b);blocks.append(b)
            states=[rpc(peer,'/head') for peer in peers];prediction=b['header']['event']['token'];decoded=tok.decode([prediction])
            assert b['header']['event']['agent']=='sovereign-agent' and len(b['votes'])==4 and prediction==19 and decoded=='4'
            assert len({s['head'] for s in states})==1 and all(s['height']==3 and s['state']['agents']['sovereign-agent']['finished'] for s in states)
            receipt['native']={'token':prediction,'decoded':decoded,'independent_validator_votes':len(b['votes']),'seconds':time.monotonic()-t}
            receipt['chain']={'genesis_id':genesis,'genesis':g,'blocks':blocks,'heads':states,'peer_transfer':transfer}
            print(json.dumps(receipt,indent=2))
        finally:
            for proc in procs:
                proc.terminate()
                try:proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.communicate()
if __name__=='__main__':main()
