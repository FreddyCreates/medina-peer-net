"""Persistent private sovereign network host. Validators remain loopback-only."""
import argparse, fcntl, hmac, json, os, pathlib, shutil, signal, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from agents import apply_command
from chain import canonical,durable_write,hash_obj,initialize,public,validate_genesis,verify_votes,block_id
from node import replicate,rpc
from runtime import P,sha
from stream_pack import convert,fetch
from supervisor import connect,step,submit
from software import verify_grant,publish,TYPES

class Host:
    def __init__(self,data,model,expected,port=18081,context=512,tokenizer=None,tokenizer_sha=None,authority=None,manifest=None):
        self.data=pathlib.Path(data).resolve();self.data.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.model=pathlib.Path(model).resolve() if model else None;self.expected=expected;self.context=context;self.manifest=manifest
        self.tokenizer=pathlib.Path(tokenizer).resolve() if tokenizer else None;self.tokenizer_sha=tokenizer_sha
        self.authority=authority;self.network=self.data/'network';self.peers=[f'http://127.0.0.1:{port+i}' for i in range(4)]
        self.ports=list(range(port,port+4));self.procs=[None]*4;self.guard=threading.Lock();self.stop=threading.Event()
        self.snapshot={'phase':'starting','ready':False,'network':'PRIVATE_SINGLE_HOST_DEVNET'};self.g=None;self.worker=None;self.grants=self.data/'grants';self.grants.mkdir(exist_ok=True);self.artifacts=self.data/'artifacts'
        self.lock=(self.data/'host.lock').open('a');fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    def update(self,**values):
        with self.guard:self.snapshot={**self.snapshot,**values}
    def status(self):
        with self.guard:return dict(self.snapshot)
    def bootstrap(self):
        if sha(self.model)!=self.expected:raise ValueError('Model digest mismatch')
        if self.tokenizer and (not self.tokenizer_sha or sha(self.tokenizer)!=self.tokenizer_sha):raise ValueError('Tokenizer digest mismatch')
        if self.network.exists():
            g=json.loads((self.network/'bootstrap'/'genesis.json').read_bytes());validate_genesis(g)
            if g['model']!=self.expected or (self.authority and g['authority']!=self.authority):raise ValueError('Persistent genesis configuration mismatch')
            if json.loads((self.network/'identity.json').read_bytes())!={'tokenizer_sha256':self.tokenizer_sha}:raise ValueError('Persistent tokenizer mismatch')
            self.g=g;return
        staging=self.data/'network.staging'
        if staging.exists():shutil.rmtree(staging)
        staging.mkdir(mode=0o700)
        authority=self.authority
        if not authority:
            key=Ed25519PrivateKey.generate();authority=public(key)
            durable_write(staging/'operator.key',key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        mission={'prompt':[1],'rounds':1,'max_new':1,'context':self.context,'stop':[],'memory_tokens':0}
        initialize(staging/'bootstrap',self.model,mission,authority)
        for i in range(4):replicate(staging/'bootstrap',i,staging/f'node{i}')
        durable_write(staging/'identity.json',canonical({'tokenizer_sha256':self.tokenizer_sha}))
        os.rename(staging,self.network)
        fd=os.open(self.data,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
        self.g=json.loads((self.network/'bootstrap'/'genesis.json').read_bytes());validate_genesis(self.g)
    def start_nodes(self):
        for i,p in enumerate(self.procs):
            if p is not None and p.poll() is None:continue
            if self.stop.is_set():break
            self.procs[i]=subprocess.Popen([sys.executable,str(P/'node.py'),'serve',str(self.network/f'node{i}'),str(self.model),'--port',str(self.ports[i])],stdout=subprocess.DEVNULL,stderr=None)
    def heads(self):
        # Do not trust a naked head: verify the actual finalized block and three distinct replicas.
        heads=[]
        for i,peer in enumerate(self.peers):
            try:
                h=rpc(peer,'/head')
                if h['genesis']!=hash_obj(self.g) or h['validator']!=self.g['validators'][i]:continue
                if h['height']:
                    b=rpc(peer,f"/block/{h['height']}");verify_votes(self.g,b)
                    if block_id(b)!=h['head'] or b['header']['state']!=hash_obj(h['state']):continue
                heads.append(h)
            except Exception:continue
        groups={}
        for h in heads:groups.setdefault((h['height'],h['head']),[]).append(h)
        quorum=max(groups.values(),key=lambda ns:(len(ns),ns[0]['height']),default=[])
        return quorum, len(heads)
    def run(self):
        try:
            if self.model is None:
                self.update(phase='provisioning-model');self.model,self.expected,self.tokenizer,self.tokenizer_sha=provision_model(self.data/'weights',self.manifest)
            if self.stop.is_set():return
            self.update(phase='verifying-model');self.bootstrap();self.start_nodes()
            with connect(self.data/'commands.sqlite',self.g) as db:
                while not self.stop.is_set():
                    try:
                        self.start_nodes();quorum,reachable=self.heads()
                        if len(quorum)<3:
                            self.update(phase='waiting-quorum',ready=False,reachable=reachable)
                            # Let consensus catch up lagging replicas when at least three can respond.
                            if reachable>=3:step(db,self.g,self.peers,self.data/'proposal.json')
                        else:
                            h=quorum[0]
                            self.update(phase='running',ready=bool(h['height']),height=h['height'],head=h['head'],genesis=hash_obj(self.g),model_sha256=self.g['model'],authority=self.g['authority'],tokenizer_sha256=self.tokenizer_sha,vocab=self.g['vocab'],context=self.g['mission']['context'],reachable=reachable,validators=len(quorum),agents={status:sum(a['status']==status for a in h['state']['agents'].values()) for status in ('running','paused','complete','cancelled')},error=None)
                            with self.guard:self.state=h['state']
                            # Reject an invalid queued lifecycle operation without blocking every future job.
                            row=db.execute("SELECT nonce,event FROM commands WHERE status='pending' ORDER BY nonce LIMIT 1").fetchone()
                            if row and not (self.data/'proposal.json').exists() and row[0]>h['state']['nonce']:
                                try:apply_command(self.g,h['state'],json.loads(row[1]))
                                except Exception:
                                    db.execute("UPDATE commands SET status='rejected' WHERE nonce=?",(row[0],));db.commit()
                            step(db,self.g,self.peers,self.data/'proposal.json')
                            self.publish_grants()
                    except Exception as e:
                        self.update(phase='recovering',ready=False,error=type(e).__name__)
                        print('Coordinator retry:',type(e).__name__,file=sys.stderr,flush=True)
                    self.stop.wait(0.5)
        except Exception as e:
            self.update(phase='failed',ready=False,error=type(e).__name__)
            print('Host initialization failed:',repr(e),file=sys.stderr,flush=True)
    def grant(self,signed):
        if self.g is None or not self.tokenizer_sha:raise RuntimeError('Tokenizer not available')
        grant=verify_grant(self.g,signed,self.tokenizer_sha);d=hash_obj(signed);p=self.grants/(d+'.json')
        with self.guard:
            if not p.exists():durable_write(p,canonical(signed))
        return {'grant':d,'agent':grant['agent'],'status':'accepted'}
    def publish_grants(self):
        if not self.tokenizer:return
        for p in sorted(self.grants.glob('*.json')):
            result=p.with_suffix('.result')
            if result.exists():continue
            try:
                signed=json.loads(p.read_bytes())
                # Select a complete ledger with verified quorum; publication independently checks every block.
                roots=sorted((self.network/f'node{i}'/'blocks' for i in range(4)),key=lambda d:len(list(d.glob('*.json'))),reverse=True)
                receipt=publish(self.g,roots[0],signed,self.tokenizer,self.tokenizer_sha,self.artifacts)
                if receipt:durable_write(result,canonical({'status':'published','artifact':receipt['artifact']}))
            except (ValueError,KeyError,TypeError):
                durable_write(result,canonical({'status':'rejected'}))
    def command(self,event):
        with self.guard:
            if not self.snapshot['ready']:raise RuntimeError('Quorum not ready')
            state=getattr(self,'state',None)
            if state is None:raise RuntimeError('State unavailable')
            with connect(self.data/'commands.sqlite',self.g) as db:
                n=event.get('command',{}).get('nonce')
                if type(n)!=int:raise ValueError('Nonce required')
                old=db.execute('SELECT digest,status FROM commands WHERE nonce=?',(n,)).fetchone()
                if old and old[0]==hash_obj(event):return {'nonce':n,'digest':old[0],'status':old[1]}
                apply_command(self.g,state,event)
                if db.execute("SELECT 1 FROM commands WHERE status='pending'").fetchone():raise ValueError('Wait for pending command')
                return submit(db,self.g,event)
    def close(self):
        self.stop.set()
        for p in self.procs:
            if p is not None and p.poll() is None:p.terminate()
        for p in self.procs:
            if p is not None:
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        if self.worker:self.worker.join(timeout=5)
        self.lock.close()

class API(BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(15)
    def log_message(self,*_):pass
    def response(self,status,value):
        b=canonical(value);self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
    def authorized(self):
        token=self.server.token
        return bool(token) and hmac.compare_digest(self.headers.get('Authorization',''),'Bearer '+token)
    def do_GET(self):
        h=self.server.host
        if self.path=='/healthz':self.response(200,{'alive':True});return
        if self.path=='/readyz':
            s=h.status();self.response(200 if s['ready'] else 503,s);return
        if self.path=='/status':self.response(200,h.status());return
        if self.path=='/genesis':self.response(200 if h.g else 503,h.g or {'error':'Not initialized'});return
        if self.path.startswith('/artifacts/'):
            parts=self.path.split('/',3)
            try:
                import re
                if len(parts)!=4 or not re.fullmatch('[a-f0-9]{64}',parts[2]):raise ValueError('Artifact')
                folder=h.artifacts/parts[2];receipt=json.loads((folder/'receipt.json').read_bytes())
                name=parts[3] or 'index.html';expected=receipt['manifest']['files'].get(name)
                if not expected or receipt['artifact']!=parts[2]:raise ValueError('File')
                path=folder/'files'/name
                b=path.read_bytes()
                if __import__('hashlib').sha256(b).hexdigest()!=expected:raise ValueError('Digest')
                self.send_response(200);self.send_header('Content-Type',TYPES[path.suffix]);self.send_header('Content-Length',str(len(b)))
                self.send_header('Content-Security-Policy',"sandbox allow-scripts; default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
                self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.end_headers();self.wfile.write(b);return
            except (ValueError,KeyError,OSError):self.response(404,{'error':'Not found'});return
        if self.path.startswith('/private/grant/'):
            if not self.authorized():self.response(401,{'error':'Unauthorized'});return
            ident=self.path.rsplit('/',1)[1]
            if len(ident)!=64 or any(c not in '0123456789abcdef' for c in ident):self.response(400,{'error':'Invalid grant'});return
            p=h.grants/(ident+'.result')
            self.response(200,json.loads(p.read_bytes()) if p.exists() else {'status':'pending'} if (h.grants/(ident+'.json')).exists() else {'status':'not-found'});return
        if self.path=='/private/state':
            if not self.authorized():self.response(401,{'error':'Unauthorized'});return
            with h.guard:state=getattr(h,'state',None)
            self.response(200,{'state':state});return
        if self.path.startswith('/private/command/'):
            if not self.authorized():self.response(401,{'error':'Unauthorized'});return
            try:
                n=int(self.path.rsplit('/',1)[1])
                with connect(h.data/'commands.sqlite',h.g) as db:row=db.execute('SELECT digest,status,receipt FROM commands WHERE nonce=?',(n,)).fetchone()
                self.response(200 if row else 404,{'nonce':n,'digest':row[0],'status':row[1],'receipt':json.loads(row[2]) if row[2] else None} if row else {'error':'Not found'})
            except Exception:self.response(400,{'error':'Invalid command'})
            return
        self.response(404,{'error':'Not found'})
    def do_POST(self):
        if self.path not in ('/private/command','/private/grant'):self.response(404,{'error':'Not found'});return
        if not self.authorized():self.response(401,{'error':'Unauthorized'});return
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=65536:raise ValueError('Body limit')
            event=json.loads(self.rfile.read(n));self.response(202,self.server.host.grant(event) if self.path=='/private/grant' else self.server.host.command(event))
        except RuntimeError:self.response(503,{'error':'Quorum not ready'})
        except Exception:self.response(400,{'error':'Invalid or conflicting signed command'})

def provision_model(data,manifest):
    m=json.loads(pathlib.Path(manifest).read_bytes());data.mkdir(parents=True,exist_ok=True)
    root=data/'checkpoint';root.mkdir(exist_ok=True);model=data/'model.vq'
    repo=m.get('repository','Qwen/Qwen3-4B-Instruct-2507');rev=m.get('revision','cdbee75f17c01a7cc42f958dc650907174af0554')
    for name in ('config.json','tokenizer.json','model.safetensors.index.json','tokenizer_config.json'):
        path=fetch(root,name,repo,rev)
        if name in m['source_sha256'] and sha(path)!=m['source_sha256'][name]:raise ValueError('Source digest mismatch: '+name)
    if not model.exists():
        got=convert(root,model,m['bits'],repo,rev,True)
        if got['sha256']!=m['sha256']:raise ValueError('Packed model digest mismatch')
    return model,m['sha256'],root/'tokenizer.json',m['source_sha256']['tokenizer.json']

def main():
    p=argparse.ArgumentParser();p.add_argument('--data',default=os.environ.get('MPN_DATA','/data'));p.add_argument('--port',type=int,default=int(os.environ.get('PORT','8080')));p.add_argument('--model');p.add_argument('--sha256');p.add_argument('--tokenizer');p.add_argument('--tokenizer-sha256');p.add_argument('--manifest',default=str(P/'model-manifest.json'));p.add_argument('--context',type=int,default=int(os.environ.get('MPN_CONTEXT','512')));a=p.parse_args()
    os.umask(0o077)
    # Model preparation is a separate persistent bootstrap phase; no readiness until actual quorum.
    if a.model:
        if not a.sha256:p.error('--sha256 required')
        model,digest,tokenizer,tsha=a.model,a.sha256,a.tokenizer,a.tokenizer_sha256
    else:model,digest,tokenizer,tsha=None,None,None,None
    h=Host(a.data,model,digest,context=a.context,tokenizer=tokenizer,tokenizer_sha=tsha,authority=os.environ.get('MPN_AUTHORITY_PUBLIC'),manifest=a.manifest)
    token=os.environ.get('MPN_ADMIN_TOKEN','')
    if token and len(token)<32:p.error('MPN_ADMIN_TOKEN must be at least 32 characters')
    server=ThreadingHTTPServer(('0.0.0.0',a.port),API);server.host=h;server.token=token
    h.worker=threading.Thread(target=h.run,daemon=True);h.worker.start()
    def shutdown(*_):threading.Thread(target=server.shutdown,daemon=True).start()
    signal.signal(signal.SIGTERM,shutdown);signal.signal(signal.SIGINT,shutdown)
    try:server.serve_forever()
    finally:server.server_close();h.close()
if __name__=='__main__':main()
