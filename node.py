"""Independent validator process and private-network block transport.
Default loopback only; use an authenticated private tunnel across machines.
No public RPC, validator discovery, view-change/fork-choice or public-chain security claim."""
import argparse, json, pathlib, sqlite3, time, urllib.request, os
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler,HTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chain import (Execution,apply,block_id,canonical,check_header,durable_write,envelope,
                   hash_obj,initial,next_event,public,validate_genesis,verify_votes)
from runtime import sha
from weight_store import check_file,read_chunk
from transport import client,server_socket
MAX_BODY=1<<20
class Node:
    def __init__(self,root,model):
        self.root=pathlib.Path(root);self.model=pathlib.Path(model);self.g=json.loads((self.root/'genesis.json').read_bytes())
        validate_genesis(self.g)
        self.key=Ed25519PrivateKey.from_private_bytes((self.root/'key').read_bytes());self.pub=public(self.key)
        if self.pub not in self.g['validators']:raise ValueError('Unknown validator')
        if self.g['protocol'] in ('VQCHAIN/2','VQCHAIN/3'):check_file(self.model,self.g['model_data'])
        self.exec=Execution(self.g,self.model);self.s=initial(self.g);self.parent=hash_obj(self.g);self.height=1
        try:
            for f in sorted((self.root/'blocks').glob('*.json')):
                if f.name!=f'{self.height:09}.json':raise ValueError('Invalid chain height')
                b=json.loads(f.read_bytes());self._apply(b,write=False)
        except BaseException:self.exec.close();raise
    def close(self):self.exec.close()
    def status(self):return {'genesis':hash_obj(self.g),'height':self.height-1,'head':self.parent,'validator':self.pub,'state':self.s}
    def proposal(self,command=None):
        e=command if command is not None else next_event(self.g,self.s,self.model,self.exec)
        return {'genesis':hash_obj(self.g),'height':self.height,'parent':self.parent,'event':e,'state':hash_obj(apply(self.g,self.s,e))}
    def vote(self,h):
        check_header(self.g,self.s,self.parent,self.height,h,self.model,True,self.exec)
        sig=self.key.sign(envelope({'header':h})).hex();bid=hash_obj(h)
        with sqlite3.connect(self.root/'votes.sqlite',timeout=30) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE IF NOT EXISTS votes(height INTEGER PRIMARY KEY,id TEXT,sig TEXT)')
            db.execute('BEGIN IMMEDIATE');old=db.execute('SELECT id,sig FROM votes WHERE height=?',(self.height,)).fetchone()
            if old:
                if old[0]!=bid:raise ValueError('Double vote refused')
                sig=old[1]
            else:db.execute('INSERT INTO votes VALUES(?,?,?)',(self.height,bid,sig))
            db.commit()
        return {'validator':self.pub,'signature':sig}
    def _apply(self,b,write):
        verify_votes(self.g,b);h=b['header']
        if h['height']==self.height-1 and block_id(b)==self.parent:return self.status()
        n=check_header(self.g,self.s,self.parent,self.height,h,self.model,True,self.exec)
        if write:durable_write(self.root/'blocks'/f'{self.height:09}.json',canonical(b))
        self.s=n;self.parent=block_id(b);self.height+=1
        return self.status()
    def commit(self,b):return self._apply(b,True)
    def block(self,height):
        if type(height)!=int or not 1<=height<self.height:raise ValueError('Block missing')
        return json.loads((self.root/'blocks'/f'{height:09}.json').read_bytes())

def replicate(chain,index,dest):
    g=json.loads((chain/'genesis.json').read_bytes());validate_genesis(g)
    if not 0<=index<4:raise ValueError('Index')
    # Never clone a signing key after it has voted: copying can defeat vote locks.
    if (chain/'validators'/str(index)/'votes.sqlite').exists():raise ValueError('Cannot relocate a previously active signing key')
    key=(chain/'validators'/str(index)/'key').read_bytes()
    dest.mkdir(mode=0o700);(dest/'blocks').mkdir(mode=0o700)
    durable_write(dest/'genesis.json',canonical(g));durable_write(dest/'key',key)
    for b in sorted((chain/'blocks').glob('*.json')):durable_write(dest/'blocks'/b.name,b.read_bytes())
    # Retire bootstrap key after relocation; the caller must not retain another active copy.
    (chain/'validators'/str(index)/'key').unlink()
    return dest

class RPC(BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(15)
    def log_message(self,*_):pass
    def respond(self,code,value):
        b=canonical(value);self.send_response(code);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        try:
            if self.path.startswith('/weights/'):
                _,route,genesis,index=self.path.split('/')
                n=self.server.node
                if n.g['protocol'] not in ('VQCHAIN/2','VQCHAIN/3') or genesis!=hash_obj(n.g):raise ValueError('Weight genesis mismatch')
                b=read_chunk(n.model,n.g['model_data'],int(index))
                self.send_response(200);self.send_header('Content-Type','application/octet-stream');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b);return
            if self.path=='/head':v=self.server.node.status()
            elif self.path.startswith('/block/'):v=self.server.node.block(int(self.path.removeprefix('/block/')))
            else:self.respond(404,{'error':'Unknown route'});return
            self.respond(200,v)
        except Exception as e:self.respond(400,{'error':str(e)})
    def do_POST(self):
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=MAX_BODY:raise ValueError('Invalid body length')
            data=json.loads(self.rfile.read(n));node=self.server.node
            if self.path=='/propose' and data=={}:v=node.proposal()
            elif self.path=='/propose' and set(data)=={'command'} and node.g['protocol']=='VQCHAIN/3':v=node.proposal(data['command'])
            elif self.path=='/vote':v=node.vote(data)
            elif self.path=='/commit':v=node.commit(data)
            else:self.respond(404,{'error':'Unknown route'});return
            self.respond(200,v)
        except Exception as e:self.respond(400,{'error':str(e)})

def rpc(url,path,data=None):
    req=urllib.request.Request(url.rstrip('/')+path,data=canonical(data) if data is not None else None,headers={'Content-Type':'application/json'})
    # No system proxy for operator-controlled loopback/private tunnel endpoints.
    with client(url).open(req,timeout=1800) as r:
        payload=r.read(MAX_BODY+1)
        if len(payload)>MAX_BODY:raise ValueError('Oversized peer response')
        return json.loads(payload)

def clear_journal(path):
    if path is None:return
    path.unlink(missing_ok=True)
    fd=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def network_tick(g,peers,command=None,journal=None):
    # Persist the exact proposed header BEFORE soliciting any durable votes.
    # A restarted coordinator must finish the same height, even if new work arrived.
    journal=pathlib.Path(journal) if journal is not None else None
    pending=json.loads(journal.read_bytes()) if journal is not None and journal.exists() else None
    if len(peers)!=4 or len(set(peers))!=4:raise ValueError('Four distinct peers')
    def fetch(peer,path,data=None):
        try:return peer,rpc(peer,path,data)
        except Exception:return peer,None
    with ThreadPoolExecutor(max_workers=4) as pool:
        heads=dict(pool.map(lambda u:fetch(u,'/head'),peers));heads={u:h for u,h in heads.items() if h and h['genesis']==hash_obj(g) and h['validator'] in g['validators']}
        if len({h['validator'] for h in heads.values()})<3:raise RuntimeError('Insufficient peers')
        source=max(heads,key=lambda u:heads[u]['height']);height=heads[source]['height'];tip=heads[source]['head']
        # Recover lagging reachable replicas by replaying signed blocks in order.
        for u,h in list(heads.items()):
            if h['height']==height and h['head']!=tip:raise ValueError('Conflicting heads')
            for i in range(h['height']+1,height+1):
                b=rpc(source,f'/block/{i}');verify_votes(g,b);rpc(u,'/commit',b)
        h=rpc(source,'/head')
        if pending is not None:
            if pending['genesis']!=hash_obj(g):raise ValueError('Journal bound to another genesis')
            if pending['height']<=height:
                b=rpc(source,f"/block/{pending['height']}");verify_votes(g,b)
                if b['header']!=pending:raise ValueError('Journal conflicts with committed block')
                clear_journal(journal);return b
            header=pending
        else:
            if h['state']['finished'] and command is None:return None
            header=rpc(source,'/propose',{'command':command} if command is not None else {})
        if header['genesis']!=hash_obj(g) or header['parent']!=tip or header['height']!=height+1:raise ValueError('Bad proposal')
        if journal is not None and pending is None:durable_write(journal,canonical(header))
        votes=[v for _,v in pool.map(lambda u:fetch(u,'/vote',header),heads) if v]
        b={'header':header,'votes':votes};verify_votes(g,b)
        commits=[v for _,v in pool.map(lambda u:fetch(u,'/commit',b),heads) if v and v['head']==block_id(b)]
        if len({v['validator'] for v in commits})<3:raise RuntimeError('Quorum signed but commit incomplete; rerun for repair')
        clear_journal(journal);return b

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    x=sub.add_parser('replica');x.add_argument('chain',type=pathlib.Path);x.add_argument('index',type=int);x.add_argument('dest',type=pathlib.Path)
    x=sub.add_parser('serve');x.add_argument('root',type=pathlib.Path);x.add_argument('model',type=pathlib.Path);x.add_argument('--port',type=int,required=True);x.add_argument('--bind',default='127.0.0.1');x.add_argument('--tls-ca');x.add_argument('--tls-cert');x.add_argument('--tls-key')
    x=sub.add_parser('tick');x.add_argument('genesis',type=pathlib.Path);x.add_argument('peers',nargs=4);x.add_argument('--run',action='store_true');x.add_argument('--command',type=pathlib.Path)
    a=p.parse_args()
    if a.cmd=='replica':print(replicate(a.chain,a.index,a.dest))
    elif a.cmd=='serve':
        node=Node(a.root,a.model)
        try:
            with HTTPServer((a.bind,a.port),RPC) as server:
                tls=(a.tls_ca,a.tls_cert,a.tls_key)
                if any(tls) or a.bind!='127.0.0.1':server.socket=server_socket(server.socket,*tls)
                server.node=node;print(json.dumps(node.status()),flush=True);server.serve_forever()
        finally:node.close()
    else:
        g=json.loads(a.genesis.read_bytes());validate_genesis(g)
        if a.run and a.command:p.error('Use one signed command per tick')
        command=json.loads(a.command.read_bytes()) if a.command else None
        while True:
            b=network_tick(g,a.peers,command);print(json.dumps(b),flush=True)
            if b is None or not a.run:break
            time.sleep(1)
if __name__=='__main__':main()
