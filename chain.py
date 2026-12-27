"""Local sovereign execution chain: quorum-signed blocks, native Qwen token transitions.
A validator executes the transformer, not an API or proof receipt. No public transport yet.
Genesis is trusted out of band. Fixed membership, durable one-vote locks; no view changes."""
import argparse, hashlib, json, os, pathlib, platform, sqlite3, subprocess, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from runtime import engine_path, Model, P, sha
from weight_store import build as build_weights, validate as validate_weights, check_file as check_weights
import agents

def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def hash_obj(x):return hashlib.sha256(canonical(x)).hexdigest()
def engine():return {'sha256':sha(engine_path()),'machine':platform.machine(),'libc':list(platform.libc_ver())}
def public(key):return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def token_list(x):
    if not isinstance(x,list) or any(type(t)!=int or t<0 for t in x):raise ValueError('Token list')
    return x

def validate_genesis(g):
    required={'protocol','model','runtime','validators','mission'}
    if g.get('protocol') in ('VQCHAIN/2','VQCHAIN/3'):
        required.add('model_data')
        if validate_weights(g.get('model_data'))['sha256']!=g['model']:raise ValueError('Model data digest mismatch')
    elif g.get('protocol')!='VQCHAIN/1':raise ValueError('Unsupported protocol')
    if g.get('protocol')=='VQCHAIN/3':
        required.update(('authority','vocab'));agents.hex_digest(g['authority'])
        if type(g['vocab'])!=int or not 1<=g['vocab']<=262144:raise ValueError('Vocabulary size')
        agents.validate_mission(g['mission'],g['vocab'],32768)
    if set(g)!=required or g['runtime']!=engine():raise ValueError('Runtime/genesis mismatch')
    if not isinstance(g['model'],str) or len(bytes.fromhex(g['model']))!=32:raise ValueError('Model digest')
    v=g['validators']
    if not isinstance(v,list) or len(v)!=4 or len(set(v))!=4 or any(len(bytes.fromhex(k))!=32 for k in v):raise ValueError('Four unique validator keys required')
    m=g['mission']
    if set(m)!={'prompt','rounds','max_new','context','stop','memory_tokens'}:raise ValueError('Mission format')
    if any(type(m[k])!=int for k in ('rounds','max_new','context','memory_tokens')):raise ValueError('Mission integer limits')
    if not (1<=m['rounds']<=128 and 1<=m['max_new']<=1024 and 1<=m['context']<=32768 and 0<=m['memory_tokens']<=4096):raise ValueError('Mission limits')
    if not token_list(m['prompt']) or len(m['prompt'])+m['memory_tokens']+m['max_new']-1>m['context']:raise ValueError('Context budget')
    token_list(m['stop'])

def initial(g=None):
    if g and g['protocol']=='VQCHAIN/3':return agents.initial_agents(g)
    return {'round':0,'output':[],'memory':[],'finished':False,'last_result':[]}
class Execution:
    """Keep KV cache across validated blocks; reconstruct from the ledger after process death."""
    def __init__(self,g,model):
        self.q=Model(model,g["mission"]["context"],g["model"]);self.tokens=[]
        if g.get('vocab',self.q.vocab)!=self.q.vocab or any(t>=self.q.vocab for t in g["mission"]["stop"]):self.q.close();raise ValueError("Stop token range")
    def close(self):self.q.close()
    def predict(self,context):
        if context[:len(self.tokens)]!=self.tokens:self.q.reset();self.tokens=[]
        for i,t in enumerate(context[len(self.tokens):],start=len(self.tokens)):
            self.q.forward(t,want_logits=i+1==len(context));self.tokens.append(t)
        return self.q.greedy()

def next_event(g,s,model,execution=None):
    if s['finished']:raise ValueError('Mission complete')
    agent=None
    if g['protocol']=='VQCHAIN/3':agent,s,m,context=agents.next_infer(s)
    else:m=g['mission'];context=m['prompt']+s['memory']+s['output']
    owned=execution is None
    e=execution or Execution(g,model)
    try:token=e.predict(context)
    finally:
        if owned:e.close()
    result={'type':'infer','round':s['round'],'index':len(s['output']),'token':token}
    if agent is not None:result['agent']=agent
    return result
def apply(g,s,e):
    if g['protocol']=='VQCHAIN/3':
        if e['type']=='command':return agents.apply_command(g,s,e)
        return agents.commit_infer(s,e,apply_one)
    return apply_one(g,s,e)
def apply_one(g,s,e):
    m=g['mission'];out=list(s['output']);mem=list(s['memory'])
    if s['finished'] or e['type']!='infer' or e['round']!=s['round'] or e['index']!=len(out):raise ValueError('Invalid state transition')
    stop=e['token'] in m['stop']
    if not stop:out.append(e['token'])
    if stop or len(out)>=m['max_new']:
        result=out;n=s['round']+1;memory=(mem+out)[-m['memory_tokens']:] if m['memory_tokens'] else []
        return {'round':n,'output':[],'memory':memory,'finished':n==m['rounds'],'last_result':result}
    return {**s,'output':out}
def block_id(b):return hash_obj(b['header'])
def envelope(b):return canonical({'domain':'VQCHAIN/1:vote','header':b['header']})
def verify_votes(g,b):
    if set(b)!= {'header','votes'}:raise ValueError('Block format')
    votes=b['votes'];seen=set()
    if not isinstance(votes,list) or not 3<=len(votes)<=4:raise ValueError('Quorum not reached')
    for v in votes:
        if set(v)!= {'validator','signature'} or v['validator'] in seen or v['validator'] not in g['validators']:raise ValueError('Invalid voter')
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(v['validator'])).verify(bytes.fromhex(v['signature']),envelope(b));seen.add(v['validator'])
def check_header(g,s,parent,height,header,model,execute=True,execution=None):
    if set(header)!= {'genesis','height','parent','event','state'} or header['genesis']!=hash_obj(g) or type(header['height'])!=int or header['height']!=height or header['parent']!=parent:raise ValueError('Block link invalid')
    e=header['event']
    command=g['protocol']=='VQCHAIN/3' and e.get('type')=='command'
    if not command:
        required={'type','round','index','token'}
        if g['protocol']=='VQCHAIN/3':required.add('agent')
        if set(e)!=required or any(type(e[k])!=int or e[k]<0 for k in ('round','index','token')):raise ValueError('Event format')
        if execute and e!=next_event(g,s,model,execution):raise ValueError('Invalid native inference result')
    n=apply(g,s,e)
    if hash_obj(n)!=header['state']:raise ValueError('State hash mismatch')
    return n

def read_chain(base,model,expected=None,execute=True):
    g=json.loads((base/'genesis.json').read_bytes());validate_genesis(g)
    if expected is not None and hash_obj(g)!=expected:raise ValueError('Incorrect genesis')
    if g['protocol'] in ('VQCHAIN/2','VQCHAIN/3'):check_weights(model,g['model_data'])
    elif sha(model)!=g['model']:raise ValueError('Incorrect chain model')
    s=initial(g);parent=hash_obj(g); height=1
    files=sorted((base/'blocks').glob('*.json'))
    execution=Execution(g,model) if execute and files else None
    try:
        for f in files:
            if f.name!=f'{height:09}.json':raise ValueError('Missing or invalid block height')
            b=json.loads(f.read_bytes());verify_votes(g,b);s=check_header(g,s,parent,height,b['header'],model,execute,execution);parent=block_id(b);height+=1
    finally:
        if execution:execution.close()
    return g,s,parent,height

def durable_write(path,data):
    # Never replace existing immutable genesis/blocks/keys.
    tmp=path.with_name('.'+path.name+'.'+os.urandom(8).hex())
    try:
        with os.fdopen(os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.link(tmp,path)
        d=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:tmp.unlink(missing_ok=True)
def initialize(base,model,mission,authority=None):
    base.mkdir(mode=0o700);(base/'blocks').mkdir(mode=0o700);(base/'validators').mkdir(mode=0o700)
    keys=[Ed25519PrivateKey.generate() for _ in range(4)]
    data=build_weights(model)
    g={'protocol':'VQCHAIN/2','runtime':engine(),'model':data['sha256'],'model_data':data,'validators':[public(k) for k in keys],'mission':mission}
    with Model(model,mission['context'],g['model']) as q:
        if any(t>=q.vocab for t in mission['prompt']+mission['stop']):raise ValueError('Token out of vocabulary')
        if authority is not None:g.update(protocol='VQCHAIN/3',authority=authority,vocab=q.vocab)
    validate_genesis(g)
    for i,k in enumerate(keys):
        d=base/'validators'/str(i);d.mkdir(mode=0o700)
        durable_write(d/'key',k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    durable_write(base/'genesis.json',canonical(g))
    return hash_obj(g)

def vote(base,model,index,header):
    g,s,parent,height=read_chain(base,model)
    if not 0<=index<4:raise ValueError('Validator index')
    check_header(g,s,parent,height,header,model)
    d=base/'validators'/str(index);key=Ed25519PrivateKey.from_private_bytes((d/'key').read_bytes());pub=public(key)
    if pub!=g['validators'][index]:raise ValueError('Incorrect key')
    bid=hash_obj(header);signature=key.sign(envelope({'header':header})).hex()
    # Persistent locks prevent an honest signer voting for competing blocks at this height.
    with sqlite3.connect(d/'votes.sqlite',timeout=30) as db:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS votes(genesis TEXT,height INTEGER,id TEXT,sig TEXT,PRIMARY KEY(genesis,height))')
        db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT id,sig FROM votes WHERE genesis=? AND height=?',(hash_obj(g),height)).fetchone()
        if old:
            if old[0]!=bid:raise ValueError('Double-vote refused')
            signature=old[1]
        else:db.execute('INSERT INTO votes VALUES(?,?,?,?)',(hash_obj(g),height,bid,signature))
        db.commit()
    return {'validator':pub,'signature':signature}

def propose(base,model):
    g,s,parent,height=read_chain(base,model)
    e=next_event(g,s,model);n=apply(g,s,e)
    return {'genesis':hash_obj(g),'height':height,'parent':parent,'event':e,'state':hash_obj(n)}

def advance(base,model):
    header=propose(base,model)
    # Separate processes own each validator's key and execute every transition independently.
    procs=[subprocess.Popen([sys.executable,str(P/'chain.py'),'vote',str(base),str(model),str(i)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) for i in range(4)]
    data=canonical(header);votes=[];errors=[]
    for p in procs:
        try:
            out,err=p.communicate(data,timeout=1800)
            if p.returncode==0:votes.append(json.loads(out))
            else:errors.append(err.decode()[-500:])
        except subprocess.TimeoutExpired:
            p.kill();p.communicate();errors.append('Validator timeout')
    b={'header':header,'votes':votes};g,s,parent,h=read_chain(base,model)
    if len(votes)<3:raise RuntimeError('No quorum: '+str(errors))
    verify_votes(g,b);check_header(g,s,parent,h,header,model)
    durable_write(base/'blocks'/f'{h:09}.json',canonical(b))
    return b

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('init','advance','verify','run','vote'):
        c=sub.add_parser(cmd);c.add_argument('chain',type=pathlib.Path);c.add_argument('model',type=pathlib.Path)
        if cmd=='init':c.add_argument('mission',type=pathlib.Path);c.add_argument('--authority')
        if cmd=='verify':c.add_argument('--genesis',required=True)
        if cmd=='vote':c.add_argument('index',type=int)
        if cmd=='run':c.add_argument('--interval',type=float,default=1)
    a=p.parse_args();base=a.chain.resolve();model=a.model.resolve()
    if a.cmd=='init':print(initialize(base,model,json.loads(a.mission.read_bytes()),a.authority))
    elif a.cmd=='advance':print(json.dumps(advance(base,model)))
    elif a.cmd=='verify':
        g,s,parent,h=read_chain(base,model,a.genesis);print(json.dumps({'height':h-1,'head':parent,'state':s}))
    elif a.cmd=='vote':print(json.dumps(vote(base,model,a.index,json.load(sys.stdin))))
    else:
        if not 0<=a.interval<=3600:p.error('interval')
        while True:
            _,s,_,_=read_chain(base,model)
            if s['finished']:break
            b=advance(base,model);print(json.dumps(b),flush=True);time.sleep(a.interval)
if __name__=='__main__':main()
