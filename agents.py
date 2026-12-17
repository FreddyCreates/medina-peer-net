"""VQCHAIN/3 sovereign agent state machine. Authority signs bounded lifecycle commands.
No arbitrary shell calls or spending authority. Model output is chain-native token state."""
import argparse,json,pathlib,re,os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
from weight_store import canonical,root,hex_digest
MAX_AGENTS=8
def tokens(x,vocab):
    if not isinstance(x,list) or any(type(t)!=int or not 0<=t<vocab for t in x):raise ValueError('Token range')
    return x
def validate_mission(m,vocab,capacity):
    if type(m)!=dict or set(m)!={'prompt','rounds','max_new','context','stop','memory_tokens'}:raise ValueError('Mission format')
    if any(type(m[k])!=int for k in ('rounds','max_new','context','memory_tokens')):raise ValueError('Mission integer limits')
    if not (1<=m['rounds']<=128 and 1<=m['max_new']<=1024 and 1<=m['context']<=capacity and 0<=m['memory_tokens']<=4096):raise ValueError('Mission limits')
    if not tokens(m['prompt'],vocab) or len(m['prompt'])+m['memory_tokens']+m['max_new']-1>m['context']:raise ValueError('Context budget')
    tokens(m['stop'],vocab)
def record(m,memory=None):
    return {'mission':m,'round':0,'output':[],'memory':memory or [],'finished':False,'last_result':[],'status':'running'}
def initial_agents(g):
    return {'agents':{'genesis':record(g['mission'])},'cursor':'','nonce':0,'finished':False}
def refresh(s):
    s['finished']=not any(a['status']=='running' and not a['finished'] for a in s['agents'].values())
    return s
def select(s):
    ids=sorted(k for k,a in s['agents'].items() if a['status']=='running' and not a['finished'])
    if not ids:raise ValueError('No runnable agents')
    return next((x for x in ids if x>s['cursor']),ids[0])
def command_message(genesis,nonce,op,agent,mission):
    return {'domain':'VQCHAIN/3:agent-command','genesis':genesis,'nonce':nonce,'op':op,'agent':agent,'mission':mission}
def sign(key,genesis,nonce,op,agent,mission=None):
    msg=command_message(genesis,nonce,op,agent,mission)
    return {'type':'command','command':msg,'signature':key.sign(canonical(msg)).hex()}
def apply_command(g,s,event):
    if set(event)!={'type','command','signature'} or event['type']!='command':raise ValueError('Command format')
    c=event['command']
    if set(c)!={'domain','genesis','nonce','op','agent','mission'} or c['domain']!='VQCHAIN/3:agent-command' or c['genesis']!=root(g) or type(c['nonce'])!=int or c['nonce']!=s['nonce']+1:raise ValueError('Command nonce or domain')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(g['authority'])).verify(bytes.fromhex(event['signature']),canonical(c))
    name=c['agent'];op=c['op'];m=c['mission']
    if type(name)!=str or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',name):raise ValueError('Agent ID')
    out={**s,'agents':dict(s['agents']),'nonce':c['nonce']};old=out['agents'].get(name)
    if op in ('deploy','renew'):
        validate_mission(m,g['vocab'],g['mission']['context'])
        if op=='deploy':
            if old is not None or len(out['agents'])>=MAX_AGENTS:raise ValueError('Agent exists or capacity reached')
            new=record(m)
        else:
            if old is None or not old['finished'] or old['status']=='cancelled':raise ValueError('Agent is not renewable')
            mem=old['memory'][-m['memory_tokens']:] if m['memory_tokens'] else []
            new=record(m,mem)
    else:
        if m is not None or old is None or old['finished'] or old['status']=='cancelled':raise ValueError('Agent is not active')
        allowed={'pause':('running','paused'),'resume':('paused','running'),'cancel':(old['status'],'cancelled')}
        if op not in allowed or old['status']!=allowed[op][0]:raise ValueError('Invalid lifecycle transition')
        new={**old,'status':allowed[op][1]}
    out['agents'][name]=new
    return refresh(out)
def next_infer(s):
    name=select(s);a=s['agents'][name];m=a['mission']
    return name,a,m,m['prompt']+a['memory']+a['output']
def commit_infer(s,e,apply_one):
    name,a,m,_=next_infer(s)
    if e.get('agent')!=name:raise ValueError('Wrong scheduled agent')
    raw={k:v for k,v in e.items() if k!='agent'}
    state=apply_one({'mission':m},a,raw)
    a={**a,**state}
    if a['finished']:a['status']='complete'
    out={**s,'agents':{**s['agents'],name:a},'cursor':name}
    return refresh(out)
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    k=sub.add_parser('keygen');k.add_argument('key',type=pathlib.Path)
    c=sub.add_parser('sign');c.add_argument('key',type=pathlib.Path);c.add_argument('genesis');c.add_argument('nonce',type=int);c.add_argument('op',choices=['deploy','renew','pause','resume','cancel']);c.add_argument('agent');c.add_argument('--mission',type=pathlib.Path)
    a=p.parse_args()
    if a.cmd=='keygen':
        key=Ed25519PrivateKey.generate()
        with os.fdopen(os.open(a.key,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:f.write(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()));f.flush();os.fsync(f.fileno())
        print(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex())
    else:
        key=Ed25519PrivateKey.from_private_bytes(a.key.read_bytes());hex_digest(a.genesis)
        print(json.dumps(sign(key,a.genesis,a.nonce,a.op,a.agent,json.loads(a.mission.read_bytes()) if a.mission else None),indent=2))
if __name__=='__main__':main()
