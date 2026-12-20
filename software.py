"""Bounded chain-to-software deployment. Only an authority-authorized static bundle.
No shell, external network, credentials, or arbitrary runtime execution."""
import argparse,hashlib,json,os,pathlib,re,shutil,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from chain import canonical,hash_obj,verify_votes,check_header,initial,block_id,durable_write
from runtime import sha

TYPES={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.txt':'text/plain; charset=utf-8'}
MAX_BYTES=65536
def grant_payload(g,agent,nonce,command_digest,tokenizer_sha,max_bytes):
    return {'domain':'MEDINA/1:static-publish','genesis':hash_obj(g),'agent':agent,'nonce':nonce,'command_digest':command_digest,'tokenizer_sha256':tokenizer_sha,'scope':'static-public','max_bytes':max_bytes}
def sign_grant(key,g,agent,nonce,command_digest,tokenizer_sha,max_bytes=MAX_BYTES):
    grant=grant_payload(g,agent,nonce,command_digest,tokenizer_sha,max_bytes)
    return {'grant':grant,'signature':key.sign(canonical(grant)).hex()}
def verify_grant(g,signed,tokenizer_sha):
    if set(signed)!={'grant','signature'}:raise ValueError('Grant format')
    a=signed['grant']
    if a!=grant_payload(g,a['agent'],a['nonce'],a['command_digest'],tokenizer_sha,a['max_bytes']):raise ValueError('Grant binding')
    if type(a['nonce'])!=int or a['nonce']<1 or type(a['max_bytes'])!=int or not 1<=a['max_bytes']<=MAX_BYTES:raise ValueError('Grant limits')
    for x in (a['command_digest'],a['tokenizer_sha256']):
        if type(x)!=str or not re.fullmatch('[a-f0-9]{64}',x):raise ValueError('Grant digest')
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',a['agent']):raise ValueError('Agent')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(g['authority'])).verify(bytes.fromhex(signed['signature']),canonical(a))
    return a
def unique_object(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError('Duplicate JSON key')
        out[k]=v
    return out
def bundle(text,max_bytes):
    if len(text.encode())>max_bytes*2:raise ValueError('Output too large')
    data=json.loads(text,object_pairs_hook=unique_object)
    if type(data)!=dict or set(data)!={'files'} or type(data['files'])!=dict or not 1<=len(data['files'])<=16:raise ValueError('Expected JSON files object')
    files={}
    for name,content in data['files'].items():
        p=pathlib.PurePosixPath(name)
        if len(name)>128 or not re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){0,3}\.(?:html|css|js|json|txt)',name) or p.suffix not in TYPES:raise ValueError('Unsafe artifact path')
        if type(content)!=str:raise ValueError('Text files only')
        files[name]=content.encode('utf-8')
    if 'index.html' not in files or sum(len(x) for x in files.values())>max_bytes:raise ValueError('Bundle limits or entrypoint')
    return files
def finalized_result(g,ledger,grant):
    s=initial(g);parent=hash_obj(g);active=False
    for i,f in enumerate(sorted(pathlib.Path(ledger).glob('*.json')),1):
        if f.name!=f'{i:09}.json':raise ValueError('Ledger gap')
        b=json.loads(f.read_bytes());verify_votes(g,b);h=b['header']
        prev=s;s=check_header(g,s,parent,i,h,None,execute=False);parent=block_id(b);e=h['event']
        if e['type']=='command':
            c=e['command']
            if c['nonce']==grant['nonce']:
                if hash_obj(e)!=grant['command_digest'] or c['agent']!=grant['agent'] or c['op'] not in ('deploy','renew'):raise ValueError('Grant command mismatch')
                active=True
            elif active and c['agent']==grant['agent'] and c['op'] in ('renew','cancel'):return None
        if active and e['type']=='infer' and e['agent']==grant['agent']:
            a=s['agents'][grant['agent']]
            if a['status']=='complete' and prev['agents'][grant['agent']]['status']!='complete':
                return a['last_result'],b
    return None
def publish(g,ledger,signed,tokenizer_path,tokenizer_sha,root):
    grant=verify_grant(g,signed,tokenizer_sha)
    if sha(tokenizer_path)!=tokenizer_sha:raise ValueError('Tokenizer changed')
    result=finalized_result(g,ledger,grant)
    if result is None:return None
    tokens,block=result
    from tokenizers import Tokenizer
    text=Tokenizer.from_file(str(tokenizer_path)).decode(tokens,skip_special_tokens=True)
    files=bundle(text,grant['max_bytes'])
    manifest={'format':'MEDINA/1:static-bundle','genesis':hash_obj(g),'command':grant['command_digest'],'completion_block':block_id(block),'agent':grant['agent'],'model_sha256':g['model'],'tokenizer_sha256':tokenizer_sha,'grant_digest':hash_obj(signed),'files':{k:hashlib.sha256(v).hexdigest() for k,v in sorted(files.items())}}
    receipt={'artifact':hash_obj(manifest),'manifest':manifest,'grant':signed,'completion':block}
    root=pathlib.Path(root);root.mkdir(exist_ok=True,parents=True);dest=root/receipt['artifact']
    if dest.exists():
        if json.loads((dest/'receipt.json').read_bytes())!=receipt:raise ValueError('Artifact collision')
        if any(sha(dest/'files'/name)!=digest for name,digest in manifest['files'].items()):raise ValueError('Artifact corruption')
        return receipt
    staging=pathlib.Path(tempfile.mkdtemp(prefix='.build-',dir=root))
    try:
        for name,data in files.items():
            path=staging/'files'/name;path.parent.mkdir(parents=True,exist_ok=True);durable_write(path,data)
        durable_write(staging/'receipt.json',canonical(receipt));os.rename(staging,dest)
        fd=os.open(root,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if staging.exists():shutil.rmtree(staging)
    return receipt
def main():
    p=argparse.ArgumentParser();p.add_argument('genesis',type=pathlib.Path);p.add_argument('key',type=pathlib.Path);p.add_argument('command',type=pathlib.Path);p.add_argument('tokenizer_sha');p.add_argument('--max-bytes',type=int,default=MAX_BYTES);a=p.parse_args()
    g=json.loads(a.genesis.read_bytes());e=json.loads(a.command.read_bytes());c=e['command'];key=Ed25519PrivateKey.from_private_bytes(a.key.read_bytes())
    signed=sign_grant(key,g,c['agent'],c['nonce'],hash_obj(e),a.tokenizer_sha,a.max_bytes);verify_grant(g,signed,a.tokenizer_sha);print(json.dumps(signed,indent=2))
if __name__=='__main__':main()
