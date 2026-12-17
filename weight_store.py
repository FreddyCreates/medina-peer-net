"""Consensus-bound model data availability: verified 4 MiB chunks, resumable peer transfer."""
import argparse, hashlib, json, os, pathlib, urllib.request
CHUNK_BYTES=4*1024*1024
MAX_MODEL_BYTES=128*1024**3

def digest(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def root(manifest):return digest(canonical(manifest))
def hex_digest(x):
    if type(x)!=str or len(x)!=64 or any(c not in '0123456789abcdef' for c in x):raise ValueError('Invalid SHA256')
    return x
def validate(m):
    if type(m)!=dict or set(m)!={'format','size','chunk_size','sha256','chunks'} or m['format']!='VQDATA/1' or m['chunk_size']!=CHUNK_BYTES:raise ValueError('Weight manifest format')
    if type(m['size'])!=int or not 0<m['size']<=MAX_MODEL_BYTES:raise ValueError('Weight size')
    if type(m['chunks'])!=list or len(m['chunks'])!=(m['size']+CHUNK_BYTES-1)//CHUNK_BYTES:raise ValueError('Weight chunk count')
    hex_digest(m['sha256'])
    for d in m['chunks']:hex_digest(d)
    return m

def build(path):
    h=hashlib.sha256();chunks=[];size=0
    with open(path,'rb') as f:
        while b:=f.read(CHUNK_BYTES):
            size+=len(b)
            if size>MAX_MODEL_BYTES:raise ValueError('Model size limit')
            h.update(b);chunks.append(digest(b))
    return validate({'format':'VQDATA/1','size':size,'chunk_size':CHUNK_BYTES,'sha256':h.hexdigest(),'chunks':chunks})

def check_file(path,manifest):
    validate(manifest)
    if build(path)!=manifest:raise ValueError('Model data failed genesis manifest verification')
def length(m,i):
    if type(i)!=int or not 0<=i<len(m['chunks']):raise ValueError('Chunk index')
    return min(CHUNK_BYTES,m['size']-i*CHUNK_BYTES)
def check_chunk(m,i,content):
    if len(content)!=length(m,i) or digest(content)!=m['chunks'][i]:raise ValueError('Weight chunk mismatch')
def read_chunk(path,m,i):
    n=length(m,i)
    with open(path,'rb') as f:f.seek(i*CHUNK_BYTES);b=f.read(n)
    check_chunk(m,i,b);return b

def fetch_peer(peer,m,i,genesis_id):
    url=peer.rstrip('/')+'/weights/'+genesis_id+'/'+str(i)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url,timeout=45) as r:
        b=r.read(length(m,i)+1)
    check_chunk(m,i,b);return b
def hydrate(dest,m,genesis_id,peers,fetcher=fetch_peer):
    """Build a byte-exact model from untrusted peers; interrupted .part can resume.
    Never overwrite existing final files. The destination directory must be private."""
    validate(m);hex_digest(genesis_id)
    if not peers:raise ValueError('Peer required')
    dest=pathlib.Path(dest)
    if dest.exists():check_file(dest,m);return {'bytes':m['size'],'chunks':len(m['chunks']),'resumed':len(m['chunks']),'sha256':m['sha256']}
    part=dest.with_name(dest.name+'.part')
    flags=os.O_RDWR|os.O_CREAT
    if hasattr(os,'O_NOFOLLOW'):flags|=os.O_NOFOLLOW
    fd=os.open(part,flags,0o600);resumed=0
    try:
        # Exclusive OS advisory lock prevents overlapping resume/download jobs.
        import fcntl
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with os.fdopen(os.dup(fd),'r+b') as f:
            # Trust only checked, contiguous chunks; discard any torn tail.
            for i in range(len(m['chunks'])):
                b=f.read(length(m,i))
                try:check_chunk(m,i,b)
                except ValueError:break
                resumed+=1
            f.seek(min(resumed*CHUNK_BYTES,m['size']));f.truncate()
            for i in range(resumed,len(m['chunks'])):
                error=None
                for peer in peers:
                    try:b=fetcher(peer,m,i,genesis_id);check_chunk(m,i,b);break
                    except Exception as e:error=e
                else:raise RuntimeError(f'No valid peer supplied chunk {i}') from error
                f.write(b);f.flush();os.fsync(f.fileno())
        check_file(part,m)
        os.link(part,dest);part.unlink()
        d=os.open(dest.parent,os.O_RDONLY)
        try:os.fsync(d)
        finally:os.close(d)
        return {'bytes':m['size'],'chunks':len(m['chunks']),'resumed':resumed,'sha256':m['sha256']}
    finally:os.close(fd)

def main():
    p=argparse.ArgumentParser();p.add_argument('genesis',type=pathlib.Path);p.add_argument('destination',type=pathlib.Path);p.add_argument('peers',nargs='+');p.add_argument('--genesis-id',required=True)
    a=p.parse_args();g=json.loads(a.genesis.read_bytes())
    if root(g)!=a.genesis_id or g.get('protocol') not in ('VQCHAIN/2','VQCHAIN/3'):p.error('Trusted genesis mismatch')
    m=validate(g['model_data'])
    if m['sha256']!=g['model']:p.error('Model digest mismatch')
    print(json.dumps(hydrate(a.destination,m,a.genesis_id,a.peers),indent=2))
if __name__=='__main__':main()
