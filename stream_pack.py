"""Resumable one-shard-at-a-time native Qwen converter.
Output bytes match pack.py; durable journal verifies each completed encoded tensor range."""
import argparse,hashlib,json,math,os,pathlib,re,struct,subprocess,fcntl
from pack import Source,layout,as_f32,quant_rows,digest

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def write_atomic(p,b):
    tmp=p.with_name(p.name+'.tmp')
    with open(tmp,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    os.replace(tmp,p)
    fd=os.open(p.parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
def range_hash(f,offset,n):
    h=hashlib.sha256();f.seek(offset)
    while n:
        b=f.read(min(n,4<<20))
        if not b:raise ValueError('Truncated packed tensor range')
        h.update(b);n-=len(b)
    return h.hexdigest()
def plan(config,bits):
    if bits not in (4,8):raise ValueError('bits')
    dims,tied,e,t,names=layout(config)
    header=struct.pack('<8s10I2f',b'VQW3\x01\x00\x00\x00',*dims,bits,int(tied),e,t)
    offset=len(header);entries={}
    for name,shape in names:
        n=shape[0]*4 if len(shape)==1 else shape[0]*((shape[1]+31)//32)*(4+(bits*32//8))
        entries[name]=(offset,n,shape);offset+=n
    return header,entries,offset
def fetch(root,name,repo,revision):
    path=root/name
    if path.is_file():return path
    if not repo:raise FileNotFoundError(path)
    if not re.fullmatch(r'Qwen/[A-Za-z0-9._-]+',repo) or not re.fullmatch(r'[0-9a-f]{40}',revision or ''):raise ValueError('Pinned Qwen revision required')
    part=path.with_name(path.name+'.download')
    subprocess.run(['curl','-fLsS','--retry','2','--continue-at','-','--max-time','1800',f'https://huggingface.co/{repo}/resolve/{revision}/{name}','-o',str(part)],check=True)
    os.replace(part,path);return path
def convert(root,out,bits=4,repo=None,revision=None,delete_shards=False):
    root=pathlib.Path(root).resolve();out=pathlib.Path(out).resolve()
    if out.exists():raise FileExistsError(out)
    config=json.loads((root/'config.json').read_bytes());index=json.loads((root/'model.safetensors.index.json').read_bytes())
    header,entries,total=plan(config,bits);mapping=index['weight_map']
    if set(mapping)!=set(entries):raise ValueError('Index tensor set mismatch')
    if any(type(x)!=str or not re.fullmatch(r'[A-Za-z0-9._-]+\.safetensors',x) for x in mapping.values()):raise ValueError('Invalid shard basename')
    part=out.with_name(out.name+'.part');journal=out.with_name(out.name+'.journal.json')
    binding=hashlib.sha256(canon({'config':config,'mapping':mapping,'bits':bits,'repo':repo,'revision':revision})).hexdigest()
    with open(str(out)+'.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if journal.exists():
            j=json.loads(journal.read_bytes())
            if j['binding']!=binding or not part.is_file():raise ValueError('Resume binding mismatch')
        else:
            j={'binding':binding,'shards':{}}
            with open(part,'xb') as f:f.write(header);f.truncate(total);f.flush();os.fsync(f.fileno())
            write_atomic(journal,canon(j))
        with open(part,'r+b') as f:
            if f.read(len(header))!=header or part.stat().st_size!=total:raise ValueError('Packed layout mismatch')
            for shard in sorted(set(mapping.values())):
                names=[n for n in entries if mapping[n]==shard]
                done=j['shards'].get(shard)
                if done:
                    if set(done['tensors'])!=set(names) or any(range_hash(f,*entries[n][:2])!=done['tensors'][n] for n in names):raise ValueError('Corrupt completed shard '+shard)
                    continue
                path=fetch(root,shard,repo,revision);source=Source(root,[path])
                try:
                    if set(source.tensors)!=set(names):raise ValueError('Shard tensor set mismatch '+shard)
                    hashes={}
                    for n in names:
                        off,size,shape=entries[n];f.seek(off);arr,dtype=source.tensor(n,shape);h=hashlib.sha256()
                        try:
                            if len(shape)==1:
                                data=as_f32(arr,dtype).astype('<f4').tobytes();f.write(data);h.update(data)
                            else:
                                for i in range(0,shape[0],128):
                                    data=quant_rows(as_f32(arr[i:i+128],dtype),bits);f.write(data);h.update(data)
                        finally:del arr
                        if f.tell()!=off+size:raise ValueError('Packed tensor size')
                        hashes[n]=h.hexdigest()
                    f.flush();os.fsync(f.fileno());j['shards'][shard]={'source_sha256':digest(path),'tensors':hashes};write_atomic(journal,canon(j))
                finally:source.close()
                if delete_shards:path.unlink()
                downloaded=len(j['shards']);print(f'Packed {downloaded}/{len(set(mapping.values()))} shards: {shard}',file=__import__('sys').stderr,flush=True)
        result={'format':'VQW3-1','bits':bits,'bytes':total,'sha256':digest(part),'config':config,
                'source_sha256':{k:v['source_sha256'] for k,v in j['shards'].items()},'repository':repo,'revision':revision}
        for n in ('config.json','tokenizer.json','tokenizer_config.json','model.safetensors.index.json'):
            if (root/n).is_file():result['source_sha256'][n]=digest(root/n)
        os.link(part,out);part.unlink();journal.unlink()
        fd=os.open(out.parent,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
        return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('checkpoint');p.add_argument('output');p.add_argument('--bits',type=int,choices=(4,8),default=4);p.add_argument('--repo');p.add_argument('--revision');p.add_argument('--delete-shards',action='store_true')
    a=p.parse_args();print(json.dumps(convert(a.checkpoint,a.output,a.bits,a.repo,a.revision,a.delete_shards),indent=2))
