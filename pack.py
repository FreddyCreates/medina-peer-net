"""Convert dense Qwen3 Hugging Face safetensors to native VQW3 Q4/Q8.
No Transformers, llama.cpp, ONNX or Torch. Tensor conversion uses NumPy."""
import argparse, hashlib, json, math, mmap, os, pathlib, struct, tempfile
import numpy as np

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(4<<20),b''): h.update(b)
    return h.hexdigest()

def layout(c):
    if c.get('model_type')!='qwen3' or c.get('hidden_act')!='silu' or c.get('attention_bias') or c.get('rope_scaling') or c.get('use_sliding_window'):
        raise ValueError('Only dense, standard RoPE Qwen3 is supported')
    if c.get('architectures') not in (None,['Qwen3ForCausalLM']): raise ValueError('Unsupported architecture')
    d,ff,h,kv,hd,n,v,ctx=(c[k] for k in ('hidden_size','intermediate_size','num_attention_heads','num_key_value_heads','head_dim','num_hidden_layers','vocab_size','max_position_embeddings'))
    bounds=(16384,65536,128,128,512,128,262144,1048576)
    if any(type(x)!=int or not 0<x<=b for x,b in zip((d,ff,h,kv,hd,n,v,ctx),bounds)) or kv>h or h%kv or hd%2: raise ValueError('Unsupported dimensions')
    tied=c.get('tie_word_embeddings',False)
    eps,theta=float(c['rms_norm_eps']),float(c['rope_theta'])
    if type(tied)!=bool or not math.isfinite(eps) or eps<=0 or not math.isfinite(theta) or theta<=1: raise ValueError('Invalid config')
    names=[('model.embed_tokens.weight',(v,d))]
    for i in range(n):
        p=f'model.layers.{i}.'
        names += [(p+k,shape) for k,shape in (
          ('input_layernorm.weight',(d,)),('post_attention_layernorm.weight',(d,)),
          ('self_attn.q_norm.weight',(hd,)),('self_attn.k_norm.weight',(hd,)),
          ('self_attn.q_proj.weight',(h*hd,d)),('self_attn.k_proj.weight',(kv*hd,d)),
          ('self_attn.v_proj.weight',(kv*hd,d)),('self_attn.o_proj.weight',(d,h*hd)),
          ('mlp.gate_proj.weight',(ff,d)),('mlp.up_proj.weight',(ff,d)),('mlp.down_proj.weight',(d,ff)))]
    names.append(('model.norm.weight',(d,)))
    if not tied:names.append(('lm_head.weight',(v,d)))
    return (d,ff,h,kv,hd,n,v,ctx),tied,eps,theta,names

class Source:
    def __init__(self,root,paths=None):
        self.root=pathlib.Path(root).resolve(); self.tensors={}; self.files=[]
        try:
            for p in sorted(paths if paths is not None else self.root.glob('*.safetensors')):
                f=p.open('rb'); self.files.append((f,None)); mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ); self.files[-1]=(f,mm)
                if len(mm)<8: raise ValueError('Truncated safetensors')
                n=struct.unpack_from('<Q',mm)[0]
                if not 0<n<=min(100<<20,len(mm)-8):raise ValueError('Bad header length')
                hdr=json.loads(mm[8:8+n]); spans=[]
                for name,t in hdr.items():
                    if name=='__metadata__':continue
                    if name in self.tensors:raise ValueError('Duplicate tensor '+name)
                    dtype=t['dtype']; shape=t['shape']; start,end=t['data_offsets']
                    if dtype not in ('BF16','F16','F32') or any(type(x)!=int or x<=0 for x in shape):raise ValueError('Unsupported tensor '+name)
                    item=4 if dtype=='F32' else 2
                    if not 0<=start<=end<=len(mm)-8-n or end-start!=math.prod(shape)*item:raise ValueError('Bad tensor range '+name)
                    spans.append((start,end)); self.tensors[name]=(mm,8+n+start,tuple(shape),dtype)
                spans.sort()
                if any(a[1]>b[0] for a,b in zip(spans,spans[1:])):raise ValueError('Overlapping tensor ranges')
            if not self.files:raise ValueError('No checkpoint shards')
        except BaseException:
            self.close();raise
    def close(self):
        self.tensors.clear()
        for f,mm in self.files:
            if mm is not None:mm.close()
            f.close()
        self.files.clear()
    def tensor(self,name,shape):
        mm,off,actual,dtype=self.tensors[name]
        if actual!=shape:raise ValueError(f'{name}: expected {shape}, got {actual}')
        return np.ndarray(shape,dtype={'BF16':'<u2','F16':'<f2','F32':'<f4'}[dtype],buffer=mm,offset=off),dtype

def as_f32(a,dtype):
    x=(a.astype(np.uint32)<<16).view(np.float32) if dtype=='BF16' else a.astype(np.float32)
    if not np.isfinite(x).all():raise ValueError('Nonfinite weight')
    return x

def quant_rows(x,bits):
    r,c=x.shape
    x=np.pad(x,((0,0),(0,(-c)%32))).reshape(r,-1,32)
    lim=127 if bits==8 else 7
    scale=np.max(np.abs(x),axis=-1,keepdims=True)/lim
    q=np.rint(x/np.where(scale==0,1,scale)).clip(-lim,lim).astype(np.int8)
    v=q.view(np.uint8) if bits==8 else ((q[:,:,::2]+8).astype(np.uint8)|((q[:,:,1::2]+8).astype(np.uint8)<<4))
    return np.concatenate([scale.astype('<f4').view(np.uint8),v],axis=-1).tobytes()

def pack(root,out,bits):
    root=pathlib.Path(root).resolve();out=pathlib.Path(out).resolve()
    if bits not in (4,8):raise ValueError('bits')
    if out.exists():raise FileExistsError(out)
    c=json.loads((root/'config.json').read_text());dims,tied,e,t,names=layout(c)
    source=Source(root); tmp=None
    try:
        missing=[n for n,_ in names if n not in source.tensors]
        if missing:raise ValueError('Missing tensors: '+', '.join(missing[:8]))
        extras=set(source.tensors)-{n for n,_ in names}
        if extras:raise ValueError('Unexpected tensors: '+', '.join(sorted(extras)[:8]))
        with tempfile.NamedTemporaryFile(dir=out.parent,prefix='.vq-',delete=False) as f:
            tmp=pathlib.Path(f.name);f.write(struct.pack('<8s10I2f',b'VQW3\x01\x00\x00\x00',*dims,bits,int(tied),e,t))
            for name,shape in names:
                arr,dtype=source.tensor(name,shape)
                if len(shape)==1:f.write(as_f32(arr,dtype).astype('<f4').tobytes())
                else:
                    for i in range(0,shape[0],128):f.write(quant_rows(as_f32(arr[i:i+128],dtype),bits))
                del arr
            f.flush();os.fsync(f.fileno())
        manifest={'format':'VQW3-1','bits':bits,'bytes':tmp.stat().st_size,'sha256':digest(tmp),
                  'config':c,'source_sha256':{p.name:digest(p) for p in sorted(root.glob('*.safetensors'))}}
        for name in ('config.json','tokenizer.json','tokenizer_config.json'):
            if (root/name).is_file():manifest['source_sha256'][name]=digest(root/name)
        os.link(tmp,out);tmp.unlink();tmp=None
        return manifest
    finally:
        if tmp is not None:tmp.unlink(missing_ok=True)
        source.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('checkpoint');p.add_argument('output');p.add_argument('--bits',type=int,choices=(4,8),default=4)
    a=p.parse_args(); print(json.dumps(pack(a.checkpoint,a.output,a.bits),indent=2))
