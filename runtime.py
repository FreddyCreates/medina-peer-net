"""Own native transformer core, Python host ABI. No external inference engine."""
import argparse, ctypes as C, hashlib, json, mmap, pathlib, sys, os, platform
P=pathlib.Path(__file__).resolve().parent
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(4<<20),b''):h.update(b)
    return h.hexdigest()

def engine_path():
    name=os.environ.get('MPN_ENGINE','scalar')
    if name=='scalar':return P/'libvq.so'
    if name!='avx2':raise ValueError('Unknown MPN_ENGINE')
    # Linux opt-in only; never execute an unsupported instruction.
    if platform.machine() not in ('x86_64','amd64'):raise ValueError('AVX2 requires x86-64')
    try:flags=[line.split(':',1)[1].split() for line in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('flags')]
    except OSError:raise ValueError('Cannot verify CPU AVX2 support')
    if not flags or not all('avx2' in row for row in flags):raise ValueError('CPU does not support AVX2')
    return P/'libvq-avx2.so'

def lib():
    l=C.CDLL(str(engine_path()))
    for name,ret,args in [
        ('vq_open',C.c_void_p,[C.c_void_p,C.c_size_t]),('vq_close',None,[C.c_void_p]),
        ('vq_vocab',C.c_uint32,[C.c_void_p]),('vq_layers',C.c_uint32,[C.c_void_p]),
        ('vq_session_new',C.c_void_p,[C.c_void_p,C.c_uint32]),('vq_session_free',None,[C.c_void_p]),
        ('vq_begin',C.c_int,[C.c_void_p,C.c_uint32]),('vq_begin_ex',C.c_int,[C.c_void_p,C.c_uint32,C.c_int]),('vq_step',C.c_int,[C.c_void_p,C.c_uint32]),
        ('vq_position',C.c_uint32,[C.c_void_p]),('vq_layer',C.c_uint32,[C.c_void_p]),('vq_phase',C.c_uint32,[C.c_void_p]),
        ('vq_logits',C.POINTER(C.c_float),[C.c_void_p])]:
        f=getattr(l,name);f.restype=ret;f.argtypes=args
    return l

class Model:
    def __init__(self,path,context=1024,expected_sha=None):
        if type(context)!=int or not 1<=context<=32768:raise ValueError('Context')
        self.context=context;self.library=lib();self.f=open(path,'rb');self.mm=None;self.ptr=None;self.m=None;self.s=None
        try:
            self.mm=mmap.mmap(self.f.fileno(),0,access=mmap.ACCESS_COPY)
            self.hash=hashlib.sha256(self.mm).hexdigest()
            if expected_sha and self.hash!=expected_sha:raise ValueError('Model digest mismatch')
            self.ptr=C.c_char.from_buffer(self.mm);self.m=self.library.vq_open(C.addressof(self.ptr),len(self.mm))
            if not self.m:raise ValueError('Invalid packed checkpoint')
            self.vocab=self.library.vq_vocab(self.m);self.layers=self.library.vq_layers(self.m)
            self.s=self.library.vq_session_new(self.m,context)
            if not self.s:raise MemoryError('KV cache allocation/context limit')
        except BaseException:self.close();raise
    def close(self):
        if self.s:self.library.vq_session_free(self.s);self.s=None
        if self.m:self.library.vq_close(self.m);self.m=None
        self.ptr=None
        if self.mm is not None:self.mm.close();self.mm=None
        self.f.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def reset(self):
        if not self.m:raise RuntimeError("Model closed")
        if self.s:self.library.vq_session_free(self.s)
        self.s=self.library.vq_session_new(self.m,self.context)
        if not self.s:raise MemoryError("KV reset failed")
    def begin(self,token,want_logits=True):
        if type(token)!=int or not 0<=token<self.vocab or self.library.vq_begin_ex(self.s,token,int(bool(want_logits)))!=0:raise ValueError('Cannot start token')
    def step(self,rows=64):
        if type(rows)!=int or not 1<=rows<=256:raise ValueError('Invalid row budget')
        r=self.library.vq_step(self.s,rows)
        if r<0:raise RuntimeError('Inference fault')
        return r==1
    @property
    def cursor(self):
        return tuple(getattr(self.library,'vq_'+x)(self.s) for x in ('position','layer','phase'))
    def forward(self,token,rows=256,want_logits=True):
        self.begin(token,want_logits)
        while not self.step(rows):pass
        return self.logits() if want_logits else None
    def logits(self):
        p=self.library.vq_logits(self.s)
        if not p:raise RuntimeError('Token incomplete')
        return list(p[:self.vocab])
    def greedy(self):
        p=self.library.vq_logits(self.s)
        if not p:raise RuntimeError('Token incomplete')
        return max(range(self.vocab),key=p.__getitem__)

def complete(model,prompt,limit,stops=()):
    if not prompt or type(limit)!=int or limit<1 or len(prompt)+limit-1>model.context:raise ValueError('Context or generation limit')
    for i,token in enumerate(prompt):model.forward(token,want_logits=i+1==len(prompt))
    for i in range(limit):
        t=model.greedy()
        if t in stops:return
        yield t
        if i+1<limit:model.forward(t)

def main():
    p=argparse.ArgumentParser();p.add_argument('model');p.add_argument('--context',type=int,default=1024);p.add_argument('--sha256');p.add_argument('--max-new',type=int,default=32)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument('--tokens',help='JSON array');g.add_argument('--prompt')
    p.add_argument('--tokenizer',help='Official tokenizer.json, optional tokenizers library');a=p.parse_args()
    tokenizer=None;stops=[]
    if a.prompt is not None:
        if not a.tokenizer:p.error('--prompt requires --tokenizer')
        from tokenizers import Tokenizer
        tokenizer=Tokenizer.from_file(a.tokenizer)
        # Explicit Qwen3 ChatML, no thinking mode. Reject special-token injection.
        if '<|' in a.prompt:p.error('Reserved chat marker')
        text='<|im_start|>user\n'+a.prompt+'<|im_end|>\n<|im_start|>assistant\n'
        tokens=tokenizer.encode(text,add_special_tokens=False).ids
        stops=[i for s in ('<|im_end|>','<|endoftext|>') if (i:=tokenizer.token_to_id(s)) is not None]
    else:tokens=json.loads(a.tokens)
    with Model(a.model,a.context,a.sha256) as m:
        ids=list(complete(m,tokens,a.max_new,stops))
    print(tokenizer.decode(ids) if tokenizer else json.dumps(ids))

if __name__=='__main__':main()
