import json, pathlib, struct, tempfile, unittest, os
from unittest.mock import patch
import numpy as np
from pack import layout, pack
from runtime import Model, complete

def fixture(root,bf16=False,tied=True,**overrides):
    c=dict(model_type='qwen3',architectures=['Qwen3ForCausalLM'],hidden_act='silu',
      hidden_size=12,intermediate_size=20,num_attention_heads=4,num_key_value_heads=2,head_dim=4,
      num_hidden_layers=2,vocab_size=19,max_position_embeddings=32,rms_norm_eps=1e-6,rope_theta=10000,
      tie_word_embeddings=tied,attention_bias=False)
    c.update(overrides)
    root.mkdir(exist_ok=True);(root/'config.json').write_text(json.dumps(c));rng=np.random.default_rng(123)
    raw={};head={};off=0;parts=[]
    for name,shape in layout(c)[-1]:
        a=rng.normal(0,0.2,shape).astype('float32') if len(shape)==2 else rng.uniform(0.8,1.2,shape).astype('float32')
        if bf16:
            data=(a.view('uint32')>>16).astype('<u2');a=(data.astype('uint32')<<16).view('float32')
        else:data=a.astype('<f4')
        raw[name]=a; payload=data.tobytes();parts.append(payload)
        head[name]={'dtype':'BF16' if bf16 else 'F32','shape':list(shape),'data_offsets':[off,off+len(payload)]};off+=len(payload)
    h=json.dumps(head).encode();(root/'model.safetensors').write_bytes(struct.pack('<Q',len(h))+h+b''.join(parts))
    return c,raw

def dequant(a,bits):
    if a.ndim!=2:return a
    z=np.zeros_like(a);lim=7 if bits==4 else 127
    for i in range(0,a.shape[1],32):
        b=a[:,i:i+32];scale=np.max(np.abs(b),axis=1,keepdims=True)/lim
        z[:,i:i+32]=np.rint(b/np.where(scale==0,1,scale)).clip(-lim,lim)*scale
    return z

def oracle(c,weights,tokens):
    """Independent full-sequence attention (no KV cache, no sliced projection)."""
    h,kv,hd=c['num_attention_heads'],c['num_key_value_heads'],c['head_dim']
    eps=c['rms_norm_eps'];t=len(tokens)
    def rms(x,w):return x/np.sqrt(np.mean(x*x,axis=-1,keepdims=True)+eps)*w
    def rope(x):
        angle=np.arange(t)[:,None,None]*c['rope_theta']**(-np.arange(0,hd,2)/hd)
        a,b=np.split(x,2,axis=-1)
        return np.concatenate([a*np.cos(angle)-b*np.sin(angle),b*np.cos(angle)+a*np.sin(angle)],axis=-1)
    e=weights['model.embed_tokens.weight'];x=e[tokens].astype('float64')
    for j in range(c['num_hidden_layers']):
        def w(n):return weights[f'model.layers.{j}.'+n].astype('float64')
        z=rms(x,w('input_layernorm.weight'))
        q=rope(rms((z@w('self_attn.q_proj.weight').T).reshape(t,h,hd),w('self_attn.q_norm.weight')))
        k=rope(rms((z@w('self_attn.k_proj.weight').T).reshape(t,kv,hd),w('self_attn.k_norm.weight')))
        v=(z@w('self_attn.v_proj.weight').T).reshape(t,kv,hd)
        k=np.repeat(k,h//kv,axis=1);v=np.repeat(v,h//kv,axis=1)
        scores=np.einsum('thd,shd->hts',q,k)/np.sqrt(hd)
        scores=np.where(np.tri(t,dtype=bool),scores,-np.inf)
        probs=np.exp(scores-scores.max(axis=-1,keepdims=True));probs/=probs.sum(axis=-1,keepdims=True)
        z=np.einsum('hts,shd->thd',probs,v).reshape(t,h*hd)
        x=x+z@w('self_attn.o_proj.weight').T
        z=rms(x,w('post_attention_layernorm.weight'));g=z@w('mlp.gate_proj.weight').T
        x=x+((g/(1+np.exp(-g)))*(z@w('mlp.up_proj.weight').T))@w('mlp.down_proj.weight').T
    return rms(x,weights['model.norm.weight'])@weights.get('lm_head.weight',e).T

class NativeTests(unittest.TestCase):
    def test_q4_q8_against_independent_oracle(self):
        for bits,bf16,tied in [(4,True,True),(8,False,False)]:
            with self.subTest(bits=bits),tempfile.TemporaryDirectory() as td:
                root=pathlib.Path(td);c,w=fixture(root/'src',bf16,tied);p=root/'model.vq'
                receipt=pack(root/'src',p,bits);quant={k:dequant(v,bits) for k,v in w.items()}
                tokens=[2,3,7,1];expected=oracle(c,quant,tokens)
                for budget in [1,7,256]:
                    with Model(p,8,receipt['sha256']) as m:
                        got=np.array([m.forward(t,budget) for t in tokens])
                        np.testing.assert_allclose(got,expected,atol=3e-5,rtol=3e-5)
                        self.assertEqual(m.cursor[0],4)
                        if budget==1:baseline=got
                        else:np.testing.assert_array_equal(got,baseline)
                with Model(p,8) as m:
                    output=list(complete(m,tokens,3));self.assertEqual(len(output),3)
    def test_avx2_bit_exact_full_blocks_and_tail(self):
        from runtime import engine_path
        with patch.dict(os.environ,{'MPN_ENGINE':'avx2'}):
            try: engine=engine_path()
            except ValueError as err: self.skipTest(str(err))
            if not engine.exists():self.skipTest('make avx2 not run')
        for bits,tied in ((4,True),(8,False)):
            with self.subTest(bits=bits),tempfile.TemporaryDirectory() as td:
                root=pathlib.Path(td);fixture(root/'src',tied=tied,hidden_size=48,
                  intermediate_size=73,num_attention_heads=8,num_key_value_heads=2,head_dim=8)
                p=root/'m';pack(root/'src',p,bits)
                outputs=[]
                for engine in ('scalar','avx2'):
                    with patch.dict(os.environ,{'MPN_ENGINE':engine}),Model(p,8) as m:
                        outputs.append(np.asarray([m.forward(t,7) for t in (2,3,7,1)],dtype=np.float32))
                np.testing.assert_array_equal(outputs[0].view(np.uint32),outputs[1].view(np.uint32))
    def test_bounds_and_pause(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);fixture(root/'src');p=root/'m';pack(root/'src',p,4)
            with Model(p,1) as m:
                with self.assertRaises(ValueError):m.begin(-1)
                m.begin(1)
                with self.assertRaises(ValueError):m.begin(1)
                with self.assertRaises(RuntimeError):m.logits()
                with self.assertRaises(ValueError):m.step(0)
                count=0
                while not m.step(1):count+=1
                self.assertGreater(count,100)
                with self.assertRaises(ValueError):m.begin(1)
            with self.assertRaises(ValueError):Model(p,1,'00'*32)
            p.write_bytes(p.read_bytes()[:-1])
            with self.assertRaises(ValueError):Model(p,1)
    def test_reject_wrong_model_and_duplicate_tensor(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);c,_=fixture(root/'src');c['model_type']='qwen2'
            (root/'src'/'config.json').write_text(json.dumps(c))
            with self.assertRaises(ValueError):pack(root/'src',root/'m',8)
            self.assertFalse((root/'m').exists())

if __name__=='__main__':unittest.main()
