"""Synthetic quorum ledger tests, not a claim that the real model emitted software."""
import json,pathlib,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tokenizers import Tokenizer,models
from agents import sign
from chain import public,canonical,hash_obj,initial,apply,envelope,block_id,durable_write
from runtime import sha
from software import sign_grant,publish,bundle
class Artifact(unittest.TestCase):
    def test_verified_scoped_static_publish_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);ledger=r/'blocks';ledger.mkdir()
            key=Ed25519PrivateKey.generate();keys=[Ed25519PrivateKey.generate() for _ in range(4)]
            mission={'prompt':[0],'rounds':1,'max_new':1,'context':8,'stop':[],'memory_tokens':0}
            g={'protocol':'VQCHAIN/3','authority':public(key),'model':'a'*64,'validators':[public(k) for k in keys],'mission':mission,'vocab':3}
            raw=json.dumps({'files':{'index.html':'<h1>Built artifact</h1>','app.js':'console.log(1)'}})
            tok=Tokenizer(models.WordLevel({'[UNK]':0,raw:1,'x':2},unk_token='[UNK]'));path=r/'tokenizer.json';tok.save(str(path));tsha=sha(path)
            command=sign(key,hash_obj(g),1,'deploy','builder',mission);grant=sign_grant(key,g,'builder',1,hash_obj(command),tsha)
            s=initial(g);parent=hash_obj(g)
            def append(e,n):
                nonlocal s,parent
                s=apply(g,s,e);b={'header':{'genesis':hash_obj(g),'height':n,'parent':parent,'event':e,'state':hash_obj(s)}}
                b['votes']=[{'validator':public(k),'signature':k.sign(envelope(b)).hex()} for k in keys[:3]]
                durable_write(ledger/f'{n:09}.json',canonical(b));parent=block_id(b);return b
            append(command,1)
            self.assertIsNone(publish(g,ledger,grant,path,tsha,r/'artifacts'))
            b=append({'type':'infer','round':0,'index':0,'token':1,'agent':'builder'},2)
            receipt=publish(g,ledger,grant,path,tsha,r/'artifacts')
            target=r/'artifacts'/receipt['artifact']/'files'/'index.html'
            self.assertEqual(target.read_text(),'<h1>Built artifact</h1>')
            self.assertEqual(publish(g,ledger,grant,path,tsha,r/'artifacts'),receipt)
            wrong=sign_grant(Ed25519PrivateKey.generate(),g,'builder',1,hash_obj(command),tsha)
            with self.assertRaises(Exception):publish(g,ledger,wrong,path,tsha,r/'artifacts')
            b['votes'][0]['signature']='0'*128;(ledger/'000000002.json').write_bytes(canonical(b))
            with self.assertRaises(Exception):publish(g,ledger,grant,path,tsha,r/'artifacts')
    def test_bundle_rejects_traversal_extensions_duplicates_oversize(self):
        for obj in ['{"files":{"index.html":"a","../bad.js":"x"}}','{"files":{"index.html":"a","exec.py":"x"}}','{"files":{"index.html":"a","index.html":"b"}}','{"files":{"index.html":"long"}}']:
            with self.assertRaises(ValueError):bundle(obj,3)
