import json,pathlib,struct,tempfile,unittest
from pack import pack
from stream_pack import convert
from test_runtime import fixture
class Streaming(unittest.TestCase):
    def test_shards_resume_and_exact_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);src=r/'src';fixture(src,bf16=True,tied=False)
            ref=r/'ref.vq';pack(src,ref,4)
            raw=(src/'model.safetensors').read_bytes();n=struct.unpack_from('<Q',raw)[0];hdr=json.loads(raw[8:8+n]);mapping={}
            names=list(hdr);splits=[names[::2],names[1::2]]
            for i,keys in enumerate(splits):
                name=f'model-{i}.safetensors';modified={};parts=[];cursor=0
                for k in keys:
                    h=hdr[k];a,b=h['data_offsets'];x=raw[8+n+a:8+n+b];modified[k]={**h,'data_offsets':[cursor,cursor+len(x)]};cursor+=len(x);parts.append(x);mapping[k]=name
                head=json.dumps(modified).encode();(src/name).write_bytes(struct.pack('<Q',len(head))+head+b''.join(parts))
            (src/'model.safetensors').unlink()
            (src/'model.safetensors.index.json').write_text(json.dumps({'weight_map':mapping}))
            missing=src/'model-1.safetensors';saved=missing.read_bytes();missing.unlink();out=r/'stream.vq'
            with self.assertRaises(FileNotFoundError):convert(src,out)
            missing.write_bytes(saved)
            result=convert(src,out);self.assertEqual(ref.read_bytes(),out.read_bytes());self.assertEqual(len(result['source_sha256']),4)
