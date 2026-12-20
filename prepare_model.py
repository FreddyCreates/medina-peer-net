"""Import a pinned Qwen dense model into native deterministic weights."""
import argparse,json,pathlib
from stream_pack import fetch,convert,write_atomic
from runtime import P,sha
def main():
    p=argparse.ArgumentParser();p.add_argument('repository',choices=[m['repository'] for m in json.loads((P/'models.json').read_bytes())['targets']]);p.add_argument('directory',type=pathlib.Path);p.add_argument('--bits',type=int,choices=(4,8),default=4);a=p.parse_args()
    meta=next(m for m in json.loads((P/'models.json').read_bytes())['targets'] if m['repository']==a.repository)
    root=a.directory.resolve();root.mkdir(parents=True,exist_ok=True);src=root/'checkpoint';src.mkdir(exist_ok=True);model=root/'model.vq';manifest=root/'manifest.json'
    if model.exists() and manifest.exists():
        m=json.loads(manifest.read_bytes())
        if m['repository']!=meta['repository'] or m['revision']!=meta['revision'] or m['bits']!=a.bits or m['sha256']!=sha(model):raise ValueError('Existing checkpoint differs')
    else:
        for n in ('config.json','tokenizer.json','tokenizer_config.json','model.safetensors.index.json'):fetch(src,n,meta['repository'],meta['revision'])
        m=convert(src,model,a.bits,meta['repository'],meta['revision'],delete_shards=True);write_atomic(manifest,json.dumps(m,indent=2).encode())
    print(json.dumps({'model':str(model),'manifest':str(manifest),'sha256':m['sha256'],'bytes':m['bytes']},indent=2))
if __name__=='__main__':main()
