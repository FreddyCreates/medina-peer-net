"""Acquire pinned open-weight model artifacts, never use a hosted model endpoint."""
import argparse,json,pathlib
from huggingface_hub import snapshot_download
p=argparse.ArgumentParser();p.add_argument('size',choices=['4b','8b']);p.add_argument('dir',type=pathlib.Path)
a=p.parse_args()
m=json.loads((pathlib.Path(__file__).parent/'models.json').read_text())['targets'][0 if a.size=='4b' else 1]
snapshot_download(m['repository'],revision=m['revision'],local_dir=a.dir,allow_patterns=['config.json','*.safetensors','*.safetensors.index.json','tokenizer.json','tokenizer_config.json','LICENSE','README.md'])
(a.dir/'revision.txt').write_text(m['revision']+'\n')
print(m)
