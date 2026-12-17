"""Offline audit of the public certification receipt: signatures, model bytes, and native replay."""
import argparse,json,pathlib,time
from chain import validate_genesis,hash_obj,verify_votes,initial,check_header,block_id,Execution
from weight_store import check_file
def main():
    p=argparse.ArgumentParser();p.add_argument('receipt',type=pathlib.Path);p.add_argument('weights',type=pathlib.Path);a=p.parse_args()
    r=json.loads(a.receipt.read_bytes());chain=r['chain'];g=chain['genesis'];validate_genesis(g)
    if hash_obj(g)!=chain['genesis_id'] or g['model']!=r['model_sha256']:raise ValueError('Genesis/model mismatch')
    check_file(a.weights,g['model_data']);s=initial(g);parent=hash_obj(g);t=time.monotonic();execution=Execution(g,a.weights)
    try:
        for h,b in enumerate(chain['blocks'],1):
            verify_votes(g,b);s=check_header(g,s,parent,h,b['header'],a.weights,True,execution);parent=block_id(b)
    finally:execution.close()
    if not chain['blocks'] or len(chain['heads'])!=4:raise ValueError('No quorum evidence')
    if {x['validator'] for x in chain['heads']}!=set(g['validators']):raise ValueError('Unexpected heads')
    if any(x['state']!=s or x['head']!=parent or x['height']!=len(chain['blocks']) for x in chain['heads']):raise ValueError('Head mismatch')
    event=chain['blocks'][-1]['header']['event']
    if event['type']!='infer' or event['token']!=r['native']['token']:raise ValueError('Inference receipt mismatch')
    print(json.dumps({'verified':True,'genesis':hash_obj(g),'height':len(chain['blocks']),'head':parent,'model':g['model'],'token':event['token'],'votes':len(chain['blocks'][-1]['votes']),'replayed_seconds':time.monotonic()-t},indent=2))
if __name__=='__main__':main()
