"""Operator-side CLI. Authority private key never crosses the network."""
import argparse,json,os,pathlib,urllib.request,urllib.parse
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agents import sign,validate_mission
from chain import hash_obj
from runtime import sha
from software import sign_grant
from tokenizers import Tokenizer
def request(base,path,event=None,private=False):
    parsed=urllib.parse.urlsplit(base)
    if parsed.scheme!='https' and not (parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','localhost','::1')):raise ValueError('Use HTTPS or loopback')
    if parsed.username or parsed.password or parsed.query or parsed.fragment:raise ValueError('Invalid base URL')
    headers={}
    if private:
        token=os.environ.get('MPN_ADMIN_TOKEN')
        if not token:raise ValueError('MPN_ADMIN_TOKEN required')
        headers['Authorization']='Bearer '+token
    if event is not None:headers['Content-Type']='application/json'
    req=urllib.request.Request(base.rstrip('/')+path,data=json.dumps(event).encode() if event is not None else None,headers=headers)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*_):return None
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=30) as res:return json.load(res)
def mission(tokenizer,prompt,context,max_new,rounds,memory_tokens,software=False,thinking=False):
    if '<|' in prompt:raise ValueError('Reserved chat marker')
    if software:
        prompt='Build the requested static website. Output only one valid JSON object, no markdown or commentary: {"files":{"index.html":"...","app.js":"...","style.css":"..."}}. Include index.html and any referenced files. No external requests or secrets. Request: '+prompt
    text='<|im_start|>user\n'+prompt+'<|im_end|>\n<|im_start|>assistant\n'
    if thinking:text+='<think>\n'
    elif software:text+='<think>\n\n</think>\n\n'
    return {'prompt':tokenizer.encode(text,add_special_tokens=False).ids,'rounds':rounds,'max_new':max_new,'context':context,'stop':[x for name in ('<|im_end|>','<|endoftext|>') if (x:=tokenizer.token_to_id(name)) is not None],'memory_tokens':memory_tokens}
def main():
    p=argparse.ArgumentParser();p.add_argument('--url',default='http://127.0.0.1:8080');sub=p.add_subparsers(dest='op',required=True)
    sub.add_parser('status');sub.add_parser('state')
    for action in ('pause','resume','cancel','deploy','renew','build'):
        c=sub.add_parser(action);c.add_argument('agent');c.add_argument('--key',required=True,type=pathlib.Path)
        if action in ('deploy','renew','build'):
            c.add_argument('--prompt',required=True);c.add_argument('--tokenizer',required=True,type=pathlib.Path);c.add_argument('--context',type=int,default=512);c.add_argument('--max-new',type=int,default=384);c.add_argument('--rounds',type=int,default=1);c.add_argument('--memory-tokens',type=int,default=0);c.add_argument('--thinking',action='store_true')
    a=p.parse_args();status=request(a.url,'/status')
    if a.op=='status':result=status
    elif a.op=='state':result=request(a.url,'/private/state',private=True)
    else:
        if not status['ready']:raise ValueError('Quorum not ready')
        state=request(a.url,'/private/state',private=True)['state'];nonce=state['nonce']+1
        m=None;key=Ed25519PrivateKey.from_private_bytes(a.key.read_bytes())
        if a.op in ('deploy','renew','build'):
            if sha(a.tokenizer)!=status.get('tokenizer_sha256'):raise ValueError('Tokenizer digest differs from host')
            tok=Tokenizer.from_file(str(a.tokenizer));m=mission(tok,a.prompt,a.context,a.max_new,a.rounds,a.memory_tokens,a.op=='build',a.thinking)
            validate_mission(m,status['vocab'],status['context'])
        op='deploy' if a.op=='build' else a.op
        e=sign(key,status['genesis'],nonce,op,a.agent,m)
        result={'command':request(a.url,'/private/command',e,True)}
        if a.op=='build':
            g=request(a.url,'/genesis')
            if hash_obj(g)!=status['genesis']:raise ValueError('Genesis digest mismatch')
            grant=sign_grant(key,g,a.agent,nonce,hash_obj(e),sha(a.tokenizer))
            result['grant']=request(a.url,'/private/grant',grant,True)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
