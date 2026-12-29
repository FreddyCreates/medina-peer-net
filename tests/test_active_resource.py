"""Actual two-worker integration and killed gateway recovery, local only."""
import base64,json,os,pathlib,socket,sqlite3,subprocess,sys,tempfile,threading,time,unittest,urllib.request
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from chain import canonical,hash_obj,public
from active_state import ActiveState
from active_resource import initialize_namespace,delegate,revoke
from compute_gateway import Gateway,active_grant_message,active_invocation,b58encode,grant_message,invocation
from test_compute_gateway import ChainFixture,signed,port,wait_port

# Keys are fresh fixtures only; process signs exact current grant/ticket
# from the private temp file, then performs the same HTTP entrypoint.
WORKER='''
import sys,json,pathlib,urllib.request,urllib.error
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chain import canonical,hash_obj
from compute_gateway import active_invocation,b58encode
spec=json.loads(pathlib.Path(sys.argv[1]).read_bytes())
key=Ed25519PrivateKey.from_private_bytes(pathlib.Path(sys.argv[2]).read_bytes())
ticket=spec['ticket'];grant=spec['grant'];msg=active_invocation(hash_obj(grant['grant']),spec['mode'],ticket['op_id'],ticket)
if spec['mode']=='recover':
 auth=spec['authorization'];msg={'domain':'MEDINA/4:receipt-recovery-request','authorization':hash_obj(auth['recovery'])}
 body={'grant':grant,'ticket':ticket,'authorization':auth,'request':{'request':msg,'signature':b58encode(key.sign(canonical(msg)))}}
else:body={'grant':grant,'ticket':ticket,'request':{'request':msg,'signature':b58encode(key.sign(canonical(msg)))}}
try:
 r=urllib.request.Request(sys.argv[3],data=canonical(body),headers={'Content-Type':'application/json'})
 with urllib.request.urlopen(r,timeout=14) as response: print(json.dumps({'http':response.status,'body':json.load(response)}),flush=True)
except urllib.error.HTTPError as e:print(json.dumps({'http':e.code,'body':json.load(e)}),flush=True)
'''

class Combined(unittest.TestCase):
    def setup_case(self):
        self.tmp=tempfile.TemporaryDirectory();self.r=pathlib.Path(self.tmp.name);self.f=ChainFixture(self.r)
        self.a,self.b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        self.db=self.r/'joint.sqlite';self.active=ActiveState(self.db,b'k'*32);os.chmod(self.db,0o600)
        self.ns=initialize_namespace(self.active);self.active.create('builder',{'work':'receipt recovery'})
        self.active.handoff('builder',public(self.a),0,60000);self.epoch=1
        self.entered=threading.Event();self.release=threading.Event();self.hits=[]
        outer=self
        class Upstream(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                outer.hits.append(self.path);outer.entered.set();outer.release.wait(12)
                payload=canonical({'ok':True,'mime':'image/jpeg','jpeg_b64':base64.b64encode(b'\xff\xd8\x00\xff\xd9').decode(),'frame':{'w':320,'h':184}})
                try:
                    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
                except OSError:pass
        self.upstream=ThreadingHTTPServer(('127.0.0.1',0),Upstream);threading.Thread(target=self.upstream.serve_forever,daemon=True).start()
        self.route={'id':'fixture','tenant':'teamA','kind':'vlaptop-observe','target':f'http://127.0.0.1:{self.upstream.server_port}/v1/screen/see','limit':1024}
        routes=self.r/'routes.json';routes.write_bytes(canonical([self.route]));self.port=port();self.url=f'http://127.0.0.1:{self.port}/v1/compute'
        self.env={**os.environ,'MPN_VLAPTOP_OBSERVER_fixture':'fixture-not-a-live-wallet-secret-0000000000'}
        self.args=[sys.executable,'compute_gateway.py',str(self.f.base/'genesis.json'),str(self.f.base/'blocks'),str(self.db),str(routes),'--port',str(self.port),'--active-namespace',self.ns]
        self.workers=[];self.gateway=None
    def start(self):
        self.gateway=subprocess.Popen(self.args,env=self.env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);wait_port(self.port)
    def grant(self,who,nonce):
        now=int(time.time());msg=active_grant_message(self.ns,hash_obj(self.f.g),'builder','teamA',self.f.deployment,b58encode(bytes.fromhex(public(who))),self.route,nonce,now,now+120,4,4096)
        return signed(self.f.owner,'grant',msg)
    def ticket(self,g,who,op_id,mode,limit=1024):
        return delegate(self.active,'builder',public(who),self.epoch,hash_obj(g['grant']),hash_obj(self.route),op_id,mode,limit,55000)
    def worker(self,g,t,who,mode,authorization=None):
        idx=len(self.workers);spec=self.r/f'spec{idx}.json';key=self.r/f'worker{idx}.key'
        spec.write_bytes(canonical({'grant':g,'ticket':t,'mode':mode,'authorization':authorization}))
        with os.fdopen(os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(who.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        p=subprocess.Popen([sys.executable,'-c',WORKER,str(spec),str(key),self.url.replace('/v1/compute','/v1/recover') if mode=='recover' else self.url],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.workers.append(p);return p
    def result(self,p):
        out,err=p.communicate(timeout=15);self.assertEqual(p.returncode,0,err);return json.loads(out)
    def handoff(self):
        self.active.handoff('builder',public(self.b),1,60000);self.epoch=2
    def teardown_case(self):
        self.release.set()
        for p in self.workers:
            if p.poll() is None:p.kill()
            p.communicate(timeout=5)
        if self.gateway and self.gateway.poll() is None:self.gateway.terminate();self.gateway.wait(5)
        self.upstream.shutdown();self.upstream.server_close();self.active.close();self.tmp.cleanup()
    def wait_state(self,state):
        until=time.monotonic()+10
        while time.monotonic()<until:
            with sqlite3.connect(self.db) as c:
                r=c.execute('SELECT state FROM active_resource_dispatch').fetchone()
                if r and r[0]==state:return
            time.sleep(.05)
        self.fail('operation state did not arrive')
    def test_actual_worker_lost_response_handoff_exact_committed_receipt(self):
        self.setup_case()
        try:
            self.start();g=self.grant(self.a,'original');t=self.ticket(g,self.a,'one','execute')
            first=self.worker(g,t,self.a,'execute');self.assertTrue(self.entered.wait(4))
            first.kill();first.wait(3);self.assertEqual(first.returncode,-9)
            self.handoff()
            old=self.result(self.worker(g,t,self.a,'execute'));self.assertEqual(old['http'],403)
            # New host cannot execute the prior owner's original delegate grant.
            illicit=self.ticket(g,self.b,'one','execute')
            self.assertEqual(self.result(self.worker(g,illicit,self.b,'execute'))['http'],403)
            receipt_t=self.ticket(g,self.b,'one','receipt')
            pending=self.result(self.worker(g,receipt_t,self.b,'receipt'))
            self.assertEqual(pending,{'http':200,'body':{'state':'uncertain','request_id':'one'}})
            self.release.set();self.wait_state('committed')
            with sqlite3.connect(self.db) as c:
                rec,raw=c.execute('SELECT receipt,body FROM operations').fetchone()
            committed=self.result(self.worker(g,receipt_t,self.b,'receipt'))
            self.assertEqual(committed['http'],200)
            self.assertEqual(committed['body']['receipt'],json.loads(rec));self.assertEqual(base64.b64decode(committed['body']['body_base64']),raw)
            self.assertEqual(committed['body']['receipt']['epoch'],1);self.assertEqual(committed['body']['receipt']['host'],public(self.a))
            self.assertEqual(committed['body']['receipt']['active_namespace'],self.ns)
            # Receipt-only current delegation has a ceiling and may be revoked.
            tiny=self.ticket(g,self.b,'one','receipt',limit=1)
            self.assertEqual(self.result(self.worker(g,tiny,self.b,'receipt'))['http'],403)
            self.assertEqual(self.result(self.worker(g,receipt_t,self.a,'receipt'))['http'],403)
            revoke(self.active,receipt_t);self.assertEqual(self.result(self.worker(g,receipt_t,self.b,'receipt'))['http'],403)
            # Fresh grant and same logical operation cannot cause duplicate dispatch.
            new=self.grant(self.b,'fresh');fresh=self.ticket(new,self.b,'one','execute')
            self.assertEqual(self.result(self.worker(new,fresh,self.b,'execute'))['http'],403)
            self.assertEqual(self.hits,['/v1/screen/see'])
        finally:self.teardown_case()
    def test_actual_gateway_kill_restart_uncertain_blocks_all_new_egress(self):
        self.setup_case()
        try:
            self.start();g=self.grant(self.a,'original');t=self.ticket(g,self.a,'one','execute')
            first=self.worker(g,t,self.a,'execute');self.assertTrue(self.entered.wait(4))
            self.gateway.kill();self.gateway.wait(3);self.assertEqual(self.gateway.returncode,-9)
            first.kill();first.wait(3);self.release.set();self.handoff();self.start()
            receipt_t=self.ticket(g,self.b,'one','receipt')
            got=self.result(self.worker(g,receipt_t,self.b,'receipt'))
            self.assertEqual(got,{'http':200,'body':{'state':'uncertain','request_id':'one'}})
            fresh=self.grant(self.b,'fresh');fresh_t=self.ticket(fresh,self.b,'two','execute')
            self.assertEqual(self.result(self.worker(fresh,fresh_t,self.b,'execute'))['http'],403)
            self.assertEqual(self.hits,['/v1/screen/see'])
            with sqlite3.connect(self.db) as c:
                self.assertEqual(c.execute('SELECT COUNT(*) FROM operations').fetchone()[0],1)
                self.assertEqual(c.execute('SELECT state FROM active_resource_dispatch').fetchone()[0],'pending')
        finally:self.teardown_case()
    def test_integrated_journal_rejects_unbound_legacy_and_wrong_namespace(self):
        self.setup_case()
        try:
            with self.assertRaises(ValueError):Gateway(self.f.g,self.f.base/'blocks',self.db,[self.route])
            with self.assertRaises(ValueError):Gateway(self.f.g,self.f.base/'blocks',self.db,[self.route],active_namespace='f'*64)
            gw=Gateway(self.f.g,self.f.base/'blocks',self.db,[self.route],active_namespace=self.ns)
            now=int(time.time());legacy=grant_message(hash_obj(self.f.g),'builder','teamA',self.f.deployment,b58encode(bytes.fromhex(public(self.a))),self.route,'legacy',now,now+60,1,1024)
            old=signed(self.f.owner,'grant',legacy)
            with self.assertRaises(ValueError):gw.use(old,signed(self.a,'request',invocation(hash_obj(legacy),'execute','one')))
            self.assertFalse(self.hits)
        finally:self.teardown_case()

if __name__=='__main__':unittest.main()
