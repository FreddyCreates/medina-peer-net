"""Real local HTTP, signed VQCHAIN/3 ledger and durable fault tests.
No funds, public network or model intelligence are exercised.
"""
import base64,datetime,hashlib,json,os,pathlib,socket,sqlite3,ssl,subprocess,sys,tempfile,threading,time,unittest,urllib.error,urllib.request
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chain import canonical,hash_obj,public,initialize,initial,apply,block_id,envelope,durable_write
from agents import sign
from pack import pack
from test_runtime import fixture
from compute_gateway import Gateway,API,b58encode,coffer_message,coffer_signed,grant_message,invocation,public_ip,internet_url,pinned_ips,route_config,dispatch_route,read_bounded,Refused

def signed(key,name,message):
    return {name:message,'signature':b58encode(key.sign(canonical(message)))}
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def wait_port(p,timeout=10):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        try:
            with socket.create_connection(('127.0.0.1',p),.1):return
        except OSError:time.sleep(.05)
    raise RuntimeError('local server not ready')
class ChainFixture:
    def __init__(self,root):
        self.root=root;fixture(root/'source');model=root/'model';pack(root/'source',model,4)
        self.owner=Ed25519PrivateKey.generate();self.delegate=Ed25519PrivateKey.generate()
        self.mission={'prompt':[0],'rounds':1,'max_new':2,'context':8,'stop':[],'memory_tokens':0}
        self.base=root/'chain';initialize(self.base,model,self.mission,public(self.owner));self.g=json.loads((self.base/'genesis.json').read_bytes())
        self.keys=[Ed25519PrivateKey.from_private_bytes((self.base/'validators'/str(i)/'key').read_bytes()) for i in range(4)]
        self.s=initial(self.g);self.head=hash_obj(self.g);self.height=0
        self.deployment=self.append('deploy')
    def append(self,op):
        event=sign(self.owner,hash_obj(self.g),self.s['nonce']+1,op,'builder',self.mission if op in ('deploy','renew') else None)
        self.s=apply(self.g,self.s,event);self.height+=1
        b={'header':{'genesis':hash_obj(self.g),'height':self.height,'parent':self.head,'event':event,'state':hash_obj(self.s)}}
        b['votes']=[{'validator':public(k),'signature':k.sign(envelope(b)).hex()} for k in self.keys[:3]]
        durable_write(self.base/'blocks'/f'{self.height:09}.json',canonical(b));self.head=block_id(b);return hash_obj(event)
    def grant(self,route,nonce='one',calls=2,limit=512,ttl=60,tenant=None,delegate=None,signer=None):
        t=int(time.time());msg=grant_message(hash_obj(self.g),'builder',tenant or route['tenant'],self.deployment,b58encode(bytes.fromhex(public(delegate or self.delegate))),route,nonce,t,t+ttl,calls,limit)
        return signed(signer or self.owner,'grant',msg)
    def request(self,g,ident='op1',op='execute',signer=None):
        return signed(signer or self.delegate,'request',invocation(hash_obj(g['grant']),op,ident))
    def revoke(self,g):return signed(self.owner,'revoke',{'domain':'MEDINA/1:compute-revoke','genesis':hash_obj(self.g),'grant':hash_obj(g['grant'])})

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.r=pathlib.Path(self.tmp.name);self.f=ChainFixture(self.r);self.calls=[]
        self.route={'id':'internet','tenant':'teamA','kind':'internet-get','target':'https://example.com/document','limit':256}
        def transport(route,tokens,limit):self.calls.append(route);return b'actual fixture payload','text/plain'
        self.gw=Gateway(self.f.g,self.f.base/'blocks',self.r/'journal.sqlite',[self.route],transport=transport)
    def tearDown(self):self.tmp.cleanup()
    def test_scope_receipts_quota_revoke_and_ledger_rollback(self):
        f=self.f;grant=f.grant(self.route);req=f.request(grant)
        a=self.gw.use(grant,req);self.assertEqual(a['state'],'committed');self.assertEqual(len(self.calls),1)
        self.assertEqual(base64.b64decode(a['body_base64']),b'actual fixture payload');self.assertEqual(a['receipt']['body_sha256'],hashlib.sha256(b'actual fixture payload').hexdigest())
        self.assertEqual(self.gw.use(grant,req),a);self.assertEqual(self.gw.use(grant,f.request(grant,op='receipt')),a);self.assertEqual(len(self.calls),1)
        self.assertEqual(self.gw.use(grant,f.request(grant,'op2'))['state'],'committed')
        with self.assertRaises(Refused):self.gw.use(grant,f.request(grant,'op3'))
        with self.assertRaises(Refused):self.gw.use(grant,f.request(grant,'op9',signer=Ed25519PrivateKey.generate()))
        for bad in [f.grant(self.route,nonce='foreign',tenant='teamB'),f.grant(self.route,nonce='badkey',signer=Ed25519PrivateKey.generate()),f.grant(self.route,nonce='expired',ttl=-1),f.grant(self.route,nonce='long',ttl=901)]:
            with self.assertRaises(Refused):self.gw.use(bad,f.request(bad))
        never=f.grant(self.route,nonce='never');self.gw.revoke(f.revoke(never))
        with self.assertRaises(Refused):self.gw.use(never,f.request(never))
        self.gw.revoke(f.revoke(grant))
        with self.assertRaises(Refused):self.gw.use(grant,req)
        active=f.grant(self.route,nonce='active')
        f.append('pause')
        with self.assertRaises(Refused):self.gw.use(active,f.request(active))
        paused=f.base/'blocks'/'000000002.json';held=paused.read_bytes();paused.unlink()
        with self.assertRaisesRegex(Refused,'stale or forked ledger'):self.gw.use(active,f.request(active))
        paused.write_bytes(held)
        f.append('resume');self.assertEqual(self.gw.use(active,f.request(active))['state'],'committed')
        self.assertEqual(len(self.calls),3)
    def test_coffer_exact_utf8_signature_compat_and_pending_denial(self):
        g=self.f.grant(self.route);msg=g['grant'];address=b58encode(bytes.fromhex(public(self.f.owner)))
        self.assertEqual(coffer_message(msg)['message'].encode('utf-8'),canonical(msg))
        self.assertEqual(coffer_signed('grant',msg,{'signature':g['signature'],'format':'ed25519'},address),g)
        for response in [{'status':'pending','request_id':'fixture'}, {'signature':g['signature'],'status':'pending'}, {'signature':'bad'}]:
            with self.assertRaises(Refused):coffer_signed('grant',msg,response,address)
        with self.assertRaises(Refused):coffer_signed('grant',{**msg,'tenant':'other'},{'signature':g['signature']},address)
    def test_unknown_fence_restart_no_retry(self):
        f=self.f;g=f.grant(self.route);req=f.request(g)
        def broken(*_):self.calls.append('dispatch');raise ConnectionError('response lost')
        self.gw.transport=broken
        self.assertEqual(self.gw.use(g,req)['state'],'uncertain')
        rebound=Gateway(f.g,f.base/'blocks',self.r/'journal.sqlite',[self.route],transport=broken)
        self.assertEqual(rebound.use(g,req)['state'],'uncertain');self.assertEqual(rebound.use(g,f.request(g,op='receipt'))['state'],'uncertain')
        with self.assertRaisesRegex(Refused,'unresolved'):rebound.use(g,f.request(g,'fresh'))
        self.assertEqual(len(self.calls),1)
    def test_route_ssrf_and_body_denial(self):
        for ip in ['127.0.0.1','10.0.0.1','169.254.169.254','::1','::ffff:8.8.8.8','224.0.0.1','192.0.2.1','0.0.0.0','2001:db8::1','2002:0808:0808::1','64:ff9b::7f00:1','64:ff9b:1::7f00:1']:
            self.assertFalse(public_ip(ip),ip)
        self.assertTrue(public_ip('8.8.8.8'))
        for url in ['http://example.com','https://127.0.0.1/a','https://x.local/a','https://foo:bar@example.com/','https://example.com:444/','https://example.com?a=b','https://example.com/#x','https://example.com/\r\nX']:
            with self.assertRaises(Refused):internet_url(url)
        with patch('compute_gateway.socket.getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('8.8.8.8',443)),(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]):
            with self.assertRaises(Refused):pinned_ips('example.com')
        with self.assertRaises(Refused):route_config({**self.route,'kind':'vlaptop-observe','target':'http://127.0.0.1:8789/v1/vcomp/shell'})
    def test_route_uniqueness_and_revocation_during_dispatch(self):
        f=self.f;g=f.grant(self.route)
        with self.assertRaises(Refused):Gateway(f.g,f.base/'blocks',self.r/'duplicate.sqlite',[self.route,{**self.route,'tenant':'teamB'}])
        r={'id':'seatA','tenant':'teamA','kind':'vlaptop-observe','target':'http://127.0.0.1:8789/v1/screen/see','limit':256}
        with self.assertRaises(Refused):Gateway(f.g,f.base/'blocks',self.r/'duplicate-seat.sqlite',[r,{**r,'id':'seatB','tenant':'teamB'}])
        def revoke_inflight(*_):
            self.gw.revoke(f.revoke(g));self.calls.append('admitted');return b'private', 'text/plain'
        self.gw.transport=revoke_inflight
        self.assertEqual(self.gw.use(g,f.request(g)),{'state':'withheld','request_id':'op1'})
        with self.assertRaises(Refused):self.gw.use(g,f.request(g,op='receipt'))
        with sqlite3.connect(self.r/'journal.sqlite') as db:self.assertEqual(db.execute('SELECT state FROM operations').fetchone()[0],'committed')
        self.assertEqual(len(self.calls),1)
    def test_http_signed_admission_and_concurrent_fence(self):
        f=self.f;p=port();server=ThreadingHTTPServer(('127.0.0.1',p),API);server.gateway=self.gw;thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        gate=threading.Event();entered=threading.Event()
        def slow(*_):self.calls.append('entered');entered.set();gate.wait(3);return b'bounded','text/plain'
        self.gw.transport=slow;g=f.grant(self.route);req=f.request(g)
        def send(body):
            request=urllib.request.Request(f'http://127.0.0.1:{p}/v1/compute',data=canonical(body),headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(request,timeout=5) as resp:return json.load(resp)
        done=[]
        try:
            t=threading.Thread(target=lambda:done.append(send({'grant':g,'request':req})));t.start();self.assertTrue(entered.wait(3))
            self.assertEqual(send({'grant':g,'request':req})['state'],'uncertain');self.assertEqual(len(self.calls),1)
            gate.set();t.join(5);self.assertEqual(done[0]['state'],'committed')
            self.assertEqual(send({'grant':g,'request':req}),done[0]);self.assertEqual(len(self.calls),1)
            with self.assertRaises(urllib.error.HTTPError) as e:send({'grant':g,'request':f.request(g,'wrong',signer=Ed25519PrivateKey.generate())})
            self.assertEqual(e.exception.code,403)
        finally:gate.set();server.shutdown();server.server_close()
    def test_real_tls_transport_pinned_hostname_and_response_bounds(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.x509.oid import NameOID
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'example.com')]);now=datetime.datetime.now(datetime.timezone.utc)
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('example.com')]),critical=False).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(key,hashes.SHA256())
        cp=self.r/'test-cert.pem';kp=self.r/'test-key.pem';cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM));kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                if self.path=='/redirect':self.send_response(302);self.send_header('Location','http://127.0.0.1/');self.end_headers();return
                payload=b'x'*300 if self.path=='/big' else b'public fixture'
                self.send_response(200);self.send_header('Content-Type','text/plain');self.send_header('Content-Length',str(len(payload)))
                if self.path=='/encoded':self.send_header('Content-Encoding','gzip')
                self.end_headers();self.wfile.write(payload)
        server=ThreadingHTTPServer(('127.0.0.1',0),Fixture);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cp,kp);server.socket=tls.wrap_socket(server.socket,server_side=True);threading.Thread(target=server.serve_forever,daemon=True).start()
        original=socket.create_connection;context=ssl.create_default_context(cafile=str(cp));pinned=[]
        def controlled(addr,timeout):
            self.assertEqual(addr,('8.8.8.8',443));pinned.append(addr);return original(('127.0.0.1',server.server_port),timeout)
        try:
            with patch('compute_gateway.pinned_ips',return_value=['8.8.8.8']),patch('compute_gateway.socket.create_connection',side_effect=controlled),patch('compute_gateway.ssl.create_default_context',return_value=context):
                self.assertEqual(dispatch_route({**self.route,'target':'https://example.com/ok'},{},256),(b'public fixture','text/plain'))
                for path in ['/redirect','/big','/encoded']:
                    with self.assertRaises(Refused):dispatch_route({**self.route,'target':'https://example.com'+path},{},256)
                with self.assertRaises(ssl.SSLCertVerificationError):dispatch_route({**self.route,'target':'https://other.example/ok'},{},256)
                self.assertEqual(len(pinned),5)
        finally:server.shutdown();server.server_close()
    def test_real_gateway_process_kill_after_remote_admission(self):
        entered=threading.Event();release=threading.Event();hits=[]
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                hits.append(self.path);entered.set();release.wait(8)
                payload=b'{}'
                try:self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
                except OSError:pass
        upstream=ThreadingHTTPServer(('127.0.0.1',0),Fixture);threading.Thread(target=upstream.serve_forever,daemon=True).start()
        route={'id':'seat','tenant':'teamA','kind':'vlaptop-observe','target':f'http://127.0.0.1:{upstream.server_port}/v1/screen/see','limit':256}
        paths=self.r/'routes.json';paths.write_bytes(canonical([route]));p=port();journal=self.r/'real-process.sqlite'
        args=[sys.executable,'compute_gateway.py',str(self.f.base/'genesis.json'),str(self.f.base/'blocks'),str(journal),str(paths),'--port',str(p),'--standalone-review']
        env={**os.environ,'MPN_VLAPTOP_OBSERVER_seat':'fixture-observer-token-not-live-00000000000'}
        g=self.f.grant(route,nonce='process');req=self.f.request(g)
        def send(req):
            request=urllib.request.Request(f'http://127.0.0.1:{p}/v1/compute',data=canonical({'grant':g,'request':req}),headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(request,timeout=8) as response:return json.load(response)
        first=None;second=None
        def first_request():
            try:send(req)
            except OSError:pass
        try:
            first=subprocess.Popen(args,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);wait_port(p)
            worker=threading.Thread(target=first_request,daemon=True);worker.start();self.assertTrue(entered.wait(4))
            first.kill();first.wait(3);self.assertEqual(first.returncode,-9);release.set();worker.join(4)
            second=subprocess.Popen(args,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);wait_port(p)
            self.assertEqual(send(req)['state'],'uncertain')
            with self.assertRaises(urllib.error.HTTPError):send(self.f.request(g,'newid'))
            self.assertEqual(hits,['/v1/screen/see'])
        finally:
            release.set()
            for proc in (first,second):
                if proc is not None and proc.poll() is None:proc.terminate();proc.wait(5)
            upstream.shutdown();upstream.server_close()
    @unittest.skipUnless(os.environ.get('MPN_TEST_VLAPTOP_CHECKOUT'),'actual separate governed vLaptop checkout optional')
    def test_actual_governed_vlaptop_process(self):
        p=port();token='fixture-observer-token-not-live-0000000000'
        env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','VLAPTOP_OPERATOR_TOKEN':'fixture-operator-token-not-live-000000000000','VLAPTOP_OBSERVER_TOKEN':token,'VLAPTOP_STATE':str(self.r/'seat.sqlite'),'VLAPTOP_PORT':str(p),'VLAPTOP_SEAT':'fixture'}
        process=subprocess.Popen([sys.executable,'-m','vlaptop.governed'],cwd=os.environ['MPN_TEST_VLAPTOP_CHECKOUT'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            wait_port(p);route={'id':'seat','tenant':'teamA','kind':'vlaptop-observe','target':f'http://127.0.0.1:{p}/v1/screen/see','limit':262144}
            gw=Gateway(self.f.g,self.f.base/'blocks',self.r/'screen.sqlite',[route],{'seat':token});g=self.f.grant(route,nonce='seat',calls=1,limit=262144)
            out=gw.use(g,self.f.request(g));self.assertEqual(out['state'],'committed')
            frame=json.loads(base64.b64decode(out['body_base64']));self.assertEqual(frame['mime'],'image/jpeg');self.assertEqual(frame['frame'],{'w':320,'h':184});self.assertTrue(base64.b64decode(frame['jpeg_b64']).startswith(b'\xff\xd8'))
            self.assertEqual(gw.use(g,self.f.request(g)),out)
        finally:process.terminate();process.wait(5);process.stderr.close()
if __name__=='__main__':unittest.main()
