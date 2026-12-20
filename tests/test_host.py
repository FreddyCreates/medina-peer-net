import json,pathlib,socket,subprocess,sys,tempfile,time,unittest,urllib.request,urllib.error,os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agents import sign
from chain import public,hash_obj
from host import Host,API
from node import rpc,network_tick
from pack import pack
from runtime import sha
from test_runtime import fixture
from http.server import ThreadingHTTPServer
import threading

def ports():
    for base in range(19000,25000,5):
        socks=[]
        try:
            for i in range(4):
                s=socket.socket();s.bind(('127.0.0.1',base+i));socks.append(s)
            return base
        except OSError:pass
        finally:
            for s in socks:s.close()
    raise RuntimeError('No ports')

class HostTest(unittest.TestCase):
    def test_host_auth_recovery_and_durable_agent(self):
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);fixture(r/'src');model=r/'model';pack(r/'src',model,4)
            operator=Ed25519PrivateKey.generate();base=ports();h=None;server=None
            def start():
                nonlocal h,server
                h=Host(r/'data',model,sha(model),port=base,context=8,authority=public(operator))
                server=ThreadingHTTPServer(('127.0.0.1',0),API);server.host=h;server.token='test-only-token'
                threading.Thread(target=server.serve_forever,daemon=True).start();h.worker=threading.Thread(target=h.run,daemon=True);h.worker.start()
            def request(path,event=None,auth=True):
                headers={'Authorization':'Bearer test-only-token'} if auth else {}
                if event is not None:headers['Content-Type']='application/json'
                req=urllib.request.Request('http://127.0.0.1:'+str(server.server_port)+path,data=json.dumps(event).encode() if event is not None else None,headers=headers)
                with urllib.request.urlopen(req,timeout=3) as res:return json.load(res)
            def wait(check):
                until=time.monotonic()+15
                while time.monotonic()<until:
                    try:
                        v=check()
                        if v:return v
                    except (OSError,urllib.error.HTTPError):pass
                    time.sleep(.15)
                raise AssertionError('Timeout: '+str(h.status()))
            def shutdown():
                server.shutdown();server.server_close();h.close()
            try:
                start();st=wait(lambda:request('/readyz'));genesis=st['genesis']
                self.assertEqual(st['validators'],4)
                with self.assertRaises(urllib.error.HTTPError) as e:request('/private/state',auth=False)
                self.assertEqual(e.exception.code,401)
                m={'prompt':[1,2],'rounds':1,'max_new':2,'context':8,'stop':[],'memory_tokens':2}
                cmd=sign(operator,genesis,1,'deploy','builder',m)
                self.assertEqual(request('/private/command',cmd)['status'],'pending')
                wait(lambda:request('/private/command/1')['status']=='confirmed')
                wait(lambda:request('/private/state')['state']['agents'].get('builder',{}).get('status')=='complete')
                self.assertEqual(request('/private/command',cmd)['status'],'confirmed')
                h.procs[3].kill();h.procs[3].wait()
                wait(lambda:h.procs[3].poll() is None and request('/readyz')['reachable']==4)
                height=request('/readyz')['height'];shutdown();h=None
                start();st=wait(lambda:request('/readyz'));self.assertEqual(st['genesis'],genesis);self.assertEqual(st['height'],height)
                state=request('/private/state')['state'];self.assertEqual(len(state['agents']['builder']['last_result']),2)
            finally:
                if h:shutdown()
