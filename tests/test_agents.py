import json,pathlib,socket,subprocess,sys,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agents import sign
from chain import initialize,hash_obj,public
from node import replicate,network_tick,rpc
from pack import pack
from supervisor import connect,submit,step
from test_runtime import fixture
class AgentNetwork(unittest.TestCase):
    def test_signed_multi_agent_lifecycle_and_replay(self):
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);fixture(r/'src');model=r/'m';pack(r/'src',model,4)
            mission={'prompt':[1,2],'rounds':1,'max_new':1,'context':8,'stop':[],'memory_tokens':2}
            operator=Ed25519PrivateKey.generate();bootstrap=r/'chain'
            genesis=initialize(bootstrap,model,mission,public(operator));g=json.loads((bootstrap/'genesis.json').read_text())
            self.assertEqual(g['protocol'],'VQCHAIN/3');peers=[];procs=[]
            try:
                for i in range(4):
                    target=r/f'n{i}';replicate(bootstrap,i,target)
                    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
                    peers.append(f'http://127.0.0.1:{port}')
                    proc=subprocess.Popen([sys.executable,'node.py','serve',str(target),str(model),'--port',str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE);procs.append(proc)
                    if not proc.stdout.readline():raise RuntimeError(proc.stderr.read().decode())
                bad=sign(Ed25519PrivateKey.generate(),genesis,1,'deploy','builder',mission)
                with self.assertRaises(Exception):network_tick(g,peers,bad)
                cmd=sign(operator,genesis,1,'deploy','builder',mission)
                with connect(r/'queue.sqlite',g) as db:
                    self.assertEqual(submit(db,g,cmd)['status'],'pending')
                    self.assertEqual(submit(db,g,cmd)['status'],'pending')
                    # Simulate coordinator crash after quorum commit but before local receipt update.
                    self.assertEqual(len(network_tick(g,peers,cmd)['votes']),4)
                    self.assertEqual(len(step(db,g,peers)['votes']),4)
                    self.assertEqual(db.execute('SELECT status FROM commands').fetchone()[0],'confirmed')
                with self.assertRaises(Exception):network_tick(g,peers,cmd)
                pause=sign(operator,genesis,2,'pause','builder')
                network_tick(g,peers,pause)
                b=network_tick(g,peers);self.assertEqual(b['header']['event']['agent'],'genesis')
                self.assertIsNone(network_tick(g,peers))
                network_tick(g,peers,sign(operator,genesis,3,'resume','builder'))
                b=network_tick(g,peers);self.assertEqual(b['header']['event']['agent'],'builder')
                state=rpc(peers[0],'/head')['state'];self.assertTrue(state['finished'])
                memory=state['agents']['builder']['memory'];self.assertEqual(len(memory),1)
                network_tick(g,peers,sign(operator,genesis,4,'renew','builder',mission))
                current=rpc(peers[0],'/head')['state'];self.assertEqual(current['agents']['builder']['memory'],memory)
                b=network_tick(g,peers);self.assertEqual(b['header']['event']['agent'],'builder')
                states=[rpc(u,'/head') for u in peers];self.assertEqual(len({x['head'] for x in states}),1)
                self.assertTrue(all(x['state']['finished'] and x['state']['nonce']==4 for x in states))
            finally:
                for proc in procs:proc.terminate();proc.communicate(timeout=5)
