import json,pathlib,socket,subprocess,sys,tempfile,time,unittest
from chain import initialize,hash_obj,durable_write,canonical
from node import replicate,network_tick,rpc
from pack import pack
from weight_store import hydrate
from test_runtime import fixture
class NetworkTest(unittest.TestCase):
    def test_four_independent_replica_ledgers_and_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);fixture(r/'src');p=r/'q';pack(r/'src',p,4);chain=r/'chain'
            initialize(chain,p,{'prompt':[1,2],'rounds':1,'max_new':3,'context':8,'stop':[],'memory_tokens':0})
            g=json.loads((chain/'genesis.json').read_text());processes=[];ports=[];peers=[]
            def start(i):
                model=r/'replica-model' if i==3 else p
                proc=subprocess.Popen([sys.executable,'node.py','serve',str(r/f'node{i}'),str(model),'--port',str(ports[i])],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                processes[i]=proc
                line=proc.stdout.readline()
                if not line:raise RuntimeError(proc.stderr.read().decode())
            try:
                for i in range(4):
                    replicate(chain,i,r/f'node{i}')
                    with socket.socket() as s:s.bind(('127.0.0.1',0));ports.append(s.getsockname()[1])
                    peers.append(f'http://127.0.0.1:{ports[-1]}');processes.append(None)
                    if i==3:
                        receipt=hydrate(r/'replica-model',g['model_data'],hash_obj(g),[peers[0]])
                        self.assertEqual(receipt['sha256'],g['model']);self.assertEqual((r/'replica-model').read_bytes(),p.read_bytes())
                    start(i)
                journal=r/'coordinator.proposal'
                pending=rpc(peers[0],'/propose',{})
                durable_write(journal,canonical(pending))
                for peer in peers[:3]:rpc(peer,'/vote',pending)
                # Simulated death after durable votes, before any commits.
                recovered=network_tick(g,peers,journal=journal)
                self.assertEqual(recovered['header'],pending);self.assertEqual(len(recovered['votes']),4)
                self.assertFalse(journal.exists())
                processes[3].terminate();processes[3].communicate(timeout=5);processes[3]=None
                self.assertEqual(len(network_tick(g,peers)['votes']),3)
                start(3)
                self.assertEqual(rpc(peers[3],'/head')['height'],1)
                self.assertEqual(len(network_tick(g,peers)['votes']),4)
                states=[rpc(u,'/head') for u in peers]
                self.assertTrue(all(s['state']['finished'] and s['height']==3 for s in states))
                self.assertEqual(len({s['head'] for s in states}),1)
                self.assertIsNone(network_tick(g,peers))
                self.assertTrue(all(len(list((r/f'node{i}'/'blocks').glob('*.json')))==3 for i in range(4)))
            finally:
                for proc in processes:
                    if proc is not None:
                        proc.terminate();proc.communicate(timeout=5)
