import pathlib,tempfile,unittest,json,copy
from pack import pack
from test_runtime import fixture
from chain import initialize,advance,read_chain,propose,vote,canonical,hash_obj,verify_votes
class ChainTest(unittest.TestCase):
    def test_real_quorum_replay_resume_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            r=pathlib.Path(td);fixture(r/'src');p=r/'q.vq';pack(r/'src',p,4);chain=r/'chain'
            g=initialize(chain,p,{'prompt':[2,3],'rounds':2,'max_new':2,'context':8,'stop':[],'memory_tokens':2})
            h=propose(chain,p)
            fake=copy.deepcopy(h);fake['event']['token']=(fake['event']['token']+1)%19
            with self.assertRaises(ValueError):vote(chain,p,0,fake)
            v=vote(chain,p,0,h);self.assertEqual(v,vote(chain,p,0,h))
            b=advance(chain,p);self.assertEqual(len(b['votes']),4)
            # Actual fresh-process validator votes, durable state, restart from disk.
            for _ in range(3):advance(chain,p)
            gen,s,head,height=read_chain(chain,p,g)
            self.assertTrue(s['finished']);self.assertEqual(s['round'],2);self.assertEqual(height,5)
            self.assertEqual(len(s['memory']),2)
            with self.assertRaises(ValueError):propose(chain,p)
            bogus=copy.deepcopy(b);bogus['votes']=bogus['votes'][:2]
            with self.assertRaises(ValueError):verify_votes(gen,bogus)
            file=chain/'blocks'/'000000001.json';block=json.loads(file.read_text())
            block['header']['event']['token']=(block['header']['event']['token']+1)%19;file.write_bytes(canonical(block))
            with self.assertRaises(Exception):read_chain(chain,p,g)
if __name__=='__main__':unittest.main()
