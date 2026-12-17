import pathlib,tempfile,unittest,os
from weight_store import build,hydrate,read_chunk,CHUNK_BYTES
class WeightTest(unittest.TestCase):
    def test_peer_fallback_tamper_resume_and_exact_reconstruction(self):
        with tempfile.TemporaryDirectory() as d:
            r=pathlib.Path(d);p=r/'source';p.write_bytes(os.urandom(CHUNK_BYTES+129));m=build(p);dest=r/'model';g='ac'*32
            def fetch(peer,manifest,index,genesis):
                if peer=='bad':return b'corrupt'
                return read_chunk(p,manifest,index)
            part=r/'model.part';part.write_bytes(read_chunk(p,m,0)+b'partial')
            with self.assertRaises(RuntimeError):hydrate(dest,m,g,['bad'],fetch)
            self.assertFalse(dest.exists());self.assertEqual(part.stat().st_size,CHUNK_BYTES)
            receipt=hydrate(dest,m,g,['bad','good'],fetch);self.assertEqual(receipt['resumed'],1)
            self.assertEqual(dest.read_bytes(),p.read_bytes());self.assertFalse(part.exists())
            self.assertEqual(hydrate(dest,m,g,['good'],fetch)['resumed'],2)
            dest.write_bytes(b'x')
            with self.assertRaises(ValueError):hydrate(dest,m,g,['good'],fetch)
