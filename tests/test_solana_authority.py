"""Fast schema and loader/authority boundary tests, no RPC or keys."""
import base64,hashlib,importlib.util,sqlite3,struct,unittest
from solana_authority import Authority,AuthorityDenied,LOADER,UPGRADEABLE_LOADER,programdata_address,program_image,stable_id,address,decode_state

@unittest.skipUnless(importlib.util.find_spec('solders'),'optional pinned Solana gateway SDK')
class AuthoritySchema(unittest.TestCase):
    def setUp(self):
        from solders.pubkey import Pubkey
        self.owner=Pubkey.from_bytes(b'\x01'*32);self.program=Pubkey.from_bytes(b'\x02'*32);self.genesis=Pubkey.from_bytes(b'\x03'*32)
        self.image=b'\x7fELF-controlled-parser-fixture'
        self.cfg={'rpc_url':'http://127.0.0.1:8899','owner':str(self.owner),'program':str(self.program),
            'genesis_hash':str(self.genesis),'program_sha256':hashlib.sha256(self.image).hexdigest(),'max_age_seconds':60,'max_lag_slots':8}
        self.g={'namespace':'aa'*32,'genesis':'bb'*32,'deployment':'cc'*32,'agent':'builder'}
        a=stable_id(self.g['namespace'],self.g['genesis'],self.g['deployment'],self.g['agent'])
        self.pda,self.bump=address(str(self.program),str(self.owner),a)
        self.binding={k:self.cfg[k] for k in ('genesis_hash','owner','program','program_sha256')}
        self.binding.update(agent_id=a.hex(),pda=str(self.pda),local_epoch=9,chain_epoch=4);self.g['solana']=self.binding
    def account(self,owner,data,executable=False):
        return {'owner':owner,'lamports':123,'executable':executable,'data':[base64.b64encode(data).decode(),'base64'],'space':len(data)}
    def test_immutable_programdata_layout_and_mutable_denial(self):
        p=programdata_address(str(self.program))
        program=self.account(UPGRADEABLE_LOADER,struct.pack('<I',2)+bytes(p),True)
        data=struct.pack('<IQB',3,12,0)+bytes(32)+self.image
        self.assertEqual(program_image(program,self.account(UPGRADEABLE_LOADER,data),self.cfg,12),self.image)
        self.assertEqual(program_image(self.account(LOADER,self.image,True),None,self.cfg,12),self.image)
        for bad in (data[:12]+b'\x01'+data[13:],struct.pack('<IQB',3,13,0)+bytes(32)+self.image,data[:44]):
            with self.assertRaises(AuthorityDenied):program_image(program,self.account(UPGRADEABLE_LOADER,bad),self.cfg,12)
        with self.assertRaises(AuthorityDenied):program_image(self.account(UPGRADEABLE_LOADER,struct.pack('<I',2)+bytes(32),True),self.account(UPGRADEABLE_LOADER,data),self.cfg,12)
        with self.assertRaises(AuthorityDenied):program_image(program,self.account(LOADER,data),self.cfg,12)
        with self.assertRaises(AuthorityDenied):program_image(program,None,self.cfg,12)
    def test_binding_exact_owner_namespace_and_mode_pin(self):
        a=Authority(self.cfg,bytes(self.owner).hex())
        self.assertEqual(a.validate_binding(self.g),self.binding)
        with self.assertRaises(AuthorityDenied):Authority(self.cfg,'31'*32)
        for key,value in [('agent_id','00'*32),('pda',str(self.program)),('genesis_hash',str(self.owner)),('chain_epoch',0),('local_epoch',True),('program_sha256','00'*32)]:
            with self.assertRaises(ValueError):a.validate_binding({**self.g,'solana':{**self.binding,key:value}})
        db=sqlite3.connect(':memory:')
        try:
            Authority.local_only(db);a.setup(db);a.setup(db)
            self.assertEqual(db.execute('SELECT mode,fingerprint FROM solana_authority').fetchone(),('chain-bound',a.fingerprint))
            with self.assertRaises(AuthorityDenied):Authority.local_only(db)
            alt=Authority({**self.cfg,'max_lag_slots':7},bytes(self.owner).hex())
            with self.assertRaises(AuthorityDenied):alt.setup(db)
        finally:db.close()
    def test_fixed_state_and_corruption(self):
        d=bytearray(240);d[:8]=b'MPNAGT01';d[8]=1;d[9]=self.bump;d[16:48]=bytes(self.owner);d[48:80]=bytes.fromhex(self.binding['agent_id']);d[176:208]=b'R'*32
        valid=decode_state(self.account(str(self.program),d),self.cfg,self.binding)
        self.assertEqual((valid['epoch'],valid['sequence'],valid['root']),(0,0,(b'R'*32).hex()))
        for idx in (0,8,9,10,16,48,80,120,128,144,208):
            bad=bytearray(d);bad[idx]^=1
            with self.assertRaises(AuthorityDenied):decode_state(self.account(str(self.program),bad),self.cfg,self.binding)
        with self.assertRaises(AuthorityDenied):decode_state(self.account(str(self.genesis),d),self.cfg,self.binding)
