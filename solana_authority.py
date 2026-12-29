"""Finalized immutable Solana authority admission, never a transaction signer.

The configured RPC is a trusted observation boundary, not a light client.
No remote call executes while the Active State SQLite write lock is held.
"""
import base64,hashlib,http.client,ipaddress,json,re,socket,ssl,struct,time
from urllib.parse import urlsplit
from active_state import canonical,digest,hex32,integer
from software import unique_object

DOMAIN='MEDINA/3:solana-active-compute-grant'
SEED=b'mpn-agent-v1'
LOADER='BPFLoader2111111111111111111111111111111111'
UPGRADEABLE_LOADER='BPFLoaderUpgradeab1e11111111111111111111111'
ZERO=bytes(32)
LIMIT=768*1024
U=2**62
MAX_FETCH_SECONDS=12

class AuthorityDenied(ValueError):pass
def require(ok,message):
    if not ok:raise AuthorityDenied(message)
def keys(value,expected):require(type(value)==dict and set(value)==set(expected),'invalid Solana schema')
def number(value,low=0,high=U):
    require(type(value)==int and low<=value<=high,'invalid Solana integer')
    return value

def pubkey(value):
    # Optional dependency: legacy local-only modes never import solders.
    from solders.pubkey import Pubkey
    try:
        require(type(value)==str,'invalid Solana address')
        p=Pubkey.from_string(value);require(str(p)==value,'noncanonical Solana address')
        return p
    except Exception as e:raise AuthorityDenied('invalid Solana address') from e

def stable_id(namespace,genesis,deployment,agent):
    require(type(agent)==str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',agent) is not None,'invalid agent identity')
    a=agent.encode('ascii')
    values=[bytes.fromhex(hex32(x)) for x in (namespace,genesis,deployment)]
    require(all(x!=ZERO for x in values),'zero agent identity component')
    return hashlib.sha256(b'medina-peer-net:stable-agent-id:v1\0'+b''.join(values)+bytes([len(a)])+a).digest()

def address(program,owner,agent):
    from solders.pubkey import Pubkey
    return Pubkey.find_program_address([SEED,bytes(pubkey(owner)),agent],pubkey(program))

def raw_data(account,program=False):
    require(type(account)==dict,'missing Solana account')
    require(type(account.get('executable'))==bool and account['executable']==program,'unexpected executable flag')
    number(account.get('lamports'),1,2**64-1)
    d=account.get('data')
    require(type(d)==list and len(d)==2 and d[1]=='base64' and type(d[0])==str,'invalid account data')
    try:raw=base64.b64decode(d[0],validate=True)
    except Exception as e:raise AuthorityDenied('invalid account encoding') from e
    require(base64.b64encode(raw).decode()==d[0],'noncanonical account encoding')
    if 'space' in account:require(number(account['space'])==len(raw),'account space mismatch')
    return raw

def programdata_address(program):
    from solders.pubkey import Pubkey
    return Pubkey.find_program_address([bytes(pubkey(program))],pubkey(UPGRADEABLE_LOADER))[0]

def program_image(program,programdata,config,context_slot):
    raw=raw_data(program,True)
    if program.get('owner')==LOADER:return raw
    require(program.get('owner')==UPGRADEABLE_LOADER,'unsupported Solana program loader')
    expected=bytes(programdata_address(config['program']))
    # The Solana 2.1.21 bincode UpgradeableLoaderState variants are
    # Program=2 (36 bytes), ProgramData=3 (45-byte fixed metadata prefix).
    require(len(raw)==36 and raw[:4]==struct.pack('<I',2) and raw[4:36]==expected,'invalid canonical ProgramData address')
    require(type(programdata)==dict and programdata.get('owner')==UPGRADEABLE_LOADER,'ProgramData unavailable')
    data=raw_data(programdata)
    require(len(data)>45 and data[:4]==struct.pack('<I',3) and struct.unpack_from('<Q',data,4)[0]<=context_slot,
            'invalid immutable ProgramData state')
    require(data[12]==0,'mutable Solana program denied; upgrade authority must be absent')
    return data[45:]

def decode_state(account,config,binding):
    require(account.get('owner')==config['program'],'agent program owner mismatch')
    b=raw_data(account)
    require(len(b)==240 and b[:8]==b'MPNAGT01' and b[8]==1 and b[10:16]==bytes(6),'invalid agent account layout')
    agent=bytes.fromhex(binding['agent_id']);pda,bump=address(config['program'],config['owner'],agent)
    require(str(pda)==binding['pda'] and b[9]==bump and b[16:48]==bytes(pubkey(config['owner'])) and b[48:80]==agent,'agent PDA/owner mismatch')
    delegate=b[80:112]
    epoch,expiry,seq,commit_slot=struct.unpack_from('<QQQQ',b,112)
    for x in (epoch,expiry,seq,commit_slot):number(x)
    prev,root,receipt=b[144:176],b[176:208],b[208:240]
    require(root!=ZERO and delegate!=b[16:48] and ((delegate==ZERO)==(expiry==0)) and
            not (epoch==0 and (delegate!=ZERO or seq!=0)) and
            ((seq==0 and prev==ZERO and receipt==ZERO) or
             (seq>0 and prev!=ZERO and prev!=root and receipt!=ZERO)),'invalid agent state invariants')
    return {'epoch':epoch,'expiry':expiry,'sequence':seq,'commit_slot':commit_slot,
            'delegate':delegate.hex(),'previous':prev.hex(),'root':root.hex(),'receipt':receipt.hex()}

def public_ip(text):
    ip=ipaddress.ip_address(text)
    return ip.is_global and not any((ip.is_private,ip.is_loopback,ip.is_link_local,ip.is_multicast,ip.is_reserved,ip.is_unspecified)) and (
        ip.version==4 or (ip in ipaddress.ip_network('2000::/3') and not any((ip.ipv4_mapped,ip.sixtofour,ip.teredo))))

class HTTPS(http.client.HTTPSConnection):
    def __init__(self,hostname,ip,timeout):
        super().__init__(hostname,443,timeout=timeout,context=ssl.create_default_context());self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,443),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise

class Authority:
    def __init__(self,config,genesis_owner):
        keys(config,('rpc_url','genesis_hash','program','program_sha256','owner','max_age_seconds','max_lag_slots'))
        self.config=dict(config);self.fingerprint=digest(config)
        for p in ('genesis_hash','program','owner'):require(bytes(pubkey(config[p]))!=ZERO,'zero Solana identity')
        require(bytes(pubkey(config['owner'])).hex()==genesis_owner,'Solana owner must equal PeerNet genesis authority')
        hex32(config['program_sha256']);require(config['program_sha256']!='0'*64,'zero program hash')
        number(config['max_age_seconds'],5,120);number(config['max_lag_slots'],0,32)
        url=config['rpc_url'];require(type(url)==str and len(url)<=512 and url.isascii() and all(32<ord(c)<127 for c in url),'invalid RPC URL')
        try:self.url=urlsplit(url);port=self.url.port
        except ValueError as e:raise AuthorityDenied('invalid RPC URL') from e
        u=self.url;require(not u.username and not u.password and not u.fragment and not u.query,'RPC URL must not contain credentials, fragments or query')
        self.local=u.scheme=='http' and u.hostname=='127.0.0.1' and port is not None and 1024<=port<=65535
        require(self.local or (u.scheme=='https' and port in (None,443) and
          type(u.hostname)==str and re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',u.hostname) and not u.hostname.endswith(('.local','.localhost','.internal'))),'RPC must be explicit loopback HTTP or HTTPS')
    def validate_binding(self,g):
        b=g.get('solana');keys(b,('genesis_hash','program','owner','program_sha256','agent_id','pda','chain_epoch','local_epoch'))
        for f in ('genesis_hash','program','owner','program_sha256'):require(b[f]==self.config[f],'Solana grant configuration mismatch')
        require(stable_id(g['namespace'],g['genesis'],g['deployment'],g['agent']).hex()==b['agent_id'],'Solana agent identity mismatch')
        pda,_=address(b['program'],b['owner'],bytes.fromhex(b['agent_id']))
        require(str(pda)==b['pda'],'Solana grant PDA mismatch')
        number(b['chain_epoch'],1);number(b['local_epoch'],1)
        return b
    def setup(self,db):
        db.executescript("""CREATE TABLE IF NOT EXISTS solana_authority(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL,fingerprint TEXT,slot INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS solana_observations(pda TEXT PRIMARY KEY,context_slot INTEGER NOT NULL,state BLOB NOT NULL);""")
        row=db.execute('SELECT mode,fingerprint FROM solana_authority WHERE id=1').fetchone()
        if not row:db.execute("INSERT INTO solana_authority VALUES(1,'chain-bound',?,0)",(self.fingerprint,))
        elif row==('local-only',None):
            db.execute("UPDATE solana_authority SET mode='chain-bound',fingerprint=? WHERE id=1",(self.fingerprint,))
        else:require(row==('chain-bound',self.fingerprint),'Solana authority configuration changed; migration required')
    @staticmethod
    def local_only(db):
        db.execute("""CREATE TABLE IF NOT EXISTS solana_authority(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL,fingerprint TEXT,slot INTEGER NOT NULL DEFAULT 0)""")
        row=db.execute('SELECT mode,fingerprint FROM solana_authority WHERE id=1').fetchone()
        if not row:db.execute("INSERT INTO solana_authority VALUES(1,'local-only',NULL,0)")
        else:require(row==('local-only',None),'chain-bound journal cannot downgrade to local-only')
    def rpc(self,method,params,deadline):
        require(method in ('getGenesisHash','getSlot','getMultipleAccounts','getBlockTime'),'unauthorized RPC method')
        left=deadline-time.monotonic();require(left>0,'Solana observation timeout')
        u=self.url
        if self.local:conn=http.client.HTTPConnection(u.hostname,u.port,timeout=left)
        else:
            try:ips=sorted({r[4][0] for r in socket.getaddrinfo(u.hostname,443,type=socket.SOCK_STREAM)})
            except OSError as e:raise AuthorityDenied('Solana RPC DNS unavailable') from e
            require(0<len(ips)<=16 and all(public_ip(ip) for ip in ips),'RPC DNS is not exclusively public')
            left=deadline-time.monotonic();require(left>0,'Solana observation timeout')
            conn=HTTPS(u.hostname,ips[0],left)
        request=canonical({'jsonrpc':'2.0','id':1,'method':method,'params':params})
        try:
            conn.request('POST',u.path or '/',request,{'Content-Type':'application/json','Accept-Encoding':'identity'})
            res=conn.getresponse()
            require(res.status==200 and res.getheader('Content-Encoding','identity').lower()=='identity','Solana RPC unavailable')
            size=res.getheader('Content-Length')
            if size is not None:require(size.isascii() and size.isdecimal() and int(size)<=LIMIT,'Solana RPC response bound')
            data=bytearray()
            while True:
                left=deadline-time.monotonic();require(left>0,'Solana observation timeout')
                if conn.sock:conn.sock.settimeout(left)
                chunk=res.read(min(8192,LIMIT-len(data)+1))
                if not chunk:break
                data.extend(chunk);require(len(data)<=LIMIT,'Solana RPC response exceeds limit')
            if size is not None:require(len(data)==int(size),'Solana RPC truncated response')
            result=json.loads(data,object_pairs_hook=unique_object)
            require(type(result)==dict and result.get('jsonrpc')=='2.0' and type(result.get('id'))==int and result['id']==1 and 'error' not in result and 'result' in result,'Solana RPC error')
            return result['result']
        except (AuthorityDenied,):raise
        except Exception as e:raise AuthorityDenied('Solana RPC unavailable') from e
        finally:conn.close()
    def observe(self,g,db_factory):
        b=self.validate_binding(g)
        with db_factory() as db:
            mode,fp,floor=db.execute('SELECT mode,fingerprint,slot FROM solana_authority WHERE id=1').fetchone()
            require((mode,fp)==('chain-bound',self.fingerprint),'Solana authority mode changed')
            clock=db.execute('SELECT time_floor FROM lineage WHERE agent=?',(g['agent'],)).fetchone()
            require(clock is not None,'unknown Active State agent')
        start=time.monotonic();deadline=start+MAX_FETCH_SECONDS
        require(self.rpc('getGenesisHash',[],deadline)==self.config['genesis_hash'],'Solana network mismatch')
        before=number(self.rpc('getSlot',[{'commitment':'finalized'}],deadline))
        require(before>=floor,'stale finalized RPC slot')
        before_time=number(self.rpc('getBlockTime',[before],deadline))
        require(-5<=max(time.time(),clock[0]/1000)-before_time<=self.config['max_age_seconds'],'stale or future finalized block time')
        # A credible newer finalized slot is durable even when the subsequent
        # program/PDA read is malformed or absent. Never reopen an older view.
        with db_factory() as db:
            db.execute('BEGIN IMMEDIATE')
            mode,fp,known=db.execute('SELECT mode,fingerprint,slot FROM solana_authority WHERE id=1').fetchone()
            require((mode,fp)==('chain-bound',self.fingerprint) and before>=known,'superseded finalized slot')
            db.execute('UPDATE solana_authority SET slot=? WHERE id=1',(before,))
        result=self.rpc('getMultipleAccounts',[[b['program'],str(programdata_address(b['program'])),b['pda']],
            {'commitment':'finalized','encoding':'base64','minContextSlot':max(before,floor)}],deadline)
        require(type(result)==dict and type(result.get('context'))==dict,'missing finalized context')
        slot=number(result['context'].get('slot'));require(slot>=max(before,floor),'stale finalized account context')
        values=result.get('value');require(type(values)==list and len(values)==3 and type(values[0])==dict and type(values[2])==dict,'Solana program or agent account unknown')
        program,programdata,agent=values
        require(hashlib.sha256(program_image(program,programdata,self.config,slot)).hexdigest()==self.config['program_sha256'],'Solana program binary mismatch')
        state=decode_state(agent,self.config,b);require(state['commit_slot']<=slot,'future commit slot')
        latest=number(self.rpc('getSlot',[{'commitment':'finalized'}],deadline));require(latest>=slot and latest-slot<=self.config['max_lag_slots'],'stale finalized account snapshot')
        blocktime=number(self.rpc('getBlockTime',[slot],deadline))
        require(-5<=max(time.time(),clock[0]/1000)-blocktime<=self.config['max_age_seconds'],'stale or future finalized block time')
        require(self.rpc('getGenesisHash',[],deadline)==self.config['genesis_hash'],'Solana network changed')
        snapshot={'pda':b['pda'],'context_slot':slot,'latest_slot':latest,'state':state,'obtained':time.monotonic(),'blocktime':blocktime}
        # Commit a valid revoked/rotated state before evaluating caller authorization.
        with db_factory() as db:
            db.execute('BEGIN IMMEDIATE')
            mode,fp,known=db.execute('SELECT mode,fingerprint,slot FROM solana_authority WHERE id=1').fetchone()
            require((mode,fp)==('chain-bound',self.fingerprint) and slot>=known,'superseded finalized observation')
            old=db.execute('SELECT context_slot,state FROM solana_observations WHERE pda=?',(b['pda'],)).fetchone()
            if old:
                prev=json.loads(old[1])
                require(slot>=old[0] and (slot!=old[0] or prev==state),'Solana finalized context equivocation')
                require(state['epoch']>=prev['epoch'] and state['sequence']>=prev['sequence'] and state['commit_slot']>=prev['commit_slot'],'Solana authority rollback')
                if state['epoch']==prev['epoch']:require((state['delegate'],state['expiry'])==(prev['delegate'],prev['expiry']),'Solana lease changed without epoch')
                if state['sequence']==prev['sequence']:
                    require(all(state[k]==prev[k] for k in ('root','previous','receipt','commit_slot')),'Solana checkpoint changed without sequence')
                elif state['sequence']==prev['sequence']+1:require(state['previous']==prev['root'],'Solana checkpoint parent regression')
            db.execute('UPDATE solana_authority SET slot=? WHERE id=1',(latest,))
            db.execute('INSERT INTO solana_observations VALUES(?,?,?) ON CONFLICT(pda) DO UPDATE SET context_slot=excluded.context_slot,state=excluded.state',(b['pda'],slot,canonical(state)))
        return snapshot
    def admit(self,db,g,r,ticket,snapshot):
        require(db.in_transaction and type(ticket)==dict,'Solana admission transaction required')
        b=self.validate_binding(g);s=snapshot['state']
        clock=db.execute('SELECT time_floor FROM lineage WHERE agent=?',(g['agent'],)).fetchone();require(clock is not None,'unknown Active State agent')
        require(snapshot['pda']==b['pda'] and time.monotonic()-snapshot['obtained']<=3 and
          -5<=max(time.time(),clock[0]/1000)-snapshot['blocktime']<=self.config['max_age_seconds'],'Solana observation expired')
        mode,fp,slot=db.execute('SELECT mode,fingerprint,slot FROM solana_authority WHERE id=1').fetchone()
        obs=db.execute('SELECT context_slot,state FROM solana_observations WHERE pda=?',(b['pda'],)).fetchone()
        require((mode,fp,slot)==('chain-bound',self.fingerprint,snapshot['latest_slot']) and obs==(snapshot['context_slot'],canonical(s)),'Solana observation superseded')
        require(r['epoch']==ticket['epoch']==b['local_epoch'] and s['epoch']==b['chain_epoch'] and
          r['host']==ticket['host']==s['delegate']==bytes(pubkey(g['delegate'])).hex() and s['delegate']!='0'*64 and
          snapshot['latest_slot']<s['expiry'],'Solana delegate, epoch or lease no longer active')
        require(s['sequence']==ticket['version'] and s['root']==ticket['root'],'Solana checkpoint version/root mismatch')
        # The genesis receipt exists only in local Active State; the Solana
        # ABI explicitly uses zero prior/receipt roots at sequence zero.
        item=db.execute('SELECT receipt,record FROM evidence WHERE agent=? AND version=?',(g['agent'],ticket['version'])).fetchone()
        packet=db.execute('SELECT packet FROM checkpoints WHERE root=?',(ticket['root'],)).fetchone()
        require(item and packet and item[0]==ticket['prior_receipt'],'local checkpoint evidence missing')
        rec=json.loads(item[1],object_pairs_hook=unique_object);p=json.loads(packet[0],object_pairs_hook=unique_object)
        require(digest(rec)==item[0] and digest(p)==ticket['root'] and rec.get('root')==ticket['root'] and
          rec.get('agent')==g['agent'] and rec.get('version')==ticket['version'],'local checkpoint evidence mismatch')
        if ticket['version']==0:
            require(rec.get('parent') is None and s['previous']==s['receipt']=='0'*64,'Solana genesis anchor mismatch')
        else:
            require(s['receipt']==ticket['prior_receipt'] and s['previous']==rec.get('parent'),'Solana receipt/parent commitment mismatch')
        return {'network_genesis':b['genesis_hash'],'program':b['program'],'program_sha256':b['program_sha256'],
          'owner':b['owner'],'pda':b['pda'],'agent_id':b['agent_id'],'context_slot':snapshot['context_slot'],
          'finalized_slot':snapshot['latest_slot'],'chain_epoch':s['epoch'],'local_epoch':b['local_epoch'],
          'lease_until_slot':s['expiry'],'sequence':s['sequence'],'checkpoint_root':s['root'],'receipt_root':s['receipt']}
