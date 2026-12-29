"""Opt-in, loopback-only PeerNet capability gateway. No shell or transactions.
Owner and delegated request signatures are Ed25519 over canonical UTF-8 JSON.
"""
import argparse,base64,contextlib,hashlib,http.client,ipaddress,json,os,pathlib,re,socket,sqlite3,ssl,time
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chain import canonical,hash_obj,validate_genesis,initial,verify_votes,check_header,block_id
from software import unique_object
import active_resource as ar
import solana_authority as sa

MAX_BODY=262144
MAX_GRANT_TTL=900
ID=re.compile(r'[A-Za-z0-9_-]{1,64}')
HASH=re.compile(r'[a-f0-9]{64}')
B58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

class Refused(ValueError):pass
def need(ok,msg):
    if not ok:raise Refused(msg)
def exact(value,keys):
    need(type(value)==dict and set(value)==set(keys),'invalid fields')
def token(x):return type(x)==str and ID.fullmatch(x) is not None
def digest(x):return type(x)==str and HASH.fullmatch(x) is not None
def integer(x,lo,hi):return type(x)==int and lo<=x<=hi
def b58encode(raw):
    n=int.from_bytes(raw,'big');s=''
    while n:n,r=divmod(n,58);s=B58[r]+s
    return '1'*(len(raw)-len(raw.lstrip(b'\0')))+s
def b58decode(s,size):
    need(type(s)==str and 1<=len(s)<=90,'invalid base58')
    n=0
    for c in s:
        need(c in B58,'invalid base58');n=n*58+B58.index(c)
    raw=b'\0'*(len(s)-len(s.lstrip('1')))+n.to_bytes((n.bit_length()+7)//8,'big')
    need(len(raw)==size and b58encode(raw)==s,'invalid base58 length');return raw
def verify(pub,sig,obj):
    try:Ed25519PublicKey.from_public_bytes(pub).verify(b58decode(sig,64),canonical(obj))
    except Exception as e:raise Refused('signature invalid') from e

def public_ip(value):
    ip=ipaddress.ip_address(value)
    return ip.is_global and (ip.version==4 or ip in ipaddress.ip_network('2000::/3')) and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_private or (ip.version==6 and (ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None)))
def internet_url(url):
    need(type(url)==str and len(url)<=512 and url.isascii() and not any(ord(c)<=32 or ord(c)>=127 for c in url),'invalid route URL')
    try:u=urlsplit(url);port=u.port
    except ValueError as e:raise Refused('invalid route URL') from e
    need(u.scheme=='https' and u.username is None and u.password is None and not u.query and not u.fragment and port in (None,443),'HTTPS exact route only')
    host=u.hostname or ''
    need(host==host.lower() and re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',host) and not host.endswith(('.local','.localhost','.internal')),'public DNS hostname required')
    return host,u.path or '/'
def pinned_ips(host):
    results=socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
    ips=sorted({r[4][0] for r in results})
    need(0<len(ips)<=16 and all(public_ip(x) for x in ips),'nonpublic or mixed DNS denied')
    return ips

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,ip,timeout):
        super().__init__(host,443,timeout=timeout,context=ssl.create_default_context());self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,443),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise

def route_config(route):
    exact(route,('id','tenant','kind','target','limit'))
    need(token(route['id']) and token(route['tenant']) and integer(route['limit'],1,MAX_BODY),'invalid route scope')
    if route['kind']=='internet-get':internet_url(route['target'])
    elif route['kind']=='vlaptop-observe':
        try:u=urlsplit(route['target']);port=u.port
        except (ValueError,TypeError) as e:raise Refused('invalid vLaptop host') from e
        need(u.scheme=='http' and u.hostname=='127.0.0.1' and u.username is None and u.password is None and integer(port,1024,65535) and u.path=='/v1/screen/see' and not u.fragment and not u.query,'governed loopback vLaptop see route only')
    else:raise Refused('unsupported workload')
    return route

def read_bounded(resp,conn,limit,deadline):
    need(resp.status==200,'upstream non-success; redirect denied')
    need(resp.getheader('Content-Encoding','identity').lower()=='identity','compressed body denied')
    size=resp.getheader('Content-Length')
    if size is not None:
        need(size.isascii() and size.isdecimal() and int(size)<=limit,'upstream body too large')
    chunks=[];n=0
    while True:
        remaining=deadline-time.monotonic()
        need(remaining>0,'upstream timeout')
        if conn.sock:conn.sock.settimeout(remaining)
        data=resp.read(min(8192,limit-n+1))
        if not data:break
        n+=len(data);need(n<=limit,'upstream body too large');chunks.append(data)
    if size is not None:need(n==int(size),'truncated upstream')
    return b''.join(chunks)

def dispatch_route(route,observer_tokens,limit):
    deadline=time.monotonic()+10
    if route['kind']=='internet-get':
        host,path=internet_url(route['target']);ips=pinned_ips(host)
        conn=PinnedHTTPS(host,ips[0],max(.1,deadline-time.monotonic()))
        method='GET';body=None;headers={'Accept-Encoding':'identity','User-Agent':'MedinaPeerNet/1'}
    else:
        u=urlsplit(route['target']);secret=observer_tokens.get(route['id'])
        need(type(secret)==str and len(secret)>=32,'observer credential unavailable')
        conn=http.client.HTTPConnection('127.0.0.1',u.port,timeout=10);path='/v1/screen/see';method='POST';body=b'{}'
        headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json','Accept-Encoding':'identity'}
    try:
        conn.request(method,path,body=body,headers=headers)
        resp=conn.getresponse();payload=read_bounded(resp,conn,limit,deadline)
        content_type=resp.getheader('Content-Type','application/octet-stream').split(';',1)[0].lower()
        if route['kind']=='vlaptop-observe':
            need(content_type=='application/json','unexpected vLaptop frame type')
            frame=json.loads(payload,object_pairs_hook=unique_object)
            need(type(frame)==dict and not frame.get('error') and frame.get('ok') is True and type(frame.get('jpeg_b64'))==str,'invalid vLaptop frame')
            raw=base64.b64decode(frame['jpeg_b64'],validate=True);need(raw.startswith(b'\xff\xd8') and raw.endswith(b'\xff\xd9'),'invalid JPEG frame')
        return payload,content_type
    finally:conn.close()

def ledger_state(g,folder):
    s=initial(g);parent=hash_obj(g);heads=[parent];deployments={}
    files=sorted(pathlib.Path(folder).glob('*.json'))
    need(len(files)<=100000,'ledger review bound exceeded')
    for h,f in enumerate(files,1):
        need(f.name==f'{h:09}.json','ledger gap')
        block=json.loads(f.read_bytes(),object_pairs_hook=unique_object);verify_votes(g,block)
        s=check_header(g,s,parent,h,block['header'],None,execute=False);parent=block_id(block);heads.append(parent);e=block['header']['event']
        if e['type']=='command' and e['command']['op'] in ('deploy','renew'):deployments[e['command']['agent']]=hash_obj(e)
    return s,heads,deployments

def grant_message(genesis,agent,tenant,deployment,delegate,route,nonce,issued,expires,calls,bytes_limit):
    return {'domain':'MEDINA/1:compute-grant','genesis':genesis,'agent':agent,'tenant':tenant,'deployment':deployment,'delegate':delegate,'route':hash_obj(route),'nonce':nonce,'issued':issued,'expires':expires,'calls':calls,'bytes':bytes_limit}
def invocation(grant_id,op,item):
    return {'domain':'MEDINA/1:compute-invocation','grant':grant_id,'op':op,'id':item}
def active_grant_message(namespace, *args, **kwargs):
    return {**grant_message(*args,**kwargs),'domain':'MEDINA/2:active-compute-grant',
            'namespace':namespace,'recovery':'current-host-receipt-only'}
def solana_grant_message(namespace,binding,*args,**kwargs):
    return {**active_grant_message(namespace,*args,**kwargs),'domain':sa.DOMAIN,
            'recovery':'same-solana-lease-receipt-only','solana':dict(binding)}
def active_invocation(grant_id,op,item,ticket):
    return {'domain':'MEDINA/2:active-compute-invocation','grant':grant_id,'op':op,'id':item,
            'ticket':hash_obj(ticket),'host':ticket['host'],'epoch':ticket['epoch']}

def coffer_message(value):
    """Exact body for the existing owner's Coffer sign-message endpoint."""
    return {'message':canonical(value).decode('utf-8')}
def coffer_signed(field,value,response,solana_address):
    """Accept a completed response only, verify independently; never fetch,
    submit, export keys or approve a pending request."""
    need(field in ('grant','request','revoke') and type(response)==dict and response.get('status')!='pending','signature not complete')
    sig=response.get('signature')
    verify(b58decode(solana_address,32),sig,value)
    return {field:value,'signature':sig}


class Gateway:
    def __init__(self,g,ledger,db_path,routes,observer_tokens=None,transport=dispatch_route,active_namespace=None,solana_config=None):
        validate_genesis(g);need(g['protocol']=='VQCHAIN/3','VQCHAIN/3 required')
        self.g=g;self.genesis=hash_obj(g);self.ledger=pathlib.Path(ledger);self.path=pathlib.Path(db_path)
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600);os.close(fd)
        need(self.path.stat().st_mode&0o077==0,'private journal required')
        self.routes={};ids=set();seats=set()
        for r in routes:
            r=dict(route_config(r));key=hash_obj(r);need(key not in self.routes and r['id'] not in ids,'duplicate route')
            if r['kind']=='vlaptop-observe':
                need(r['target'] not in seats,'vLaptop seat assigned more than once');seats.add(r['target'])
            ids.add(r['id']);self.routes[key]=r
        self.observer_tokens=observer_tokens or {};self.transport=transport;self.active_namespace=active_namespace
        need(solana_config is None or active_namespace is not None,'Solana authority requires matching Active State namespace')
        self.solana=sa.Authority(solana_config,g['authority']) if solana_config is not None else None
        with self.db() as db:
            actual_ns=ar.namespace(db)
            need(actual_ns==self.active_namespace,'explicit matching Active State namespace required')
            db.executescript("""CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),genesis TEXT NOT NULL,height INTEGER NOT NULL,head TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY,nonce TEXT UNIQUE NOT NULL,grant BLOB NOT NULL,calls INTEGER NOT NULL DEFAULT 0,bytes INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS revocations(grant_id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS operations(grant_id TEXT NOT NULL,id TEXT NOT NULL,request_hash TEXT NOT NULL,state TEXT NOT NULL,receipt BLOB,body BLOB,PRIMARY KEY(grant_id,id));""")
            db.execute('INSERT OR IGNORE INTO identity VALUES(1,?,0,?)',(self.genesis,self.genesis))
            need(db.execute('SELECT genesis FROM identity').fetchone()[0]==self.genesis,'journal genesis mismatch')
            if self.solana:self.solana.setup(db)
            else:sa.Authority.local_only(db)
    def require_authority_mode(self,db):
        row=db.execute('SELECT mode,fingerprint FROM solana_authority WHERE id=1').fetchone()
        need(row==(sa.MODE,self.solana.fingerprint) if self.solana else row==('local-only',None),'gateway authority mode changed')
    @contextlib.contextmanager
    def db(self):
        db=sqlite3.connect(self.path,timeout=5);db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback();raise
        finally:db.close()
    def read_grant(self,signed,now):
        exact(signed,('grant','signature'));g=signed['grant']
        fields=('domain','genesis','agent','tenant','deployment','delegate','route','nonce','issued','expires','calls','bytes')
        if self.solana:
            exact(g,fields+('namespace','recovery','solana'));need(g['namespace']==self.active_namespace and g['recovery']=='same-solana-lease-receipt-only','Solana grant namespace/recovery')
        elif self.active_namespace:
            exact(g,fields+('namespace','recovery'));need(g['namespace']==self.active_namespace and g['recovery']=='current-host-receipt-only','active grant namespace/recovery')
        else:exact(g,fields)
        domain=sa.DOMAIN if self.solana else ('MEDINA/2:active-compute-grant' if self.active_namespace else 'MEDINA/1:compute-grant')
        need(g['domain']==domain and g['genesis']==self.genesis and token(g['agent']) and token(g['tenant']) and token(g['nonce']) and digest(g['deployment']) and digest(g['route']),'grant binding')
        b58decode(g['delegate'],32)
        need(integer(g['issued'],0,2**53) and integer(g['expires'],0,2**53) and g['issued']<=now<g['expires'] and 0<g['expires']-g['issued']<=MAX_GRANT_TTL,'expired or invalid grant')
        need(integer(g['calls'],1,32) and integer(g['bytes'],1,MAX_BODY*32),'grant budget')
        verify(bytes.fromhex(self.g['authority']),signed['signature'],g)
        if self.solana:self.solana.validate_binding(g)
        route=self.routes.get(g['route']);need(route and route['tenant']==g['tenant'],'route not assigned to tenant')
        return g,hash_obj(g),route
    def read_request(self,signed,grant_id,delegate,ticket=None):
        exact(signed,('request','signature'));r=signed['request']
        if self.active_namespace:
            exact(r,('domain','grant','op','id','ticket','host','epoch'))
            need(type(ticket)==dict and r==active_invocation(grant_id,r['op'],r['id'],ticket) and r['op'] in ('execute','receipt') and token(r['id']) and digest(r['host']) and integer(r['epoch'],1,2**62),'active request binding')
            host=bytes.fromhex(r['host'])
            need((r['op']=='receipt' and not self.solana) or host==b58decode(delegate,32),'new host cannot use prior Solana owner grant' if self.solana else 'new host cannot execute prior owner grant')
            verify(host,signed['signature'],r)
        else:
            need(ticket is None,'standalone cannot consume active resource ticket')
            exact(r,('domain','grant','op','id'))
            need(r==invocation(grant_id,r['op'],r['id']) and r['op'] in ('execute','receipt') and token(r['id']),'request binding')
            verify(b58decode(delegate,32),signed['signature'],r)
        return r
    def admit_ledger(self,db,g):
        state,heads,deployment=ledger_state(self.g,self.ledger)
        height,head=db.execute('SELECT height,head FROM identity').fetchone()
        need(len(heads)>height and heads[height]==head,'stale or forked ledger denied')
        db.execute('UPDATE identity SET height=?,head=? WHERE id=1',(len(heads)-1,heads[-1]))
        a=state['agents'].get(g['agent'])
        return bool(a and a['status']=='running' and deployment.get(g['agent'])==g['deployment']),len(heads)-1,heads[-1]
    def use(self,grant,request,now=None,ticket=None):
        now=int(time.time()) if now is None else now
        g,gid,route=self.read_grant(grant,now);r=self.read_request(request,gid,g['delegate'],ticket);opid=r['id']
        request_hash=hash_obj(r)
        def observe_solana():
            return self.solana.observe(g,self.db) if self.solana else None
        def grant_current(db):
            checked=time.time()
            if self.active_namespace:
                floor=db.execute('SELECT time_floor FROM lineage WHERE agent=?',(g['agent'],)).fetchone()
                need(floor is not None,'unknown Active State agent');checked=max(checked,floor[0]/1000)
            need(g['issued']<=checked<g['expires'],'grant expired before admission or disclosure')
        def active_scope(db,observation=None):
            self.require_authority_mode(db)
            if not self.active_namespace:return MAX_BODY,None
            limit=ar.validate_ticket(db,ticket,self.active_namespace,g['agent'],r['host'],r['epoch'],gid,g['route'],opid,r['op'])
            evidence=self.solana.admit(db,g,r,ticket,observation) if self.solana else None
            return limit,evidence
        if self.active_namespace:
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE');self.require_authority_mode(db);ar.observe_clock(db,g['agent'])
        observation=observe_solana()
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            self.require_authority_mode(db)
            allowed,height,head=self.admit_ledger(db,g)
            # A valid signed caller advances the observed ledger high-water,
            # even if its later quota/operation/revocation check fails.
            db.commit()
            db.execute('BEGIN IMMEDIATE')
            need(db.execute('SELECT height,head FROM identity').fetchone()==(height,head),'ledger superseded')
            need(not db.execute('SELECT 1 FROM revocations WHERE grant_id=?',(gid,)).fetchone(),'revoked grant')
            existing_grant=db.execute('SELECT id,revoked,grant,calls,bytes FROM grants WHERE nonce=?',(g['nonce'],)).fetchone()
            need(not existing_grant or (existing_grant[0]==gid and not existing_grant[1] and existing_grant[2]==canonical(g)),'revoked or conflicting grant')
            # Agent pause/cancel/renew stops all new requests. Even a receipt
            # requires currently authorized valid scope; no old payload leakage.
            if not allowed:
                # Commit observed chain high-water even when admission denied.
                db.commit();raise Refused('agent deployment inactive')
            grant_current(db);scope_limit,chain_evidence=active_scope(db,observation)
            record=ar.recorded(db,g['agent'],opid) if self.active_namespace else None
            if record:need(record[0]==gid,'logical operation belongs to another grant')
            old=db.execute('SELECT request_hash,state,receipt,body FROM operations WHERE grant_id=? AND id=?',(gid,opid)).fetchone()
            if old:
                if self.active_namespace:
                    need(record and old[0]==record[2] and old[1]==record[5],'resource journal mismatch')
                    if r['op']=='execute':need(old[0]==request_hash,'execute replay must preserve exact prior ticket and request')
                else:need(old[0]==hash_obj(invocation(gid,'execute',opid)),'request conflict')
                if old[1]=='committed':
                    rec=json.loads(old[2]);body=old[3]
                    need(len(body)<=scope_limit,'receipt exceeds current delegated scope');need(hashlib.sha256(body).hexdigest()==rec['body_sha256'],'receipt body integrity failure')
                    return {'state':'committed','receipt':rec,'body_base64':base64.b64encode(body).decode()}
                return {'state':'uncertain','request_id':opid}
            need(r['op']=='execute','receipt not found')
            need(not db.execute("SELECT 1 FROM operations WHERE grant_id=? AND state='pending'",(gid,)).fetchone(),'unresolved operation; no new dispatch')
            limit=min(route['limit'],g['bytes'],scope_limit)
            used_calls,used_bytes=(existing_grant[3],existing_grant[4]) if existing_grant else (0,0)
            need(used_calls<g['calls'] and used_bytes+limit<=g['bytes'],'grant quota exhausted')
            db.execute('INSERT OR IGNORE INTO grants(id,nonce,grant) VALUES(?,?,?)',(gid,g['nonce'],canonical(g)))
            db.execute('UPDATE grants SET calls=calls+1,bytes=bytes+? WHERE id=?',(limit,gid))
            if self.active_namespace:ar.reserve(db,g['agent'],opid,gid,ticket,request_hash)
            db.execute('INSERT INTO operations VALUES(?,?,?,?,NULL,NULL)',(gid,opid,request_hash,'pending'))
        # This durable reservation is the fence. Unknown after a crash
        # means no implicit retry; each grant pays full reserved quota.
        # Recheck immediately before dispatch. An admitted operation may
        # still race a handoff after this lock releases: preserve unknown.
        try:
            observation=observe_solana()
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE');self.require_authority_mode(db);grant_current(db)
                if self.active_namespace:
                    _,chain_evidence=active_scope(db,observation);need(not db.execute('SELECT 1 FROM revocations WHERE grant_id=?',(gid,)).fetchone() and int(time.time())<g['expires'],'grant no longer active')
                    active,_,_=self.admit_ledger(db,g);need(active,'agent no longer active')
        except (ValueError,Refused):
            return {'state':'uncertain','request_id':opid}
        try:body,content_type=self.transport(route,self.observer_tokens,limit)
        except Exception:
            return {'state':'uncertain','request_id':opid}
        need(type(body)==bytes and len(body)<=limit,'transport returned oversized body')
        rec={'domain':'MEDINA/1:compute-receipt','genesis':self.genesis,'grant':gid,'request_id':opid,'agent':g['agent'],'tenant':g['tenant'],'route':g['route'],'height':height,'head':head,'bytes':len(body),'body_sha256':hashlib.sha256(body).hexdigest(),'content_type':content_type,'recorded_at':int(time.time())}
        if self.active_namespace:rec.update(domain='MEDINA/2:active-compute-receipt',active_namespace=self.active_namespace,host=r['host'],epoch=r['epoch'],resource_ticket=ticket['ticket_id'],checkpoint_root=ticket['root'],checkpoint_version=ticket['version'],checkpoint_receipt=ticket['prior_receipt'])
        if self.solana:rec.update(domain='MEDINA/3:solana-active-compute-receipt',solana_authority=chain_evidence)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            if self.active_namespace:ar.commit(db,g['agent'],opid,gid,request_hash)
            need(db.execute("UPDATE operations SET state='committed',receipt=?,body=? WHERE grant_id=? AND id=? AND state='pending'",(canonical(rec),body,gid,opid)).rowcount==1,'receipt fence')
        # The effect is recorded regardless of a concurrent revoke or
        # lifecycle pause. Recheck authorization before disclosing bytes.
        try:observation=observe_solana()
        except ValueError:return {'state':'withheld','request_id':opid}
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            allowed,_,_=self.admit_ledger(db,g)
            still_current=True
            if self.active_namespace:ar.observe_clock(db,g['agent'])
            try:grant_current(db);active_scope(db,observation)
            except ValueError:still_current=False
            if not still_current or not allowed or int(time.time())>=g['expires'] or db.execute('SELECT 1 FROM revocations WHERE grant_id=?',(gid,)).fetchone():
                return {'state':'withheld','request_id':opid}
        return {'state':'committed','receipt':rec,'body_base64':base64.b64encode(body).decode()}
    def recover(self,grant,ticket,authorization,request):
        """Explicit one-receipt transfer. No egress, quota refill or legacy archive access."""
        need(self.solana is not None,'chain authority required for recovery')
        now=int(time.time());g,gid,route=self.read_grant(grant,now)
        exact(authorization,('recovery','signature'));a=authorization['recovery']
        exact(a,('domain','genesis','namespace','agent','tenant','deployment','route','operation',
                 'prior_grant','prior_request','prior_receipt','prior_body','prior_host','prior_local_epoch','prior_chain_epoch',
                 'recipient_grant','recipient_host','recipient_local_epoch','recipient_chain_epoch','recipient_ticket','nonce','issued','expires'))
        need(type(ticket)==dict,'recovery ticket required')
        expected={'domain':'MEDINA/4:receipt-recovery','genesis':self.genesis,'namespace':self.active_namespace,
          'agent':g['agent'],'tenant':g['tenant'],'deployment':g['deployment'],'route':g['route'],
          'recipient_grant':gid,'recipient_host':bytes(sa.pubkey(g['delegate'])).hex(),
          'recipient_local_epoch':g['solana']['local_epoch'],'recipient_chain_epoch':g['solana']['chain_epoch'],
          'recipient_ticket':hash_obj(ticket)}
        need(all(a[k]==v for k,v in expected.items()),'recovery recipient or authority binding')
        need(token(a['operation']) and token(a['nonce']) and all(digest(a[k]) for k in
          ('prior_grant','prior_request','prior_receipt','prior_body','prior_host')) and
          integer(a['prior_local_epoch'],1,2**62) and integer(a['prior_chain_epoch'],1,2**62) and
          a['prior_local_epoch']<a['recipient_local_epoch'] and a['prior_chain_epoch']<a['recipient_chain_epoch'],
          'prior recovery binding')
        need(integer(a['issued'],0,2**53) and integer(a['expires'],0,2**53) and
          g['issued']<=a['issued']<=now<a['expires']<=g['expires'] and a['expires']-a['issued']<=MAX_GRANT_TTL,
          'recovery validity')
        verify(bytes.fromhex(self.g['authority']),authorization['signature'],a)
        exact(request,('request','signature'))
        r={'domain':'MEDINA/4:receipt-recovery-request','authorization':hash_obj(a)}
        need(request['request']==r,'recipient proof binding')
        verify(bytes.fromhex(a['recipient_host']),request['signature'],r)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE');self.require_authority_mode(db);ar.observe_clock(db,g['agent'])
        observation=self.solana.observe(g,self.db)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE');self.require_authority_mode(db)
            allowed,height,head=self.admit_ledger(db,g)
            db.commit();db.execute('BEGIN IMMEDIATE')
            self.require_authority_mode(db)
            need(allowed and db.execute('SELECT height,head FROM identity').fetchone()==(height,head),'current deployment denied')
            clock=db.execute('SELECT time_floor FROM lineage WHERE agent=?',(g['agent'],)).fetchone()
            need(clock and max(time.time(),clock[0]/1000)<min(g['expires'],a['expires']),'recovery expired')
            need(not db.execute('SELECT 1 FROM revocations WHERE grant_id=?',(gid,)).fetchone(),'recipient grant revoked')
            eg=db.execute('SELECT id,revoked,grant FROM grants WHERE nonce=?',(g['nonce'],)).fetchone()
            need(not eg or eg==(gid,0,canonical(g)),'recipient grant invalid')
            scoped=ar.validate_ticket(db,ticket,self.active_namespace,g['agent'],a['recipient_host'],
                a['recipient_local_epoch'],gid,g['route'],a['operation'],'receipt')
            evidence=self.solana.admit(db,g,{'epoch':a['recipient_local_epoch'],'host':a['recipient_host']},ticket,observation)
            prior=ar.recorded(db,g['agent'],a['operation'])
            need(prior and prior[0]==a['prior_grant'] and prior[2]==a['prior_request'] and
                prior[3:]==(a['prior_host'],a['prior_local_epoch'],'committed'),'prior operation not terminal or mismatched')
            old=db.execute('SELECT request_hash,state,receipt,body FROM operations WHERE grant_id=? AND id=?',
                 (a['prior_grant'],a['operation'])).fetchone()
            need(old and old[:2]==(a['prior_request'],'committed') and type(old[2])==bytes and type(old[3])==bytes,
                 'terminal retained receipt required')
            original=db.execute('SELECT grant FROM grants WHERE id=?',(a['prior_grant'],)).fetchone()
            need(original,'original authority absent')
            oldg=json.loads(original[0],object_pairs_hook=unique_object)
            need(hash_obj(oldg)==a['prior_grant'] and oldg.get('domain')==sa.DOMAIN and
              all(oldg.get(k)==g[k] for k in ('genesis','namespace','agent','tenant','deployment','route')) and
              bytes(sa.pubkey(oldg['delegate'])).hex()==a['prior_host'],'original authority mismatch')
            ob=self.solana.validate_binding(oldg)
            need(ob['chain_epoch']==a['prior_chain_epoch'] and ob['local_epoch']==a['prior_local_epoch'] and
              all(ob[k]==g['solana'][k] for k in ('owner','program','program_sha256','genesis_hash','agent_id','pda')),
              'original chain authority mismatch')
            rec=json.loads(old[2],object_pairs_hook=unique_object);body=old[3];ce=rec.get('solana_authority',{})
            need(hash_obj(rec)==a['prior_receipt'] and canonical(rec)==old[2] and
              hashlib.sha256(body).hexdigest()==a['prior_body']==rec.get('body_sha256') and
              len(body)==rec.get('bytes') and len(body)<=min(scoped,route['limit'],g['bytes']) and
              all(rec.get(k)==v for k,v in {'domain':'MEDINA/3:solana-active-compute-receipt','genesis':self.genesis,
                'active_namespace':self.active_namespace,'agent':g['agent'],'tenant':g['tenant'],'route':g['route'],
                'grant':a['prior_grant'],'request_id':a['operation'],'host':a['prior_host'],
                'epoch':a['prior_local_epoch'],'resource_ticket':prior[1]}.items()) and
              all(ce.get(k)==v for k,v in {'pda':ob['pda'],'agent_id':ob['agent_id'],'owner':ob['owner'],
                'program':ob['program'],'program_sha256':ob['program_sha256'],'network_genesis':ob['genesis_hash'],
                'chain_epoch':ob['chain_epoch'],'local_epoch':ob['local_epoch']}.items()),'retained receipt evidence mismatch')
            # No untrusted remote calls while consuming. A nonce and prior
            # operation identify one exact recipient authorization. Persist a
            # stable receipt before returning; a lost response is recoverable
            # only while the exact recipient authority remains current.
            existing=db.execute('SELECT nonce,authorization,target_grant,target_ticket,receipt FROM solana_receipt_recovery WHERE old_grant=? AND operation=?',
                (a['prior_grant'],a['operation'])).fetchone()
            enc=canonical({'authorization':authorization,'request':request})
            fixed={'domain':'MEDINA/4:receipt-recovery-receipt','authorization':hash_obj(a),
                  'prior_receipt':a['prior_receipt'],'prior_body':a['prior_body'],'recipient_host':a['recipient_host'],
                  'recipient_grant':gid,'recipient_ticket':a['recipient_ticket']}
            if existing:
                need(existing[:4]==(a['nonce'],enc,gid,a['recipient_ticket']),'recovery already consumed for different authorization')
                recovered=json.loads(existing[4],object_pairs_hook=unique_object)
                exact(recovered,tuple(fixed)+('solana_authority',))
                need(canonical(recovered)==existing[4] and all(recovered[k]==v for k,v in fixed.items()),
                    'stored recovery receipt mismatch')
                historical=recovered['solana_authority'];exact(historical,tuple(evidence))
                need(all(historical[k]==evidence[k] for k in evidence if k not in ('context_slot','finalized_slot')) and
                     integer(historical['context_slot'],0,evidence['context_slot']) and
                     historical['context_slot']==historical['finalized_slot'],'stored recovery authority mismatch')
            else:
                need(not db.execute('SELECT 1 FROM solana_receipt_recovery WHERE nonce=?',(a['nonce'],)).fetchone(),'recovery nonce used')
                recovered={**fixed,'solana_authority':evidence}
                db.execute('INSERT INTO solana_receipt_recovery VALUES(?,?,?,?,?,?,?)',
                  (a['nonce'],a['prior_grant'],a['operation'],enc,gid,a['recipient_ticket'],canonical(recovered)))
            return {'state':'recovered','receipt':rec,'recovery_receipt':recovered,'body_base64':base64.b64encode(body).decode()}

    def revoke(self,signed):
        exact(signed,('revoke','signature'));r=signed['revoke'];exact(r,('domain','genesis','grant'))
        need(r['domain']=='MEDINA/1:compute-revoke' and r['genesis']==self.genesis and digest(r['grant']),'revocation binding')
        verify(bytes.fromhex(self.g['authority']),signed['signature'],r)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE');db.execute('INSERT OR IGNORE INTO revocations VALUES(?)',(r['grant'],))
            db.execute('UPDATE grants SET revoked=1 WHERE id=?',(r['grant'],))
        return {'revoked':True}

class API(BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(15)
    def log_message(self,*_):pass
    def send_json(self,status,data):
        b=canonical(data);self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(b)
    def do_GET(self):
        if self.path=='/healthz':
            g=self.server.gateway;protocol='MEDINA/3:solana-active-compute-gateway' if g.solana else ('MEDINA/2:active-compute-gateway' if g.active_namespace else 'MEDINA/1:compute-gateway')
            self.send_json(200,{'alive':True,'protocol':protocol,'network':'PRIVATE_LOOPBACK_OFFCHAIN','authority':'finalized-solana-and-local' if g.solana else 'local-only'})
        else:self.send_json(404,{'error':'not found'})
    def do_POST(self):
        if self.path not in ('/v1/compute','/v1/revoke','/v1/recover'):self.send_json(404,{'error':'not found'});return
        try:
            n=int(self.headers.get('Content-Length','0'));need(0<n<=8192,'request bound')
            body=json.loads(self.rfile.read(n),object_pairs_hook=unique_object)
            if self.path=='/v1/revoke':result=self.server.gateway.revoke(body)
            elif self.path=='/v1/recover':
                exact(body,('grant','ticket','authorization','request'));result=self.server.gateway.recover(body['grant'],body['ticket'],body['authorization'],body['request'])
            else:
                if self.server.gateway.active_namespace:
                    exact(body,('grant','request','ticket'));result=self.server.gateway.use(body['grant'],body['request'],ticket=body['ticket'])
                else:
                    exact(body,('grant','request'));result=self.server.gateway.use(body['grant'],body['request'])
            self.send_json(200,result)
        except Exception:self.send_json(403,{'error':'invalid or unavailable capability'})

def main():
    p=argparse.ArgumentParser();p.add_argument('genesis');p.add_argument('ledger');p.add_argument('journal');p.add_argument('routes');p.add_argument('--port',type=int,default=8799);m=p.add_mutually_exclusive_group(required=True);m.add_argument('--active-namespace');m.add_argument('--standalone-review',action='store_true',help='explicit isolated MEDINA/1 compatibility review');p.add_argument('--solana-authority-config',help='explicit pinned finalized Solana gate for Active State');a=p.parse_args()
    os.umask(0o077);routes=json.loads(pathlib.Path(a.routes).read_bytes(),object_pairs_hook=unique_object)
    if a.solana_authority_config and not a.active_namespace:p.error('Solana authority requires Active State mode')
    solana_config=json.loads(pathlib.Path(a.solana_authority_config).read_bytes(),object_pairs_hook=unique_object) if a.solana_authority_config else None
    if a.standalone_review and any(r.get('kind')!='vlaptop-observe' for r in routes):p.error('standalone review CLI permits only local governed observer fixture')
    tokens={r['id']:os.environ.get('MPN_VLAPTOP_OBSERVER_'+r['id'],'') for r in routes if r.get('kind')=='vlaptop-observe'}
    server=ThreadingHTTPServer(('127.0.0.1',a.port),API)
    server.gateway=Gateway(json.loads(pathlib.Path(a.genesis).read_bytes(),object_pairs_hook=unique_object),a.ledger,a.journal,routes,tokens,active_namespace=a.active_namespace,solana_config=solana_config);server.serve_forever()
if __name__=='__main__':main()
