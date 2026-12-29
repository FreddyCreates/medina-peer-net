"""Transactional Active State egress delegation; controller-local, not a network API."""
import secrets,time
from active_state import canonical,digest,hex32,identity,integer,MAX_TTL_MS

DOMAIN='MPN/ACTIVE-RESOURCE/1'
MAX_BYTES=262144

def initialize_namespace(active):
    """Initialize once on the SAME private SQLite DB used by Gateway."""
    if active.db.in_transaction:raise ValueError('namespace setup must run outside transaction')
    active.db.executescript("""
    CREATE TABLE IF NOT EXISTS active_resource_meta(id INTEGER PRIMARY KEY CHECK(id=1),namespace TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS active_resource_tickets(id TEXT PRIMARY KEY,body BLOB NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS active_resource_dispatch(agent TEXT NOT NULL,op_id TEXT NOT NULL,grant_id TEXT NOT NULL,
      ticket_id TEXT NOT NULL,request_hash TEXT NOT NULL,host TEXT NOT NULL,epoch INTEGER NOT NULL,state TEXT NOT NULL,
      PRIMARY KEY(agent,op_id));
    """)
    active.db.execute('INSERT OR IGNORE INTO active_resource_meta VALUES(1,?)',(secrets.token_hex(32),))
    return active.db.execute('SELECT namespace FROM active_resource_meta').fetchone()[0]

def namespace(db):
    h=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='active_resource_meta'").fetchone()
    if not h:return None
    r=db.execute('SELECT namespace FROM active_resource_meta WHERE id=1').fetchone()
    if not r:raise ValueError('resource namespace uninitialized')
    return hex32(r[0])

def delegate(active,agent,host,epoch,grant_id,route,op_id,mode,max_bytes,duration_ms):
    """Controller issues one exact execute or receipt-only capability. The
    gateway separately verifies the owner's signed namespace-bound grant."""
    hex32(host);hex32(grant_id);hex32(route);identity(op_id);integer(epoch,1,2**62)
    integer(max_bytes,1,MAX_BYTES);integer(duration_ms,1,MAX_TTL_MS)
    if mode not in ('execute','receipt'):raise ValueError('resource mode')
    active._observe(agent)
    with active.tx():
        h=active._head(agent);active._lease(h,host,epoch);now=active._now(h)
        ns=namespace(active.db)
        if ns is None:raise ValueError('resource namespace not initialized')
        t={'domain':DOMAIN,'namespace':ns,'ticket_id':secrets.token_hex(16),'agent':agent,
           'host':host,'epoch':epoch,'root':h['root'],'version':h['version'],'prior_receipt':h['receipt'],
           'grant':grant_id,'route':route,'op_id':op_id,'mode':mode,'max_bytes':max_bytes,'deadline':min(h['expires'],now+duration_ms)}
        active.db.execute('INSERT INTO active_resource_tickets(id,body) VALUES (?,?)',(t['ticket_id'],canonical(t)))
        return t

def revoke(active,ticket):
    with active.tx():
        row=active.db.execute('SELECT body FROM active_resource_tickets WHERE id=?',(ticket['ticket_id'],)).fetchone()
        if not row or row[0]!=canonical(ticket):raise ValueError('unknown resource ticket')
        active.db.execute('UPDATE active_resource_tickets SET revoked=1 WHERE id=?',(ticket['ticket_id'],))

def observe_clock(db,agent,now_ms=None):
    """Caller commits this before later authorization can fail."""
    now=time.time_ns()//1_000_000 if now_ms is None else now_ms
    r=db.execute('SELECT time_floor FROM lineage WHERE agent=?',(agent,)).fetchone()
    if not r:raise ValueError('unknown active agent')
    db.execute('UPDATE lineage SET time_floor=? WHERE agent=?',(max(integer(now,0,2**62),r[0]),agent))

def validate_ticket(db,t,ns,agent,host,epoch,grant_id,route,op_id,mode,now_ms=None):
    """Caller MUST hold BEGIN IMMEDIATE on the shared DB; no remote call
    under this lock. ActiveState checkpoint and lease changes use same lock."""
    if not db.in_transaction:raise ValueError('resource admission transaction required')
    if type(t)!=dict:raise ValueError('resource ticket required')
    expected={'domain':DOMAIN,'namespace':ns,'agent':agent,'host':host,'epoch':epoch,'grant':grant_id,'route':route,'op_id':op_id,'mode':mode}
    if any(t.get(k)!=v for k,v in expected.items()):raise ValueError('resource scope mismatch')
    if namespace(db)!=ns:raise ValueError('namespace changed')
    row=db.execute('SELECT body,revoked FROM active_resource_tickets WHERE id=?',(t.get('ticket_id'),)).fetchone()
    if not row or row[0]!=canonical(t) or row[1]:raise ValueError('unknown/tampered/revoked delegation')
    h=db.execute('SELECT host,epoch,expires,time_floor,root,version,receipt FROM lineage WHERE agent=?',(agent,)).fetchone()
    now=time.time_ns()//1_000_000 if now_ms is None else now_ms
    if not h or h[0]!=host or h[1]!=epoch or max(now,h[3])>=min(h[2],t['deadline']):
        raise ValueError('stale/foreign/expired current host')
    if (t['root'],t['version'],t['prior_receipt'])!=(h[4],h[5],h[6]):raise ValueError('stale Active State checkpoint')
    return integer(t['max_bytes'],1,MAX_BYTES)

def recorded(db,agent,op_id):
    return db.execute('SELECT grant_id,ticket_id,request_hash,host,epoch,state FROM active_resource_dispatch WHERE agent=? AND op_id=?',(agent,op_id)).fetchone()

def reserve(db,agent,op_id,grant_id,ticket,request_hash):
    if db.execute("SELECT 1 FROM active_resource_dispatch WHERE agent=? AND state='pending'",(agent,)).fetchone():
        raise ValueError('unresolved logical-agent egress; no new dispatch')
    if recorded(db,agent,op_id):raise ValueError('logical operation already admitted')
    db.execute('INSERT INTO active_resource_dispatch VALUES(?,?,?,?,?,?,?,?)',(agent,op_id,grant_id,ticket['ticket_id'],request_hash,ticket['host'],ticket['epoch'],'pending'))

def commit(db,agent,op_id,grant_id,request_hash):
    if db.execute("UPDATE active_resource_dispatch SET state='committed' WHERE agent=? AND op_id=? AND grant_id=? AND request_hash=? AND state='pending'",(agent,op_id,grant_id,request_hash)).rowcount!=1:
        raise ValueError('resource receipt fence')
