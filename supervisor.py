"""Durable single-coordinator queue for always-on private sovereign agents.
Signed submissions only; chain blocks, not local queue status, certify execution."""
import argparse,json,pathlib,sqlite3,time,fcntl,os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chain import canonical,hash_obj,verify_votes,block_id,validate_genesis
from node import network_tick,rpc
def connect(path,g):
    db=sqlite3.connect(path,timeout=30)
    db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
    db.execute('CREATE TABLE IF NOT EXISTS metadata (id INTEGER PRIMARY KEY CHECK(id=1),genesis TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS commands (nonce INTEGER PRIMARY KEY,digest TEXT NOT NULL,event TEXT NOT NULL,status TEXT NOT NULL,receipt TEXT)')
    db.execute('INSERT OR IGNORE INTO metadata VALUES(1,?)',(hash_obj(g),));db.commit()
    if db.execute('SELECT genesis FROM metadata WHERE id=1').fetchone()[0]!=hash_obj(g):db.close();raise ValueError('Queue bound to another genesis')
    return db
def submit(db,g,e):
    if g['protocol']!='VQCHAIN/3' or e.get('type')!='command':raise ValueError('Signed agent command required')
    c=e['command']
    if c.get('domain')!='VQCHAIN/3:agent-command' or c.get('genesis')!=hash_obj(g) or type(c.get('nonce'))!=int or c['nonce']<=0:raise ValueError('Command domain or nonce')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(g['authority'])).verify(bytes.fromhex(e['signature']),canonical(c))
    d=hash_obj(e);n=c['nonce']
    db.execute('BEGIN IMMEDIATE')
    try:
        old=db.execute('SELECT digest,status FROM commands WHERE nonce=?',(n,)).fetchone()
        if old:
            if old[0]!=d:
                if old[1]!='rejected':raise ValueError('Different command already queued for nonce')
                db.execute('UPDATE commands SET digest=?,event=?,status=\'pending\',receipt=NULL WHERE nonce=?',(d,canonical(e).decode(),n));old=(d,'pending')
            status=old[1]
        else:db.execute('INSERT INTO commands VALUES(?,?,?,?,NULL)',(n,d,canonical(e).decode(),'pending'));status='pending'
        db.commit();return {'nonce':n,'digest':d,'status':status}
    except BaseException:db.rollback();raise
def find_committed(g,peers,nonce):
    # Every candidate block is checked against the fixed genesis and validator quorum.
    for peer in peers:
        try:
            h=rpc(peer,'/head')
            if h['genesis']!=hash_obj(g) or h['state']['nonce']<nonce:continue
            parent=hash_obj(g)
            for i in range(1,h['height']+1):
                b=rpc(peer,f'/block/{i}');verify_votes(g,b);header=b['header']
                if header['genesis']!=hash_obj(g) or header['height']!=i or header['parent']!=parent:raise ValueError('Block chain mismatch')
                parent=block_id(b);e=header['event']
                if e['type']=='command' and e['command']['nonce']==nonce:return b
        except Exception:continue
    return None
def step(db,g,peers,journal=None):
    row=db.execute("SELECT nonce,digest,event FROM commands WHERE status='pending' ORDER BY nonce LIMIT 1").fetchone()
    if not row:return network_tick(g,peers,journal=journal)
    n,d,e=row;event=json.loads(e)
    b=find_committed(g,peers,n)
    if b is None:
        # A single caller owns coordinator submission; chain rejects invalid commands.
        b=network_tick(g,peers,event,journal=journal)
        if b is None:raise RuntimeError('Command did not commit')
        if b['header']['event'].get('command',{}).get('nonce')!=n:return b
    status='confirmed' if hash_obj(b['header']['event'])==d else 'conflict'
    db.execute('UPDATE commands SET status=?,receipt=? WHERE nonce=?',(status,canonical(b).decode(),n));db.commit()
    return b
def main():
    p=argparse.ArgumentParser();p.add_argument('genesis',type=pathlib.Path);p.add_argument('queue',type=pathlib.Path)
    sub=p.add_subparsers(dest='cmd',required=True)
    x=sub.add_parser('submit');x.add_argument('command',type=pathlib.Path)
    sub.add_parser('status')
    x=sub.add_parser('run');x.add_argument('peers',nargs=4);x.add_argument('--interval',type=float,default=1.0)
    a=p.parse_args();g=json.loads(a.genesis.read_bytes());validate_genesis(g)
    if g['protocol']!='VQCHAIN/3':p.error('V3 required')
    os.umask(0o077)
    with connect(a.queue,g) as db:
        if a.cmd=='submit':print(json.dumps(submit(db,g,json.loads(a.command.read_bytes()))));return
        if a.cmd=='status':print(json.dumps([{'nonce':n,'digest':d,'status':s,'receipt':json.loads(r) if r else None} for n,d,s,r in db.execute('SELECT nonce,digest,status,receipt FROM commands ORDER BY nonce')],indent=2));return
        if not 0.1<=a.interval<=60:p.error('interval')
        with open(str(a.queue)+'.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            while True:
                try:
                    b=step(db,g,a.peers,str(a.queue)+'.proposal')
                    if b is not None:print(json.dumps({'height':b['header']['height'],'id':block_id(b)}),flush=True)
                except Exception as e:
                    # Keep durable pending command; explicit operator correction/reconciliation if invalid.
                    print(json.dumps({'error':str(e),'retry':True}),flush=True)
                time.sleep(a.interval)
if __name__=='__main__':main()
