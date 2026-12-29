"""Opt-in, authenticated fixed-chunk checkpoints for a single owner-agent scope.

No compression, global deduplication, key export, transport or remote execution.
The manifest is a full ordered index; restoration does not walk delta history.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DOMAIN = "MPN/ACTIVE-CHECKPOINT/2"
CHUNK = 4096
MAX_STATE = 1024 * 1024
MAX_CHUNKS = MAX_STATE // CHUNK
MAX_MANIFEST = 64 * 1024

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def exact(value, fields):
    require(type(value) is dict and set(value) == set(fields), "compact schema")

def hexstr(value, count):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % count, value),
            "compact hexadecimal field")
    return value

def number(value, low, high):
    require(type(value) is int and low <= value <= high, "compact integer bounds")
    return value

def identity(agent):
    require(type(agent) is str and re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", agent),
            "compact agent identity")
    return agent

def b64(data):
    return base64.b64encode(data).decode("ascii")

def unb64(value, limit):
    require(type(value) is str and len(value) <= 4*((limit+2)//3), "compact encoding size")
    raw=base64.b64decode(value, validate=True)
    require(len(raw)<=limit and b64(raw)==value, "compact encoding")
    return raw

def parse(raw):
    value=json.loads(raw)
    require(canonical(value)==raw, "noncanonical compact payload")
    return value

def keys(master, agent, scope):
    require(type(master) is bytes and len(master)==32, "checkpoint master key")
    identity(agent);hexstr(scope,64)
    def derive(purpose):
        return HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes.fromhex(scope),
                    info=canonical({"domain":DOMAIN,"agent":agent,"purpose":purpose})).derive(master)
    return (derive("chunk-id"),derive("chunk-encryption"),derive("manifest-encryption"),
            derive("payload-authentication"))

def mac(key, raw):
    return hmac.new(key,raw,hashlib.sha256).hexdigest()

def payload_digest(master,agent,scope,raw):
    return mac(keys(master,agent,scope)[3],raw)

def manifest_aad(agent,scope,version,parent):
    identity(agent);hexstr(scope,64);number(version,0,2**62)
    if version==0:require(parent is None,"compact genesis parent")
    else:hexstr(parent,64)
    return {"domain":DOMAIN,"agent":agent,"scope":scope,"version":version,"parent":parent,
            "chunk_bytes":CHUNK}

def chunk_aad(agent,scope,chunk_id,length):
    return canonical({"domain":DOMAIN,"purpose":"chunk","agent":agent,"scope":scope,
                      "id":chunk_id,"length":length})

def setup(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS compact_checkpoint_policy(
      agent TEXT PRIMARY KEY, scope TEXT UNIQUE NOT NULL, first_version INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS compact_checkpoint_chunks(
      scope TEXT NOT NULL, id TEXT NOT NULL, length INTEGER NOT NULL, nonce TEXT NOT NULL,
      ciphertext BLOB NOT NULL, PRIMARY KEY(scope,id), UNIQUE(scope,nonce));
    CREATE TABLE IF NOT EXISTS compact_checkpoint_nonces(
      scope TEXT NOT NULL, nonce TEXT NOT NULL, PRIMARY KEY(scope,nonce));
    CREATE TABLE IF NOT EXISTS compact_checkpoint_revocations(ticket TEXT PRIMARY KEY);
    CREATE TRIGGER IF NOT EXISTS compact_checkpoint_no_legacy_evidence
    BEFORE INSERT ON evidence
    WHEN EXISTS(SELECT 1 FROM compact_checkpoint_policy c
                WHERE c.agent=NEW.agent AND NEW.version>=c.first_version)
    AND NOT EXISTS(SELECT 1 FROM compact_checkpoint_policy c JOIN checkpoints p
       ON p.root=json_extract(CAST(NEW.record AS TEXT),'$.root')
       WHERE c.agent=NEW.agent AND json_extract(CAST(p.packet AS TEXT),'$.aad.domain')='MPN/ACTIVE-CHECKPOINT/2'
       AND json_extract(CAST(p.packet AS TEXT),'$.aad.agent')=NEW.agent
       AND json_extract(CAST(p.packet AS TEXT),'$.aad.scope')=c.scope
       AND json_extract(CAST(p.packet AS TEXT),'$.aad.version')=NEW.version)
    BEGIN SELECT RAISE(ABORT,'compact checkpoint requires v2 writer'); END;
    CREATE TRIGGER IF NOT EXISTS compact_checkpoint_monotonic_head
    BEFORE UPDATE OF version,root,receipt ON lineage
    WHEN EXISTS(SELECT 1 FROM compact_checkpoint_policy c WHERE c.agent=NEW.agent)
      AND (NEW.version<OLD.version OR NEW.version>OLD.version+1
           OR (NEW.version=OLD.version AND (NEW.root!=OLD.root OR NEW.receipt!=OLD.receipt)))
    BEGIN SELECT RAISE(ABORT,'compact checkpoint head must advance one version'); END;
    CREATE TRIGGER IF NOT EXISTS compact_checkpoint_no_legacy_head
    BEFORE UPDATE OF version,root ON lineage
    WHEN EXISTS(SELECT 1 FROM compact_checkpoint_policy c
                WHERE c.agent=NEW.agent AND NEW.version>=c.first_version)
    AND NOT EXISTS(SELECT 1 FROM compact_checkpoint_policy c JOIN checkpoints p ON p.root=NEW.root
       JOIN evidence e ON e.agent=NEW.agent AND e.version=NEW.version AND e.receipt=NEW.receipt
       WHERE c.agent=NEW.agent AND json_extract(CAST(p.packet AS TEXT),'$.aad.domain')='MPN/ACTIVE-CHECKPOINT/2'
       AND json_extract(CAST(p.packet AS TEXT),'$.aad.agent')=NEW.agent
       AND json_extract(CAST(p.packet AS TEXT),'$.aad.scope')=c.scope
       AND json_extract(CAST(p.packet AS TEXT),'$.aad.version')=NEW.version
       AND json_extract(CAST(e.record AS TEXT),'$.root')=NEW.root)
    BEGIN SELECT RAISE(ABORT,'compact checkpoint requires v2 head'); END;
    CREATE TRIGGER IF NOT EXISTS compact_checkpoint_policy_immutable
    BEFORE UPDATE ON compact_checkpoint_policy
    BEGIN SELECT RAISE(ABORT,'compact policy immutable'); END;
    CREATE TRIGGER IF NOT EXISTS compact_checkpoint_policy_no_delete
    BEFORE DELETE ON compact_checkpoint_policy
    BEGIN SELECT RAISE(ABORT,'compact policy immutable'); END;
    """)

def policy(db,agent):
    row=db.execute("SELECT scope,first_version FROM compact_checkpoint_policy WHERE agent=?",(agent,)).fetchone()
    return (hexstr(row[0],64),number(row[1],0,2**62)) if row else None

def activate(db,agent,first_version):
    require(db.in_transaction,"compact activation transaction")
    identity(agent);number(first_version,0,2**62)
    old=policy(db,agent)
    if old:return old
    scope=secrets.token_hex(32)
    db.execute("INSERT INTO compact_checkpoint_policy VALUES(?,?,?)",(agent,scope,first_version))
    return scope,first_version

def fresh_nonce(db,scope,manifest=False):
    # Unique persisted nonce per scope and key domain. Generate before AEAD
    # and check while the same SQLite write transaction excludes competitors.
    table="compact_checkpoint_nonces" if manifest else "compact_checkpoint_chunks"
    for _ in range(8):
        nonce=secrets.token_hex(12)
        if not db.execute("SELECT 1 FROM "+table+" WHERE scope=? AND nonce=?",(scope,nonce)).fetchone():
            if manifest:db.execute("INSERT INTO compact_checkpoint_nonces VALUES(?,?)",(scope,nonce))
            return nonce
    raise ValueError("compact nonce generation collision")

def decrypt_chunk(agent,scope,entry,row,derived):
    ident,length=entry["id"],entry["length"]
    exact(row,("id","length","nonce","ciphertext"))
    require(row["id"]==ident and type(row["length"]) is int and row["length"]==length,"chunk identity")
    ciphertext=unb64(row["ciphertext"],CHUNK+16)
    require(len(ciphertext)==length+16,"chunk ciphertext length")
    nonce=bytes.fromhex(hexstr(row["nonce"],24))
    data=AESGCM(derived[1]).decrypt(nonce,ciphertext,chunk_aad(agent,scope,ident,length))
    require(len(data)==length and hmac.compare_digest(mac(derived[0],data),ident),"chunk keyed identity mismatch")
    return data

def chunk_row(db,scope,ident):
    row=db.execute("SELECT length,nonce,ciphertext FROM compact_checkpoint_chunks WHERE scope=? AND id=?",(scope,ident)).fetchone()
    require(row is not None,"missing compact chunk")
    return {"id":ident,"length":row[0],"nonce":row[1],"ciphertext":b64(row[2])}

def store(db,master,agent,scope,version,parent,raw):
    require(db.in_transaction,"compact write transaction")
    require(type(raw) is bytes and 1<=len(raw)<=MAX_STATE,"compact state bounds")
    aad=manifest_aad(agent,scope,version,parent);derived=keys(master,agent,scope)
    entries=[];seen={}
    for start in range(0,len(raw),CHUNK):
        data=raw[start:start+CHUNK];ident=mac(derived[0],data)
        entry={"id":ident,"length":len(data)};entries.append(entry)
        if ident in seen:
            require(seen[ident]==data,"same-state chunk identifier collision")
            continue
        seen[ident]=data
        if db.execute("SELECT 1 FROM compact_checkpoint_chunks WHERE scope=? AND id=?",(scope,ident)).fetchone():
            require(decrypt_chunk(agent,scope,entry,chunk_row(db,scope,ident),derived)==data,"existing chunk mismatch")
        else:
            nonce=fresh_nonce(db,scope)
            encrypted=AESGCM(derived[1]).encrypt(bytes.fromhex(nonce),data,chunk_aad(agent,scope,ident,len(data)))
            db.execute("INSERT INTO compact_checkpoint_chunks VALUES(?,?,?,?,?)",(scope,ident,len(data),nonce,encrypted))
    manifest={"total_bytes":len(raw),"payload_mac":mac(derived[3],raw),"chunks":entries}
    nonce=fresh_nonce(db,scope,True)
    plain=canonical(manifest);require(len(plain)<=MAX_MANIFEST,"manifest bounds")
    return {"aad":aad,"nonce":nonce,"ciphertext":b64(AESGCM(derived[2]).encrypt(bytes.fromhex(nonce),plain,canonical(aad)))}

def manifest(master,packet,root,agent,scope,version,parent):
    exact(packet,("aad","nonce","ciphertext"))
    aad=manifest_aad(agent,scope,version,parent)
    nonce=bytes.fromhex(hexstr(packet["nonce"],24))
    ciphertext=unb64(packet["ciphertext"],MAX_MANIFEST+16)
    require(packet["aad"]==aad and hashlib.sha256(canonical(packet)).hexdigest()==hexstr(root,64),"manifest lineage mismatch")
    derived=keys(master,agent,scope)
    raw=AESGCM(derived[2]).decrypt(nonce,ciphertext,canonical(aad))
    require(len(raw)<=MAX_MANIFEST,"manifest length")
    m=parse(raw);exact(m,("total_bytes","payload_mac","chunks"))
    total=number(m["total_bytes"],1,MAX_STATE);hexstr(m["payload_mac"],64)
    entries=m["chunks"];require(type(entries) is list and len(entries)==(total+CHUNK-1)//CHUNK<=MAX_CHUNKS,"chunk count")
    for i,entry in enumerate(entries):
        exact(entry,("id","length"));hexstr(entry["id"],64)
        require(type(entry["length"]) is int and entry["length"]==min(CHUNK,total-i*CHUNK),"ordered chunk lengths")
    return m,derived

def reconstruct(agent,scope,m,derived,lookup):
    pieces=[];decoded={}
    for entry in m["chunks"]:
        ident=entry["id"]
        if ident not in decoded:decoded[ident]=decrypt_chunk(agent,scope,entry,lookup(ident),derived)
        require(len(decoded[ident])==entry["length"],"reused chunk length")
        pieces.append(decoded[ident])
    raw=b"".join(pieces)
    require(len(raw)==m["total_bytes"] and hmac.compare_digest(mac(derived[3],raw),m["payload_mac"]),"payload authentication")
    return parse(raw)

def restore(db,master,packet,root,agent,scope,version,parent):
    m,derived=manifest(master,packet,root,agent,scope,version,parent)
    return reconstruct(agent,scope,m,derived,lambda ident:chunk_row(db,scope,ident))

def inventory(known):
    require(type(known) is list and len(known)<=MAX_CHUNKS,"cache inventory bounds")
    for ident in known:hexstr(ident,64)
    require(known==sorted(set(known)),"cache inventory canonical order")
    return known

def transfer_message(ticket,known):
    return canonical({"domain":DOMAIN+":transfer","ticket":ticket,"known":inventory(known)})

def bundle(db,master,packet,root,agent,scope,version,parent,known):
    m,derived=manifest(master,packet,root,agent,scope,version,parent)
    seen=set(inventory(known));rows=[]
    # Validate all referenced retained ciphertext before returning bundle.
    rows_by_id={}
    def lookup(ident):
        if ident not in rows_by_id:rows_by_id[ident]=chunk_row(db,scope,ident)
        return rows_by_id[ident]
    reconstruct(agent,scope,m,derived,lookup)
    for entry in m["chunks"]:
        ident=entry["id"]
        if ident not in seen:
            rows.append(lookup(ident));seen.add(ident)
    return {"domain":DOMAIN+":bundle","manifest":packet,"chunks":rows}

def restore_bundle(master,bundle,root,agent,scope,version,parent,cache=None):
    """Owner-side offline restore. Cache stores scoped ciphertext only, never keys or plaintext."""
    exact(bundle,("domain","manifest","chunks"))
    require(bundle["domain"]==DOMAIN+":bundle" and type(bundle["chunks"]) is list
            and len(bundle["chunks"])<=MAX_CHUNKS,"bundle schema")
    require(cache is None or type(cache) is dict,"cache schema")
    m,derived=manifest(master,bundle["manifest"],root,agent,scope,version,parent)
    allowed={entry["id"] for entry in m["chunks"]};supplied={}
    for row in bundle["chunks"]:
        exact(row,("id","length","nonce","ciphertext"));ident=hexstr(row["id"],64)
        require(ident in allowed and ident not in supplied,"foreign or duplicate chunk")
        supplied[ident]=row
    def lookup(ident):
        row=supplied.get(ident)
        if row is None and cache is not None:row=cache.get((scope,ident))
        require(row is not None,"missing bundle chunk")
        return row
    result=reconstruct(agent,scope,m,derived,lookup)
    # No partial cache writes on failure; caller manages bounded eviction.
    if cache is not None:
        for ident,row in supplied.items():cache[(scope,ident)]=dict(row)
    return result
