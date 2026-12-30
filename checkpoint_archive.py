"""Owner-local encrypted checkpoint cold archives and missing-data repair.

This does not restore authority, tickets, leases, gateway state or topology.
A repair can restore only missing immutable ciphertext for evidence already
present in an explicitly pinned current canonical journal. No deletion.
"""
import base64
import hashlib
import json
import os
import pathlib
import secrets
import stat
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from active_state import canonical,digest,identity,integer,hex32,signable,agent_key,restore
import compact_checkpoint as compact

FORMAT="MPN/CHECKPOINT-COLD-ARCHIVE/1"
MAX_VERSIONS=16
MAX_CHUNKS=MAX_VERSIONS*compact.MAX_CHUNKS
MAX_PLAIN=24*1024*1024
MAX_FILE=4*((MAX_PLAIN+16+2)//3)+4096

def require(ok,message):
    if not ok:raise ValueError(message)

def exact(obj,fields):
    require(type(obj) is dict and set(obj)==set(fields),"archive schema")

def pin(value):
    exact(value,("version","root","receipt"))
    integer(value["version"],0,2**62);hex32(value["root"]);hex32(value["receipt"])
    return value

def current_pin(active,agent):
    """Controller-side pin only; use canonical verified evidence for the expected pin."""
    head=active._head(identity(agent))
    return {"version":head["version"],"root":head["root"],"receipt":head["receipt"]}

def bounds(first,last):
    integer(first,0,2**62);integer(last,first,2**62)
    require(last-first+1<=MAX_VERSIONS,"archive version range exceeded")

def key(master,header):
    require(type(master) is bytes and len(master)==32,"archive master key")
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes.fromhex(header["salt"]),
        info=canonical({"format":FORMAT,"purpose":"cold-archive","agent":header["agent"],
                        "first":header["first"],"last":header["last"],"snapshot":header["snapshot"]})).derive(master)

def policy_view(active,agent):
    policy=compact.policy(active.db,agent)
    return None if policy is None else {"scope":policy[0],"first_version":policy[1]}

def evidence(active,agent,version,head):
    """Exact existing immutable evidence; packet may be missing for repair."""
    integer(version,0,head["version"])
    row=active.db.execute("SELECT receipt,record FROM evidence WHERE agent=? AND version=?",(agent,version)).fetchone()
    require(row is not None,"canonical archive evidence absent")
    rec=json.loads(row["record"]);receipt=hex32(row["receipt"])
    require(type(rec) is dict and canonical(rec)==row["record"] and digest(rec)==receipt and
            rec.get("agent")==agent and rec.get("version")==version,"canonical archive evidence mismatch")
    hex32(rec["root"])
    if version:
        previous=active.db.execute("SELECT receipt,record FROM evidence WHERE agent=? AND version=?",(agent,version-1)).fetchone()
        require(previous is not None,"archive parent evidence absent")
        pr=json.loads(previous["record"])
        require(canonical(pr)==previous["record"] and digest(pr)==previous["receipt"] and
                (pr.get("agent"),pr.get("version"),pr.get("root"),previous["receipt"])==
                (agent,version-1,rec["parent"],rec["previous_receipt"]),"archive parent evidence mismatch")
    else:require(rec["parent"] is None and rec["previous_receipt"] is None,"archive genesis mismatch")
    if version==head["version"]:
        require((rec["root"],receipt)==(head["root"],head["receipt"]),"archive canonical head mismatch")
    return receipt,rec

def verify_state(active,agent,version,rec,p):
    state=active._restore_packet(agent,version,rec["parent"],rec["root"],p)
    if version:
        t=rec["ticket"];signed=signable(t,state,rec["ticks"],rec["evidence"])
        require((t["agent"],t["version"],t["root"],t["prior_receipt"])==
                (agent,version-1,rec["parent"],rec["previous_receipt"]),"archive signed ticket lineage")
        require(active._evidence_digest(agent,version,state,rec)==rec["state_digest"] and
                hashlib.sha256(signed).hexdigest()==rec["request_hash"],"archive signed state mismatch")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(t["host"])).verify(bytes.fromhex(rec["worker_signature"]),signed)
    return state

def envelope_header(agent,first,last,snapshot,salt,nonce):
    identity(agent);bounds(first,last);pin(snapshot)
    require(last<=snapshot["version"],"archive extends beyond snapshot")
    compact.hexstr(salt,64);compact.hexstr(nonce,24)
    return {"format":FORMAT,"agent":agent,"first":first,"last":last,"snapshot":snapshot,"salt":salt,"nonce":nonce}

def encode_envelope(master,header,payload):
    plain=canonical(payload);require(len(plain)<=MAX_PLAIN,"archive payload too large; choose smaller range")
    ciphertext=AESGCM(key(master,header)).encrypt(bytes.fromhex(header["nonce"]),plain,canonical(header))
    return canonical({**header,"ciphertext":base64.b64encode(ciphertext).decode("ascii")})

def parse_envelope(blob):
    require(type(blob) is bytes and 0<len(blob)<=MAX_FILE,"archive file size")
    outer=json.loads(blob);exact(outer,("format","agent","first","last","snapshot","salt","nonce","ciphertext"))
    require(outer["format"]==FORMAT,"archive format unsupported")
    header=envelope_header(outer["agent"],outer["first"],outer["last"],outer["snapshot"],outer["salt"],outer["nonce"])
    ciphertext=compact.unb64(outer["ciphertext"],MAX_PLAIN+16)
    require(canonical({**header,"ciphertext":outer["ciphertext"]})==blob,"archive encoding not canonical")
    return header,ciphertext

def decode_envelope(master,blob):
    header,ciphertext=parse_envelope(blob)
    plain=AESGCM(key(master,header)).decrypt(bytes.fromhex(header["nonce"]),ciphertext,canonical(header))
    require(len(plain)<=MAX_PLAIN,"archive payload bounds")
    p=json.loads(plain);require(canonical(p)==plain,"archive payload not canonical")
    exact(p,("policy","records","chunks"));return header,p

def export_archive(active,agent,first,last,expected_head):
    """Return encrypted owner-held archive bytes for a bounded exact range."""
    identity(agent);bounds(first,last);pin(expected_head)
    with active.tx():
        actual=current_pin(active,agent);require(actual==expected_head,"archive head pin changed")
        require(last<=actual["version"],"archive range beyond current head")
        evidence(active,agent,actual["version"],actual)
        records=[];chunks={};budget=0;policy=policy_view(active,agent);manifest_nonces=set()
        for version in range(first,last+1):
            receipt,rec=evidence(active,agent,version,actual)
            row=active.db.execute("SELECT packet FROM checkpoints WHERE root=?",(rec["root"],)).fetchone()
            require(row is not None,"archive source packet missing")
            p=json.loads(row["packet"])
            require(canonical(p)==row["packet"] and digest(p)==rec["root"],"archive source packet mismatch")
            verify_state(active,agent,version,rec,p)
            item={"receipt":receipt,"record":rec,"packet":p}
            budget+=len(canonical(item));require(budget<=MAX_PLAIN,"archive range too large")
            records.append(item)
            scope=active._packet_format(agent,version,p)
            if scope:
                m,_=compact.manifest(active.key,p,rec["root"],agent,scope,version,rec["parent"])
                require(active.db.execute("SELECT 1 FROM compact_checkpoint_nonces WHERE scope=? AND nonce=?",
                    (scope,p["nonce"])).fetchone() is not None,"archive source manifest nonce missing")
                require(p["nonce"] not in manifest_nonces,"archive source manifest nonce reused")
                manifest_nonces.add(p["nonce"])
                for entry in m["chunks"]:
                    ident=entry["id"]
                    if ident not in chunks:
                        item=compact.chunk_row(active.db,scope,ident)
                        budget+=len(canonical(item));require(budget<=MAX_PLAIN,"archive range too large")
                        chunks[ident]=item
        require(len(chunks)<=MAX_CHUNKS,"archive chunk bounds")
        payload={"policy":policy,"records":records,"chunks":[chunks[i] for i in sorted(chunks)]}
        header=envelope_header(agent,first,last,actual,secrets.token_hex(32),secrets.token_hex(12))
        # Serialize while the same read/write lock retains the exact pinned
        # snapshot. No network, lease or authority state is touched.
        return encode_envelope(active.key,header,payload)

def supplied_chunks(chunks):
    require(type(chunks) is list and len(chunks)<=MAX_CHUNKS,"archive chunk bounds")
    supplied={}
    for item in chunks:
        exact(item,("id","length","nonce","ciphertext"))
        ident=compact.hexstr(item["id"],64);integer(item["length"],1,compact.CHUNK)
        compact.hexstr(item["nonce"],24);data=compact.unb64(item["ciphertext"],compact.CHUNK+16)
        require(len(data)==item["length"]+16 and ident not in supplied,"archive chunk encoding or duplicate")
        supplied[ident]=(item,data)
    return supplied

def restore_archived_state(master,blob,agent,expected_snapshot,version,expected_receipt):
    """Offline owner data read, never an ActiveState journal import.

    Expected snapshot and target receipt must be retained independently.
    An authenticated bounded range is not proof of an unobserved newer
    chain head; this function returns data only, no live authority.
    """
    identity(agent);pin(expected_snapshot);hex32(expected_receipt)
    header,payload=decode_envelope(master,blob)
    require(header["agent"]==agent and header["snapshot"]==expected_snapshot,"archive offline pin mismatch")
    first,last=header["first"],header["last"];integer(version,first,last)
    records=payload["records"];require(type(records) is list and len(records)==last-first+1,"archive record bounds")
    policy=payload["policy"]
    if policy is not None:
        exact(policy,("scope","first_version"));compact.hexstr(policy["scope"],64);integer(policy["first_version"],0,2**62)
    supplied=supplied_chunks(payload["chunks"]);wanted=set();prior=None;target=None;found=False;nonces=set()
    for index,item in enumerate(records,first):
        exact(item,("receipt","record","packet"));rec=item["record"];receipt=hex32(item["receipt"]);p=item["packet"]
        require(type(rec) is dict and rec.get("agent")==agent and rec.get("version")==index and
                digest(rec)==receipt and digest(p)==rec.get("root"),"archive offline record mismatch")
        if prior is not None:require((rec["parent"],rec["previous_receipt"])==prior,"archive offline range lineage mismatch")
        elif not index:require(rec["parent"] is None and rec["previous_receipt"] is None,"archive offline genesis mismatch")
        else:hex32(rec["parent"]);hex32(rec["previous_receipt"])
        enabled=policy is not None and index>=policy["first_version"]
        is_compact=type(p) is dict and type(p.get("aad")) is dict and p["aad"].get("domain")==compact.DOMAIN
        require(enabled==is_compact,"archive offline version policy mismatch")
        if enabled:
            scope=policy["scope"];m,_=compact.manifest(master,p,rec["root"],agent,scope,index,rec["parent"])
            ids={entry["id"] for entry in m["chunks"]};require(ids<=set(supplied),"archive offline missing chunk")
            wanted.update(ids);require(p["nonce"] not in nonces,"archive offline manifest nonce reused");nonces.add(p["nonce"])
            bundle={"domain":compact.DOMAIN+":bundle","manifest":p,"chunks":[supplied[i][0] for i in sorted(ids)]}
            state=compact.restore_bundle(master,bundle,rec["root"],agent,scope,index,rec["parent"])
            if index:
                require(rec.get("state_digest_mode")=="scope-hmac-sha256","archive offline evidence mode")
                state_digest=compact.payload_digest(master,agent,scope,canonical(state))
        else:
            state=restore(agent_key(master,agent),p,rec["root"],agent,index,rec["parent"])
            if index:
                require("state_digest_mode" not in rec,"archive offline legacy evidence mode")
                state_digest=digest(state)
        if index:
            ticket=rec["ticket"];signed=signable(ticket,state,rec["ticks"],rec["evidence"])
            require((ticket["agent"],ticket["version"],ticket["root"],ticket["prior_receipt"])==
                    (agent,index-1,rec["parent"],rec["previous_receipt"]) and
                    state_digest==rec["state_digest"] and hashlib.sha256(signed).hexdigest()==rec["request_hash"],
                    "archive offline signed evidence mismatch")
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(ticket["host"])).verify(bytes.fromhex(rec["worker_signature"]),signed)
        if index==version:
            require(receipt==expected_receipt,"archive offline target receipt differs")
            target=state;found=True
        prior=(rec["root"],receipt)
    require(wanted==set(supplied) and found,"archive offline chunk/target mismatch")
    if last==expected_snapshot["version"]:
        require(prior==(expected_snapshot["root"],expected_snapshot["receipt"]),"archive offline snapshot mismatch")
    return target

def repair_archive(active,agent,blob,expected_head):
    """Atomically restore missing immutable ciphertext only to existing history.

    Conflicting data, missing evidence, policy/lineage changes or bad archive
    authentication fail closed. Replaying an exact completed repair is a no-op.
    """
    identity(agent);pin(expected_head)
    header,payload=decode_envelope(active.key,blob)
    require(header["agent"]==agent,"foreign archive agent")
    first,last=header["first"],header["last"]
    records=payload["records"];chunks=payload["chunks"]
    require(type(records) is list and len(records)==last-first+1 and type(chunks) is list
            and len(chunks)<=MAX_CHUNKS,"archive record/chunk bounds")
    with active.tx():
        actual=current_pin(active,agent);require(actual==expected_head,"repair head pin changed")
        snapshot=header["snapshot"]
        require(snapshot["version"]<=actual["version"],"archive snapshot ahead of current canonical head")
        anchor_receipt,anchor=evidence(active,agent,snapshot["version"],actual)
        require((anchor["root"],anchor_receipt)==(snapshot["root"],snapshot["receipt"]),"archive snapshot not in current lineage")
        policy=policy_view(active,agent);archived_policy=payload["policy"]
        if archived_policy is not None:
            exact(archived_policy,("scope","first_version"))
            compact.hexstr(archived_policy["scope"],64);integer(archived_policy["first_version"],0,2**62)
            require(archived_policy==policy,"archive compact policy mismatch")
        elif policy is not None:
            require(last<policy["first_version"],"legacy archive cannot supply compact versions")
        wanted=set();packets=[];manifest_nonces=set()
        for version,item in enumerate(records,first):
            exact(item,("receipt","record","packet"))
            receipt,rec=evidence(active,agent,version,actual)
            require(item["receipt"]==receipt and item["record"]==rec and canonical(item["record"])==canonical(rec),
                    "archive evidence differs from current canonical record")
            p=item["packet"];require(digest(p)==rec["root"],"archive packet root mismatch")
            scope=active._packet_format(agent,version,p)
            if scope:
                require(archived_policy is not None and scope==archived_policy["scope"],"archive compact scope mismatch")
                m,_=compact.manifest(active.key,p,rec["root"],agent,scope,version,rec["parent"])
                wanted.update(e["id"] for e in m["chunks"])
                require(p["nonce"] not in manifest_nonces,"archive manifest nonce reused")
                manifest_nonces.add(p["nonce"])
            packets.append((version,rec,p,scope))
        supplied=supplied_chunks(chunks)
        require(set(supplied)==wanted,"archive missing or unrelated chunk data")
        restored={"packets":0,"chunks":0,"manifest_nonces":0}
        # All mutations are insert-if-missing only inside the same write lock.
        # Any disagreement, cryptographic error or interrupted process rolls
        # back every insertion. Never repair a corrupted existing row in place.
        for version,rec,p,scope in packets:
            raw=canonical(p);row=active.db.execute("SELECT packet FROM checkpoints WHERE root=?",(rec["root"],)).fetchone()
            if row is None:
                active.db.execute("INSERT INTO checkpoints(root,packet) VALUES(?,?)",(rec["root"],raw));restored["packets"]+=1
            else:require(row["packet"]==raw,"conflicting existing checkpoint; no overwrite")
            if scope:
                # A missing registry entry may be restored, not a second
                # packet sharing that nonce. Check exact existing packets.
                conflict=active.db.execute("""SELECT root FROM checkpoints WHERE root<>?
                    AND json_extract(CAST(packet AS TEXT),'$.aad.domain')=?
                    AND json_extract(CAST(packet AS TEXT),'$.aad.scope')=?
                    AND json_extract(CAST(packet AS TEXT),'$.nonce')=? LIMIT 1""",
                    (rec["root"],compact.DOMAIN,scope,p["nonce"])).fetchone()
                require(conflict is None,"conflicting compact manifest nonce")
                if active.db.execute("SELECT 1 FROM compact_checkpoint_nonces WHERE scope=? AND nonce=?",(scope,p["nonce"])).fetchone() is None:
                    active.db.execute("INSERT INTO compact_checkpoint_nonces VALUES(?,?)",(scope,p["nonce"]))
                    restored["manifest_nonces"]+=1
        if supplied:
            scope=archived_policy["scope"]
            for ident,(item,data) in supplied.items():
                row=active.db.execute("SELECT length,nonce,ciphertext FROM compact_checkpoint_chunks WHERE scope=? AND id=?",
                                      (scope,ident)).fetchone()
                if row is None:
                    active.db.execute("INSERT INTO compact_checkpoint_chunks VALUES(?,?,?,?,?)",
                                      (scope,ident,item["length"],item["nonce"],data));restored["chunks"]+=1
                else:require(tuple(row)==(item["length"],item["nonce"],data),"conflicting existing chunk; no overwrite")
        for version,rec,p,scope in packets:verify_state(active,agent,version,rec,p)
        require(current_pin(active,agent)==actual,"repair changed canonical head")
        return {"agent":agent,"first":first,"last":last,"snapshot":snapshot,"current":actual,"restored":restored}

def save_new_archive(path,blob):
    """Durable owner-local, private, no-clobber file publication on POSIX."""
    parse_envelope(blob)
    dest=pathlib.Path(path)
    require(dest.name not in ("",".",".."),"archive destination required")
    fd,tmp=tempfile.mkstemp(prefix=".checkpoint-archive-",dir=dest.parent)
    try:
        with os.fdopen(fd,"wb") as out:
            os.fchmod(out.fileno(),0o600);out.write(blob);out.flush();os.fsync(out.fileno())
        # Hard link is an atomic no-clobber publication in the same filesystem;
        # a preexisting file or symlink fails, with no overwrite.
        os.link(tmp,dest,follow_symlinks=False)
        directory=os.open(dest.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:
        try:os.unlink(tmp)
        except FileNotFoundError:pass

def load_archive(path):
    """Read only the explicitly selected private regular archive, no symlinks."""
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as inp:
        st=os.fstat(inp.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_mode&0o077==0 and 0<st.st_size<=MAX_FILE,"private bounded archive required")
        data=inp.read(MAX_FILE+1)
        require(len(data)==st.st_size and len(data)<=MAX_FILE,"archive file changed or oversized")
    parse_envelope(data)
    return data
