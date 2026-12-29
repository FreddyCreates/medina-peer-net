"""Local reference kernel for governed, portable Active State; not a remote sandbox."""
import hashlib
import json
import re
import secrets
import sqlite3
import time
import compact_checkpoint as compact
from contextlib import contextmanager
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = "MPN/ACTIVE-STATE/1"
MAX_STATE = 1024 * 1024
MAX_TTL_MS = 60000
MAX_TICKS = 100000

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()

def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()

def identity(x):
    if not isinstance(x, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", x):
        raise ValueError("invalid identity")
    return x

def hex32(x):
    if not isinstance(x, str) or not re.fullmatch(r"[0-9a-f]{64}", x):
        raise ValueError("invalid digest/key")
    return x

def integer(x, low, high):
    if type(x) is not int or not low <= x <= high:
        raise ValueError("integer bounds")
    return x

def agent_key(master, agent):
    """Derive scoped checkpoint key; never send the master to a worker."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=canonical({"domain":DOMAIN,"agent":identity(agent),"purpose":"checkpoint"})).derive(master)

def packet(key, agent, version, parent, state):
    raw = canonical(state)
    if len(raw) > MAX_STATE:
        raise ValueError("state too large")
    aad = {"domain": DOMAIN, "agent": identity(agent), "version": version, "parent": parent}
    nonce = secrets.token_bytes(12)
    return {"aad": aad, "nonce": nonce.hex(),
            "ciphertext": AESGCM(key).encrypt(nonce, raw, canonical(aad)).hex()}

def restore(key, p, root, agent, version, parent):
    aad = {"domain": DOMAIN, "agent": identity(agent), "version": version, "parent": parent}
    if set(p) != {"aad", "nonce", "ciphertext"} or p["aad"] != aad or digest(p) != root:
        raise ValueError("checkpoint digest/lineage mismatch")
    if len(p["ciphertext"]) > 2*(MAX_STATE+16) or len(p["nonce"]) != 24:
        raise ValueError("checkpoint size")
    data = AESGCM(key).decrypt(bytes.fromhex(p["nonce"]), bytes.fromhex(p["ciphertext"]), canonical(aad))
    return json.loads(data)

def signable(ticket, next_state, ticks, evidence):
    """Worker signature authenticates exact checkpoint + evidence, not computation correctness."""
    return canonical({"domain": DOMAIN, "ticket": ticket,
                      "state_digest": digest(next_state), "ticks": ticks, "evidence": evidence})

class ActiveState:
    """One trusted NOVA authority, one transactional canonical journal.

    Operator creates/revokes leases and delegates; worker holds its own signing key.
    State keys are intentionally not in the database; operator is the key custodian.
    """
    def __init__(self, db_path, key, clock=None):
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("AES-256 key required")
        self.key = key
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self.db = sqlite3.connect(db_path, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        PRAGMA foreign_keys=ON;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS lineage(
          agent TEXT PRIMARY KEY, version INTEGER NOT NULL, root TEXT NOT NULL,
          receipt TEXT NOT NULL, epoch INTEGER NOT NULL DEFAULT 0,
          host TEXT, expires INTEGER NOT NULL DEFAULT 0, time_floor INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS checkpoints(root TEXT PRIMARY KEY, packet BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS evidence(agent TEXT NOT NULL, version INTEGER NOT NULL,
          receipt TEXT UNIQUE NOT NULL, record BLOB NOT NULL, PRIMARY KEY(agent,version));
        CREATE TABLE IF NOT EXISTS tickets(id TEXT PRIMARY KEY, body BLOB NOT NULL,
          receipt TEXT, request_hash TEXT);
        """)
        compact.setup(self.db)
    def close(self):
        self.db.close()
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        else:
            self.db.commit()
    def _head(self, agent):
        r = self.db.execute("SELECT * FROM lineage WHERE agent=?", (identity(agent),)).fetchone()
        if r is None:
            raise ValueError("unknown agent")
        return r
    def _now(self, h):
        # Never extend an observed deadline by rolling the controller clock backward.
        # This is a durable high-water mark of observed time, not a trusted clock.
        return max(integer(self.clock(), 0, 2**62), h["time_floor"])
    def _observe(self, agent):
        # Commit the clock sample even if the subsequent operation is refused.
        with self.tx():
            h = self._head(agent)
            now = self._now(h)
            self.db.execute("UPDATE lineage SET time_floor=? WHERE agent=?", (now, agent))
        return now
    def _insert_packet(self, p):
        root = digest(p)
        self.db.execute("INSERT INTO checkpoints VALUES (?,?)", (root, canonical(p)))
        return root
    def _append(self, agent, version, record):
        receipt = digest(record)
        self.db.execute("INSERT INTO evidence VALUES (?,?,?,?)", (agent,version,receipt,canonical(record)))
        return receipt
    def create(self, agent, state, *, compact_enabled=False):
        identity(agent)
        if type(compact_enabled) is not bool:raise ValueError("compact opt-in must be explicit")
        with self.tx():
            if compact_enabled:compact.activate(self.db,agent,0)
            p = self._make_packet(agent,0,None,state)
            root = self._insert_packet(p)
            receipt = self._append(agent, 0, {"domain":DOMAIN,"agent":agent,"version":0,
                "parent":None,"root":root,"previous_receipt":None,"event":"genesis"})
            self.db.execute("INSERT INTO lineage(agent,version,root,receipt,time_floor) VALUES (?,?,?,?,?)",
                            (agent,0,root,receipt,integer(self.clock(),0,2**62)))
        return receipt
    def enable_compact(self,agent):
        """Owner/controller-only irreversible per-agent opt-in for subsequent versions."""
        with self.tx():
            h=self._head(agent)
            old=compact.policy(self.db,agent)
            if old:return {"scope":old[0],"first_version":old[1]}
            self.verify(agent)
            scope,first=compact.activate(self.db,agent,h["version"]+1)
            return {"scope":scope,"first_version":first}
    def _make_packet(self,agent,version,parent,state):
        policy=compact.policy(self.db,agent)
        if policy and version>=policy[1]:
            return compact.store(self.db,self.key,agent,policy[0],version,parent,canonical(state))
        return packet(agent_key(self.key,agent),agent,version,parent,state)
    def _packet_format(self,agent,version,p):
        policy=compact.policy(self.db,agent)
        enabled=policy is not None and version>=policy[1]
        is_compact=type(p) is dict and type(p.get("aad")) is dict and p["aad"].get("domain")==compact.DOMAIN
        if enabled!=is_compact:raise ValueError("checkpoint format/policy mismatch")
        return policy[0] if enabled else None
    def _restore_packet(self,agent,version,parent,root,p):
        scope=self._packet_format(agent,version,p)
        if scope is not None:return compact.restore(self.db,self.key,p,root,agent,scope,version,parent)
        return restore(agent_key(self.key,agent),p,root,agent,version,parent)
    def revoke_compact_ticket(self,ticket):
        """Controller revokes a ticket on an opted-in agent; no remote endpoint."""
        with self.tx():
            self._ticket_row(ticket)
            if not compact.policy(self.db,ticket["agent"]):raise ValueError("compact policy required")
            self.db.execute("INSERT OR IGNORE INTO compact_checkpoint_revocations VALUES(?)",(ticket["ticket_id"],))
    def _compact_revoked(self,ticket):
        return self.db.execute("SELECT 1 FROM compact_checkpoint_revocations WHERE ticket=?",(ticket["ticket_id"],)).fetchone() is not None
    def handoff(self, agent, host_public, expected_epoch, ttl_ms):
        hex32(host_public);integer(expected_epoch,0,2**62);integer(ttl_ms,1,MAX_TTL_MS)
        self._observe(agent)
        with self.tx():
            h=self._head(agent)
            if h["epoch"] != expected_epoch:
                raise ValueError("stale handoff")
            now=self._now(h)
            e=expected_epoch+1
            self.db.execute("UPDATE lineage SET epoch=?, host=?, expires=?,time_floor=? WHERE agent=?",
                            (e,host_public,now+ttl_ms,now,agent))
            return {"agent":agent,"host":host_public,"epoch":e,"expires":now+ttl_ms,
                    "root":h["root"],"version":h["version"],"receipt":h["receipt"]}
    def _lease(self, h, host, epoch):
        if h["host"] != host or h["epoch"] != epoch or self._now(h)>=h["expires"]:
            raise ValueError("stale/foreign/expired lease")
    def delegate(self, agent, host, epoch, task, max_ticks, max_bytes, duration_ms, recovery):
        identity(task);hex32(host);integer(epoch,1,2**62);integer(max_ticks,1,MAX_TICKS)
        integer(max_bytes,1,MAX_STATE);integer(duration_ms,1,MAX_TTL_MS)
        if recovery not in ("retry_same_ticket", "review_required"):
            raise ValueError("invalid recovery plan")
        self._observe(agent)
        with self.tx():
            h=self._head(agent);self._lease(h,host,epoch);now=self._now(h)
            ticket={"domain":DOMAIN,"ticket_id":secrets.token_hex(16),"agent":agent,"host":host,
                "epoch":epoch,"version":h["version"],"root":h["root"],"prior_receipt":h["receipt"],
                "task":task,"ceiling":{"ticks":max_ticks,"bytes":max_bytes},
                "deadline":min(h["expires"],now+duration_ms),"recovery":recovery}
            self.db.execute("INSERT INTO tickets(id,body) VALUES (?,?)",(ticket["ticket_id"],canonical(ticket)))
            return ticket
    def checkpoint(self, ticket):
        """Controller-mediated transfer. This method is not an authenticated network endpoint."""
        self._observe(ticket["agent"])
        with self.tx():
            h=self._head(ticket["agent"])
            self._validate_ticket(ticket,h)
            p=self.db.execute("SELECT packet FROM checkpoints WHERE root=?",(h["root"],)).fetchone()
            if p is None:raise ValueError("checkpoint missing")
            p=json.loads(p["packet"])
            if self._packet_format(ticket["agent"],h["version"],p) is not None:
                raise ValueError("compact transfer requires signed checkpoint_bundle")
            return p
    def checkpoint_bundle(self,ticket,known,signature):
        """Controller-mediated compact transfer, bound to active host possession and cache inventory."""
        signed=compact.transfer_message(ticket,known)
        if not isinstance(signature,str) or not re.fullmatch(r"[0-9a-f]{128}",signature):raise ValueError("signature encoding")
        self._observe(ticket["agent"])
        with self.tx():
            h=self._head(ticket["agent"]);self._validate_ticket(ticket,h)
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(ticket["host"])).verify(bytes.fromhex(signature),signed)
            r,p=self._version_packet(ticket["agent"],h["version"])
            if r["root"]!=h["root"]:raise ValueError("head checkpoint mismatch")
            scope=self._packet_format(ticket["agent"],h["version"],p)
            if scope is None:raise ValueError("legacy checkpoint uses checkpoint")
            result=compact.bundle(self.db,self.key,p,h["root"],ticket["agent"],scope,h["version"],r["parent"],known)
            self._validate_ticket(ticket,h)
            return result
    def _ticket_row(self, ticket):
        r=self.db.execute("SELECT * FROM tickets WHERE id=?",(ticket["ticket_id"],)).fetchone()
        if r is None or r["body"] != canonical(ticket):
            raise ValueError("unknown/tampered ticket")
        return r
    def _validate_ticket(self,ticket,h):
        row=self._ticket_row(ticket)
        self._lease(h,ticket["host"],ticket["epoch"])
        if row["receipt"] is not None or self._now(h)>=ticket["deadline"] or self._compact_revoked(ticket):
            raise ValueError("used/expired ticket")
        if (ticket["version"],ticket["root"],ticket["prior_receipt"]) != (h["version"],h["root"],h["receipt"]):
            raise ValueError("stale checkpoint")
        return row
    def transition(self,ticket,next_state,ticks,evidence,signature):
        if not isinstance(evidence,dict) or set(evidence)!={"reason","counterfactual","recovery","telemetry"}:
            raise ValueError("missing evidence")
        if any(not isinstance(x,str) or not x or len(x)>1024 for x in evidence.values()):
            raise ValueError("evidence bounds")
        integer(ticks,1,MAX_TICKS)
        raw=canonical(next_state)
        if len(raw)>MAX_STATE: raise ValueError("state too large")
        if not isinstance(signature,str) or not re.fullmatch(r"[0-9a-f]{128}",signature):
            raise ValueError("signature encoding")
        self._observe(ticket["agent"])
        with self.tx():
            h=self._head(ticket["agent"]);row=self._ticket_row(ticket)
            signed=signable(ticket,next_state,ticks,evidence)
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(ticket["host"])).verify(bytes.fromhex(signature),signed)
            request_hash=hashlib.sha256(signed).hexdigest()
            if row["receipt"] is not None:
                policy=compact.policy(self.db,ticket["agent"])
                if policy and ticket["version"]+1>=policy[1]:
                    self._lease(h,ticket["host"],ticket["epoch"])
                    if self._now(h)>=ticket["deadline"] or self._compact_revoked(ticket):raise ValueError("compact replay authority expired or revoked")
                if row["request_hash"]!=request_hash:
                    raise ValueError("ticket replay mismatch")
                return {"receipt":row["receipt"], "replay":True}
            self._validate_ticket(ticket,h)
            if ticks>ticket["ceiling"]["ticks"] or len(raw)>ticket["ceiling"]["bytes"]:
                raise ValueError("delegation ceiling")
            version=h["version"]+1
            root=self._insert_packet(self._make_packet(ticket["agent"],version,h["root"],next_state))
            record={"domain":DOMAIN,"agent":ticket["agent"],"version":version,"parent":h["root"],
                "root":root,"previous_receipt":h["receipt"],"ticket":ticket,"worker_signature":signature,
                "request_hash":request_hash,"state_digest":digest(next_state),"ticks":ticks,"evidence":evidence}
            policy=compact.policy(self.db,ticket["agent"])
            if policy and version>=policy[1]:
                record["state_digest"]=compact.payload_digest(self.key,ticket["agent"],policy[0],raw)
                record["state_digest_mode"]="scope-hmac-sha256"
            receipt=self._append(ticket["agent"],version,record)
            if policy and version>=policy[1]:self._validate_ticket(ticket,h)
            self.db.execute("UPDATE lineage SET version=?,root=?,receipt=?,time_floor=? WHERE agent=?",
                (version,root,receipt,self._now(h),ticket["agent"]))
            self.db.execute("UPDATE tickets SET receipt=?,request_hash=? WHERE id=?",
                (receipt,request_hash,ticket["ticket_id"]))
            return {"receipt":receipt,"replay":False}
    def _version_packet(self,agent,version):
        integer(version,0,2**62)
        h=self._head(agent)
        if version>h["version"]:raise ValueError("future checkpoint")
        item=self.db.execute("SELECT receipt,record FROM evidence WHERE agent=? AND version=?",(agent,version)).fetchone()
        if item is None:raise ValueError("checkpoint evidence missing")
        r=json.loads(item["record"])
        if (r.get("agent"),r.get("version"),digest(r))!=(agent,version,item["receipt"]):raise ValueError("checkpoint evidence mismatch")
        if version:
            prior=self.db.execute("SELECT receipt,record FROM evidence WHERE agent=? AND version=?",(agent,version-1)).fetchone()
            if prior is None:raise ValueError("checkpoint parent evidence missing")
            pr=json.loads(prior["record"])
            if (pr.get("agent"),pr.get("version"),digest(pr),pr.get("root"),prior["receipt"])!=(agent,version-1,prior["receipt"],r["parent"],r["previous_receipt"]):raise ValueError("checkpoint parent mismatch")
        elif r["parent"] is not None or r["previous_receipt"] is not None:raise ValueError("checkpoint genesis mismatch")
        if version==h["version"] and (r["root"],item["receipt"])!=(h["root"],h["receipt"]):raise ValueError("head mismatch")
        p=self.db.execute("SELECT packet FROM checkpoints WHERE root=?",(r["root"],)).fetchone()
        if p is None:raise ValueError("checkpoint packet missing")
        return r,json.loads(p["packet"])
    def _evidence_digest(self,agent,version,state,record):
        policy=compact.policy(self.db,agent)
        enabled=policy is not None and version>=policy[1]
        if enabled:
            if record.get("state_digest_mode")!="scope-hmac-sha256":raise ValueError("compact state evidence mode")
            return compact.payload_digest(self.key,agent,policy[0],canonical(state))
        if "state_digest_mode" in record:raise ValueError("legacy state evidence mode")
        return digest(state)
    def restore_at(self,agent,version):
        """Owner-local historical restore; authenticates this packet and its signed evidence.
        Full canonical history verification remains verify(agent)."""
        with self.tx():
            r,p=self._version_packet(agent,version)
            state=self._restore_packet(agent,version,r["parent"],r["root"],p)
            if version:
                t=r["ticket"];signed=signable(t,state,r["ticks"],r["evidence"])
                if (t["agent"],t["version"],t["root"],t["prior_receipt"])!=(agent,version-1,r["parent"],r["previous_receipt"]):raise ValueError("broken ticket lineage")
                if self._evidence_digest(agent,version,state,r)!=r["state_digest"] or hashlib.sha256(signed).hexdigest()!=r["request_hash"]:raise ValueError("broken state evidence")
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(t["host"])).verify(bytes.fromhex(r["worker_signature"]),signed)
            return state
    def history(self,agent):
        self._head(agent)
        return [dict(receipt=x["receipt"],record=json.loads(x["record"])) for x in
                self.db.execute("SELECT receipt,record FROM evidence WHERE agent=? ORDER BY version",(agent,))]
    def verify(self,agent):
        h=self._head(agent);parent=None;prev=None
        history=self.history(agent)
        for version,item in enumerate(history):
            r=item["record"]
            if (r["agent"],r["version"],r["parent"],r["previous_receipt"]) != (agent,version,parent,prev):
                raise ValueError("broken history")
            if digest(r)!=item["receipt"]: raise ValueError("receipt digest mismatch")
            p=self.db.execute("SELECT packet FROM checkpoints WHERE root=?",(r["root"],)).fetchone()
            if p is None:raise ValueError("checkpoint packet missing")
            state=self._restore_packet(agent,version,parent,r["root"],json.loads(p["packet"]))
            if version:
                t=r["ticket"];signed=signable(t,state,r["ticks"],r["evidence"])
                if (t["agent"],t["version"],t["root"],t["prior_receipt"])!=(agent,version-1,parent,prev):
                    raise ValueError("broken ticket lineage")
                if self._evidence_digest(agent,version,state,r)!=r["state_digest"] or hashlib.sha256(signed).hexdigest()!=r["request_hash"]:
                    raise ValueError("broken state evidence")
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(t["host"])).verify(
                    bytes.fromhex(r["worker_signature"]),signed)
            parent=r["root"];prev=item["receipt"]
        if (h["version"],h["root"],h["receipt"])!=(len(history)-1,parent,prev):
            raise ValueError("head mismatch")
        return {"agent":agent,"version":h["version"],"root":parent,"receipt":prev,"state":state}
