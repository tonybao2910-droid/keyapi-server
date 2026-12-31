"""KeyAPI - cong cap phat / kiem tra API key co gan UDID (Flask + SQLite).

Chay thu:   ADMIN_PASSWORD=matkhau python app.py
Deploy:     Render / Koyeb / Docker  (xem README.md)

Bien moi truong:
  ADMIN_PASSWORD        mat khau trang quan tri (BAT BUOC doi khi deploy)
  KEYAPI_SECRET         khoa ky token (nen dat, >=32 ky tu)
  KEYAPI_CLIENT_SECRET  neu dat: moi response JSON se co header X-Signature
  KEYAPI_TOKEN_TTL      giay song cua token (mac dinh 21600 = 6 gio)
  KEYAPI_MAX_DEVICES    so thiet bi toi da moi key (mac dinh 1)
  KEYAPI_DB             duong dan sqlite
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time

from flask import Flask, g, jsonify, redirect, request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("KEYAPI_DB", os.path.join(APP_DIR, "keyapi.db"))
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "doi-mat-khau-nay")
SECRET = os.environ.get("KEYAPI_SECRET") or hashlib.sha256(
    ("dev:" + ADMIN_PASSWORD).encode()
).hexdigest()
CLIENT_SECRET = os.environ.get("KEYAPI_CLIENT_SECRET", "")
TOKEN_TTL = int(os.environ.get("KEYAPI_TOKEN_TTL", "21600"))
DEFAULT_MAX_DEVICES = int(os.environ.get("KEYAPI_MAX_DEVICES", "1"))
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

_RATE: dict[str, list[float]] = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS keys(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_hash TEXT UNIQUE NOT NULL,
  key_plain TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  max_devices INTEGER NOT NULL DEFAULT 1,
  revoked INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  uses INTEGER NOT NULL DEFAULT 0,
  last_used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id INTEGER NOT NULL,
  udid_hash TEXT NOT NULL,
  udid_preview TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  UNIQUE(key_id, udid_hash)
);
CREATE INDEX IF NOT EXISTS idx_dev_key ON devices(key_id);
"""

app = Flask(__name__)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def now() -> int:
    return int(time.time())


def db() -> sqlite3.Connection:
    if "db" not in g:
        con = sqlite3.connect(DB_PATH)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        g.db = con
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def init_db() -> None:
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    con.commit()
    con.close()


def hkey(key: str) -> str:
    return hashlib.sha256(key.strip().upper().encode()).hexdigest()


def hudid(udid: str) -> str:
    return hashlib.sha256(udid.strip().encode()).hexdigest()


def mask_udid(udid: str) -> str:
    u = udid.strip()
    return (u[:4] + "..." + u[-4:]) if len(u) > 10 else u


def gen_key() -> str:
    body = "".join(secrets.choice(ALPHABET) for _ in range(15))
    idx = int(hashlib.sha256(body.encode()).hexdigest(), 16) % len(ALPHABET)
    s = body + ALPHABET[idx]
    return "TK-" + "-".join(s[i : i + 4] for i in range(0, 16, 4))


def key_checksum_ok(key: str) -> bool:
    s = key.strip().upper()
    if s.startswith("TK-"):
        s = s[3:]
    s = s.replace("-", "").replace(" ", "")
    if len(s) != 16:
        return False
    body, chk = s[:15], s[15]
    return ALPHABET[int(hashlib.sha256(body.encode()).hexdigest(), 16) % len(ALPHABET)] == chk


def sign(value: str) -> str:
    return value + "." + hmac.new(SECRET.encode(), value.encode(), hashlib.sha256).hexdigest()[:32]


def unsign(value: str):
    if not value or "." not in value:
        return None
    body, sig = value.rsplit(".", 1)
    good = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()[:32]
    return body if hmac.compare_digest(sig, good) else None


def make_token(key_row, udid_hash: str) -> str:
    payload = {
        "i": key_row["id"],
        "d": udid_hash[:24],
        "e": min(int(key_row["expires_at"]), now() + TOKEN_TTL),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode()
    body = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return sign(body)


def read_token(token: str):
    body = unsign(token)
    if not body:
        return None
    try:
        pad = "=" * (-len(body) % 4)
        return json.loads(base64.urlsafe_b64decode(body + pad))
    except Exception:
        return None


def rate_ok(bucket: str, limit: int, window: int = 60) -> bool:
    t = time.time()
    hits = _RATE.setdefault(bucket, [])
    while hits and t - hits[0] > window:
        hits.pop(0)
    if len(hits) >= limit:
        return False
    hits.append(t)
    return True


def client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() if fwd else (request.remote_addr or "?"))


def is_admin() -> bool:
    # 1) header X-Admin-Pass -> dung cho web tach roi (CORS), khoi can cookie
    hdr = (request.headers.get("X-Admin-Pass") or "").strip()
    if hdr:
        return hmac.compare_digest(hdr, ADMIN_PASSWORD)
    body = unsign(request.cookies.get("ka_sess", ""))
    if not body:
        return False
    try:
        exp, _, pwd = body.partition("|")
        if int(exp) < now():
            return False
    except Exception:
        return False
    return hmac.compare_digest(
        pwd, hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest()[:24]
    )


def need_admin():
    return None if is_admin() else (jsonify(ok=False, error="unauthorized"), 401)


def err(code: str, http: int = 400, msg: str = ""):
    return jsonify(ok=False, error=code, msg=msg), http


def key_status(row, t: int) -> str:
    if row["revoked"]:
        return "revoked"
    if int(row["expires_at"]) < t:
        return "expired"
    return "active"


@app.after_request
def _cors_headers(resp):
    resp.headers.setdefault("Access-Control-Allow-Origin", "*")
    resp.headers.setdefault("Access-Control-Allow-Headers", "Content-Type, X-Admin-Pass, Authorization")
    resp.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    resp.headers.setdefault("Access-Control-Expose-Headers", "X-Server-Time, X-Nonce, X-Signature")
    return resp


@app.route("/api/v1/<path:_p>", methods=["OPTIONS"])
@app.route("/admin/api/<path:_p>", methods=["OPTIONS"])
def _preflight(_p):
    return ("", 204)


@app.after_request
def _sign_response(resp):
    if CLIENT_SECRET and resp.is_json:
        nonce = secrets.token_hex(8)
        resp.headers["X-Nonce"] = nonce
        resp.headers["X-Signature"] = hmac.new(
            CLIENT_SECRET.encode(), nonce.encode() + resp.get_data(), hashlib.sha256
        ).hexdigest()
    resp.headers["X-Server-Time"] = str(now())
    return resp


# --------------------------------------------------------------------------- #
# client API
# --------------------------------------------------------------------------- #
@app.post("/api/v1/activate")
def api_activate():
    if not rate_ok("act:" + client_ip(), 20):
        return err("rate_limited", 429, "Thu lai sau it phut")
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    udid = (data.get("udid") or data.get("device") or "").strip()

    if not key or not udid or len(udid) < 8:
        return err("thieu_thong_tin", 400, "Can gui key va udid")
    if not key_checksum_ok(key):
        return err("key_sai_dinh_dang", 400, "Key khong hop le")

    con = db()
    row = con.execute("SELECT * FROM keys WHERE key_hash=?", (hkey(key),)).fetchone()
    if not row:
        return err("key_khong_ton_tai", 404, "Key khong ton tai")
    t = now()
    st = key_status(row, t)
    if st == "revoked":
        return err("key_da_thu_hoi", 403, "Key da bi thu hoi")
    if st == "expired":
        return err("key_het_han", 403, "Key da het han")

    uh = hudid(udid)
    devices = con.execute("SELECT * FROM devices WHERE key_id=?", (row["id"],)).fetchall()
    mine = [d for d in devices if d["udid_hash"] == uh]

    if mine:
        con.execute("UPDATE devices SET last_seen=? WHERE id=?", (t, mine[0]["id"]))
    elif len(devices) < int(row["max_devices"]):
        con.execute(
            "INSERT INTO devices(key_id, udid_hash, udid_preview, first_seen, last_seen)"
            " VALUES(?,?,?,?,?)",
            (row["id"], uh, mask_udid(udid), t, t),
        )
    else:
        return err(
            "key_da_gan_thiet_bi_khac",
            409,
            "Key da duoc kich hoat tren thiet bi khac (%s)" % devices[0]["udid_preview"],
        )

    con.execute(
        "UPDATE keys SET uses=uses+1, last_used=? WHERE id=?", (t, row["id"])
    )
    con.commit()

    return jsonify(
        ok=True,
        token=make_token(row, uh),
        server_time=t,
        expires_at=int(row["expires_at"]),
        days_left=max(0, (int(row["expires_at"]) - t) // 86400),
        max_devices=int(row["max_devices"]),
        note=row["note"],
    )


def _verify_token(token: str):
    payload = read_token(token)
    if not payload:
        return None, "token_khong_hop_le"
    if int(payload.get("e", 0)) < now():
        return None, "token_het_han"
    con = db()
    row = con.execute("SELECT * FROM keys WHERE id=?", (payload.get("i"),)).fetchone()
    if not row:
        return None, "key_khong_ton_tai"
    st = key_status(row, now())
    if st != "active":
        return None, ("key_da_thu_hoi" if st == "revoked" else "key_het_han")
    dev = con.execute(
        "SELECT * FROM devices WHERE key_id=? AND udid_hash LIKE ?",
        (row["id"], payload.get("d", "") + "%"),
    ).fetchone()
    if not dev:
        return None, "thiet_bi_khong_khop"
    return (row, dev), None


@app.post("/api/v1/verify")
def api_verify():
    if not rate_ok("vf:" + client_ip(), 120):
        return err("rate_limited", 429, "Thu lai sau it phut")
    data = request.get_json(silent=True) or {}
    token = data.get("token") or ""
    auth = request.headers.get("Authorization", "")
    if not token and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    got, problem = _verify_token(token)
    if problem:
        return err(problem, 401, "Phien khong hop le")

    row, dev = got
    t = now()
    db().execute("UPDATE devices SET last_seen=? WHERE id=?", (t, dev["id"]))
    db().commit()
    payload = read_token(token)
    return jsonify(
        ok=True,
        server_time=t,
        expires_at=int(row["expires_at"]),
        token_exp=int(payload["e"]),
        days_left=max(0, (int(row["expires_at"]) - t) // 86400),
        note=row["note"],
    )


@app.post("/api/v1/check")
def api_check():
    if not rate_ok("ck:" + client_ip(), 30):
        return err("rate_limited", 429, "Thu lai sau it phut")
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    if not key_checksum_ok(key):
        return err("key_sai_dinh_dang", 400, "Key khong hop le")
    row = db().execute("SELECT * FROM keys WHERE key_hash=?", (hkey(key),)).fetchone()
    if not row:
        return err("key_khong_ton_tai", 404, "Key khong ton tai")
    st = key_status(row, now())
    n_dev = db().execute(
        "SELECT COUNT(*) c FROM devices WHERE key_id=?", (row["id"],)
    ).fetchone()["c"]
    return jsonify(
        ok=True,
        status=st,
        expires_at=int(row["expires_at"]),
        days_left=max(0, (int(row["expires_at"]) - now()) // 86400),
        max_devices=int(row["max_devices"]),
        bound_devices=n_dev,
    )


@app.get("/api/v1/time")
def api_time():
    return jsonify(ok=True, server_time=now())


@app.get("/api/v1/health")
def api_health():
    return jsonify(ok=True, service="keyapi", server_time=now())


# --------------------------------------------------------------------------- #
# admin
# --------------------------------------------------------------------------- #
@app.get("/")
def root():
    return redirect("/admin")


@app.get("/admin")
def admin_page():
    if not is_admin():
        with open(os.path.join(APP_DIR, "login.html"), encoding="utf-8") as f:
            return f.read()
    with open(os.path.join(APP_DIR, "admin.html"), encoding="utf-8") as f:
        return f.read()


@app.post("/admin/login")
def admin_login():
    pwd = (request.form.get("password") or (request.get_json(silent=True) or {}).get("password") or "").strip()
    if not hmac.compare_digest(pwd, ADMIN_PASSWORD):
        return jsonify(ok=False, error="sai_mat_khau"), 401
    body = "%d|%s" % (now() + 86400 * 7, hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest()[:24])
    resp = jsonify(ok=True)
    resp.set_cookie("ka_sess", sign(body), max_age=86400 * 7, httponly=True, samesite="Lax")
    return resp


@app.get("/admin/logout")
def admin_logout():
    resp = redirect("/admin")
    resp.delete_cookie("ka_sess")
    return resp


@app.get("/admin/api/stats")
def admin_stats():
    if (bad := need_admin()):
        return bad
    t = now()
    con = db()
    total = con.execute("SELECT COUNT(*) c FROM keys").fetchone()["c"]
    active = con.execute(
        "SELECT COUNT(*) c FROM keys WHERE revoked=0 AND expires_at>?", (t,)
    ).fetchone()["c"]
    revoked = con.execute("SELECT COUNT(*) c FROM keys WHERE revoked=1").fetchone()["c"]
    expired = con.execute(
        "SELECT COUNT(*) c FROM keys WHERE revoked=0 AND expires_at<=?", (t,)
    ).fetchone()["c"]
    devs = con.execute("SELECT COUNT(*) c FROM devices").fetchone()["c"]
    acts = con.execute("SELECT COALESCE(SUM(uses),0) s FROM keys").fetchone()["s"]
    return jsonify(
        ok=True, total=total, active=active, revoked=revoked,
        expired=expired, devices=devs, activations=acts, server_time=t,
    )


@app.get("/admin/api/keys")
def admin_keys():
    if (bad := need_admin()):
        return bad
    q = (request.args.get("q") or "").strip()
    con = db()
    if q:
        rows = con.execute(
            "SELECT * FROM keys WHERE key_plain LIKE ? OR note LIKE ? ORDER BY id DESC LIMIT 200",
            ("%" + q.upper() + "%", "%" + q + "%"),
        ).fetchall()
    else:
        rows = con.execute("SELECT * FROM keys ORDER BY id DESC LIMIT 200").fetchall()
    t = now()
    out = []
    for r in rows:
        devs = con.execute(
            "SELECT udid_preview, first_seen, last_seen FROM devices WHERE key_id=?", (r["id"],)
        ).fetchall()
        out.append(
            {
                "id": r["id"],
                "key": r["key_plain"],
                "status": key_status(r, t),
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
                "days_left": max(0, (int(r["expires_at"]) - t) // 86400),
                "max_devices": r["max_devices"],
                "uses": r["uses"],
                "note": r["note"],
                "devices": [dict(d) for d in devs],
            }
        )
    return jsonify(ok=True, keys=out, server_time=t)


@app.post("/admin/api/gen")
def admin_gen():
    if (bad := need_admin()):
        return bad
    d = request.get_json(silent=True) or {}
    count = max(1, min(int(d.get("count", 1)), 200))
    days = max(1, min(int(d.get("days", 30)), 3650))
    max_dev = max(1, min(int(d.get("max_devices", DEFAULT_MAX_DEVICES)), 20))
    note = (d.get("note") or "")[:120]
    con = db()
    t = now()
    made = []
    for _ in range(count):
        k = gen_key()
        con.execute(
            "INSERT INTO keys(key_hash, key_plain, created_at, expires_at, max_devices, note)"
            " VALUES(?,?,?,?,?,?)",
            (hkey(k), k, t, t + days * 86400, max_dev, note),
        )
        made.append(k)
    con.commit()
    return jsonify(ok=True, keys=made, days=days, max_devices=max_dev)


@app.post("/admin/api/import")
def admin_import():
    """Nap key da tao offline (web keygen) vao CSDL server."""
    if (bad := need_admin()):
        return bad
    d = request.get_json(silent=True) or {}
    items = d.get("keys") or []
    if not isinstance(items, list):
        return err("keys_khong_hop_le")
    con = db()
    t = now()
    ok, dup, badfmt = [], [], []
    for it in items[:500]:
        obj = it if isinstance(it, dict) else {"key": str(it)}
        raw = obj.get("key") or ""
        k = raw.strip().upper()
        if not k.startswith("TK-"):
            k = "TK-" + k
        if not key_checksum_ok(k):
            badfmt.append(k)
            continue
        if con.execute("SELECT 1 FROM keys WHERE key_hash=?", (hkey(k),)).fetchone():
            dup.append(k)
            continue
        exp = t + max(1, min(int(obj.get("days", 30)), 3650)) * 86400
        dev = max(1, min(int(obj.get("max_devices", DEFAULT_MAX_DEVICES)), 20))
        note = (obj.get("note") or "")[:120]
        con.execute(
            "INSERT INTO keys(key_hash, key_plain, created_at, expires_at, max_devices, note)"
            " VALUES(?,?,?,?,?,?)",
            (hkey(k), k, t, exp, dev, note),
        )
        ok.append(k)
    con.commit()
    return jsonify(ok=True, imported=ok, duplicate=dup, invalid=badfmt)


@app.post("/admin/api/key/<int:kid>/revoke")
def admin_revoke(kid: int):
    if (bad := need_admin()):
        return bad
    d = request.get_json(silent=True) or {}
    val = 1 if d.get("revoked", True) else 0
    db().execute("UPDATE keys SET revoked=? WHERE id=?", (val, kid))
    db().commit()
    return jsonify(ok=True)


@app.post("/admin/api/key/<int:kid>/reset")
def admin_reset(kid: int):
    if (bad := need_admin()):
        return bad
    db().execute("DELETE FROM devices WHERE key_id=?", (kid,))
    db().commit()
    return jsonify(ok=True)


@app.post("/admin/api/key/<int:kid>/extend")
def admin_extend(kid: int):
    if (bad := need_admin()):
        return bad
    d = request.get_json(silent=True) or {}
    days = max(1, min(int(d.get("days", 30)), 3650))
    row = db().execute("SELECT * FROM keys WHERE id=?", (kid,)).fetchone()
    if not row:
        return err("khong_tim_thay", 404)
    base = max(int(row["expires_at"]), now())
    db().execute("UPDATE keys SET expires_at=? WHERE id=?", (base + days * 86400, kid))
    db().commit()
    return jsonify(ok=True, expires_at=base + days * 86400)


@app.post("/admin/api/key/<int:kid>/delete")
def admin_delete(kid: int):
    if (bad := need_admin()):
        return bad
    db().execute("DELETE FROM devices WHERE key_id=?", (kid,))
    db().execute("DELETE FROM keys WHERE id=?", (kid,))
    db().commit()
    return jsonify(ok=True)


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
