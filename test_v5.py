import json, os, signal, subprocess, sys, tempfile, time, urllib.request, urllib.error

BASE = "http://127.0.0.1:8137"
SIG = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "work", "kg5.sig.txt")).read().strip()
DB = tempfile.mktemp(suffix=".db")
ENV = dict(os.environ, ADMIN_PASSWORD="test123", KEYAPI_SECRET="x" * 40, KEYAPI_DB=DB,
           PORT="8137", KEYAPI_BASE_URL=BASE, GATE_SIG=SIG)


def call(method, path, body=None, headers=None, raw=False):
    req = urllib.request.Request(BASE + path, method=method)
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
            req.add_header("Content-Type", "application/x-apple-aspen-config")
        else:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, data, timeout=10) as r:
            b = r.read()
            return r.status, (b if raw else json.loads(b))
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            return e.code, json.loads(b)
        except Exception:
            return e.code, b.decode(errors="ignore")[:200]


p = subprocess.Popen([sys.executable, "app.py"], cwd=os.path.dirname(os.path.abspath(__file__)),
                     env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(60):
        try:
            if call("GET", "/api/v1/health")[0] == 200:
                break
        except Exception:
            time.sleep(0.25)
    else:
        sys.exit("server khong chay")

    st, j = call("POST", "/admin/login", {"password": "test123"})
    cookie = ""
    # login tra cookie -> dung requests don gian hon: lay cookie qua header
    req = urllib.request.Request(BASE + "/admin/login", method="POST",
                                 data=json.dumps({"password": "test123"}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        cookie = r.headers.get("Set-Cookie", "").split(";")[0]
    ADM = {"Cookie": cookie}

    ok = fail = 0

    def T(name, cond, extra=""):
        global ok, fail
        if cond:
            ok += 1
            print("  PASS", name)
        else:
            fail += 1
            print("  FAIL", name, extra)

    # 1. tao key
    st, j = call("POST", "/admin/api/gen", {"count": 1, "days": 30, "max_devices": 1}, ADM)
    raw0 = j["keys"][0]
    key = raw0 if isinstance(raw0, str) else raw0["key"]
    print("key:", key)

    # 2. udid profile flow
    st, j = call("POST", "/api/v1/udid/start", {"fp": "fp-abc"})
    T("udid_start", st == 200 and j.get("sid"), j)
    sid = j["sid"]
    st, prof = call("GET", "/udid/%s/profile.mobileconfig" % sid, raw=True)
    T("profile_xml", st == 200 and b"Profile Service" in prof and sid.encode() in prof)
    st, pg = call("GET", "/udid/%s" % sid, raw=True)
    T("udid_page", st == 200 and b"profile.mobileconfig" in pg)
    st, j = call("GET", "/api/v1/udid/poll?sid=" + sid)
    T("poll_pending", j.get("status") == "pending", j)
    import plistlib
    plb = plistlib.dumps({"UDID": "00008120-000A1B2C3D4E5F60", "VERSION": "17.5", "PRODUCT": "iPhone14,5"})
    st, cb = call("POST", "/udid/%s/cb" % sid, plb, raw=True)
    T("cb", st == 200 and b"UDID" in cb, cb[:80])
    st, j = call("GET", "/api/v1/udid/poll?sid=" + sid)
    T("poll_ready", j.get("status") == "ready" and j.get("udid") == "00008120-000A1B2C3D4E5F60", j)

    UDID = j["udid"]
    # 3. sai sig -> bi chan khi server co GATE_SIG
    st, j = call("POST", "/api/v1/activate", {"key": key, "udid": UDID, "sig": "AAA"})
    T("sai_sig_bi_chan", j.get("error") == "app_bi_chinh_sua", j)
    st, j = call("POST", "/api/v1/activate", {"key": key, "udid": UDID, "sig": SIG})
    T("activate_ok", j.get("ok") and j.get("token"), j)
    token = j.get("token")

    # 4. ban UDID
    st, j = call("POST", "/admin/api/udid/ban", {"udid": UDID, "reason": "share key"}, ADM)
    T("ban", st == 200 and j.get("ok"), j)
    st, j = call("POST", "/api/v1/verify", {"token": token, "sig": SIG})
    T("verify_bi_ban", j.get("error") == "thiet_bi_bi_ban", j)
    st, j = call("POST", "/api/v1/activate", {"key": key, "udid": UDID, "sig": SIG})
    T("activate_bi_ban", j.get("error") == "thiet_bi_bi_ban", j)
    st, j = call("POST", "/api/v1/udid/start", {"fp": "x"})
    sid2 = j["sid"]
    call("POST", "/udid/%s/cb" % sid2, plistlib.dumps({"UDID": UDID}), raw=True)
    st, j = call("GET", "/api/v1/udid/poll?sid=" + sid2)
    T("poll_bao_bi_ban", j.get("banned") is True, j)

    # 5. unban
    st, j = call("POST", "/admin/api/udid/unban", {"udid": UDID}, ADM)
    st, j = call("POST", "/api/v1/verify", {"token": token, "sig": SIG})
    T("unban_verify_ok", j.get("ok") is True, j)

    # 6. key khac, gan voi UDID khac (alias)
    st, j = call("POST", "/admin/api/gen", {"count": 1, "days": 5, "max_devices": 1}, ADM)
    raw1 = j["keys"][0]
    key2 = raw1 if isinstance(raw1, str) else raw1["key"]
    st, j = call("POST", "/api/v1/activate", {"key": key2, "udid": "FP-SOFT-ID", "alias": "FP-SOFT-ID", "sig": SIG})
    T("act_soft", j.get("ok"), j)
    tok2 = j.get("token")
    st, j = call("POST", "/api/v1/activate", {"key": key2, "udid": UDID, "alias": "FP-SOFT-ID", "sig": SIG})
    T("doi_sang_udid_that", j.get("ok"), j)
    st, j = call("POST", "/api/v1/verify", {"token": tok2, "sig": SIG})
    T("token_van_ok", j.get("ok") is True, j)
    st, j = call("POST", "/api/v1/activate", {"key": key2, "udid": "MAY-KHAC-9999", "sig": SIG})
    T("may_khac_bi_chan", j.get("error") == "key_da_gan_thiet_bi_khac", j)

    # 7. devices / bans api
    st, j = call("GET", "/admin/api/devices", headers=ADM)
    T("devices_api", j.get("ok") and len(j.get("devices", [])) >= 2, j)
    st, j = call("GET", "/admin/api/bans", headers=ADM)
    T("bans_api", j.get("ok") and isinstance(j.get("bans"), list), j)
    st, j = call("GET", "/admin/api/gatesig", headers=ADM)
    T("gatesig_api", j.get("sig") == SIG, j)

    # 8. ban theo udid_hash (web admin gui hash tu danh sach thiet bi)
    st, dv = call("GET", "/admin/api/devices", headers=ADM)
    uh = dv["devices"][0]["udid_hash"]
    st, j = call("POST", "/admin/api/udid/ban", {"udid_hash": uh, "udid_preview": "hash", "reason": "test hash"}, ADM)
    T("ban_bang_hash", j.get("ok") and j.get("udid_hash") == uh, j)
    st, j = call("POST", "/admin/api/udid/ban", {"udid": "ab"}, ADM)
    T("ban_udid_qua_ngan", j.get("error") == "udid_khong_hop_le", j)
    st, j = call("POST", "/api/v1/activate", {"key": key2, "udid": "MAY-KHAC-9999", "sig": SIG})
    T("van_chan_sau_ban_hash", "error" in (j or {}), j)
    st, j = call("POST", "/admin/api/udid/unban", {"udid_hash": uh}, ADM)
    T("unban_hash", j.get("ok"), j)

    print("RESULT ok=%d fail=%d" % (ok, fail))
    sys.exit(1 if fail else 0)
finally:
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=10)
    if os.path.exists(DB):
        os.remove(DB)
