"""KeyGate - client Python cho KeyAPI.

Dung cho app desktop / bot / tool AIO. Nhiem vu:
  * sinh UDID on dinh cho thiet bi
  * kich hoat key -> luu token vao file (khong cho nguoi dung sua)
  * tu dong verify dinh ky voi server, tra ve True/False

Vi du:
    g = KeyGate("https://keyapi-cua-ban.onrender.com")
    if not g.is_licensed():
        ok, msg = g.activate("TK-XXXX-XXXX-XXXX-XXXX")
        print(msg)
    if g.is_licensed():
        ... chay app ...
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import time
import uuid

import requests


def device_udid() -> str:
    """UDID on dinh: uu tien machine-id, fallback node MAC + hostname."""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                v = f.read().strip()
            if v:
                return hashlib.sha256(v.encode()).hexdigest()[:32]
        except OSError:
            pass
    try:
        mac = uuid.getnode()
    except Exception:
        mac = 0
    raw = "%s|%s|%s" % (mac, platform.node(), platform.machine())
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


class KeyGate:
    def __init__(self, base_url: str, cache_path: str = ".keygate.json", udid: str | None = None,
                 timeout: int = 15, force_online: bool = True):
        self.base = base_url.rstrip("/")
        self.cache = cache_path
        self.udid = udid or device_udid()
        self.timeout = timeout
        self.force_online = force_online
        self._data: dict = {}
        self._load()

    # --- cache ---------------------------------------------------------- #
    def _load(self) -> None:
        try:
            with open(self.cache, "r", encoding="utf-8") as f:
                self._data = json.load(f)
        except Exception:
            self._data = {}

    def _save(self) -> None:
        try:
            with open(self.cache, "w", encoding="utf-8") as f:
                json.dump(self._data, f)
        except OSError:
            pass

    # --- api ------------------------------------------------------------ #
    def _post(self, path: str, payload: dict) -> dict:
        try:
            r = requests.post(self.base + path, json=payload, timeout=self.timeout)
            return r.json()
        except Exception as e:
            return {"ok": False, "error": "network", "msg": str(e)}

    def check_key(self, key: str) -> dict:
        return self._post("/api/v1/check", {"key": key})

    def activate(self, key: str):
        d = self._post("/api/v1/activate", {"key": key.strip().upper(), "udid": self.udid})
        if d.get("ok"):
            self._data = {
                "token": d["token"],
                "key": key.strip().upper(),
                "expires_at": d["expires_at"],
                "udid": self.udid,
                "saved_at": time.time(),
            }
            self._save()
            return True, "Kich hoat thanh cong, con %d ngay" % d.get("days_left", 0)
        return False, d.get("msg") or d.get("error", "loi khong ro")

    def verify(self) -> bool:
        if not self._data.get("token"):
            return False
        d = self._post("/api/v1/verify", {"token": self._data["token"]})
        if d.get("ok"):
            self._data["expires_at"] = d["expires_at"]
            self._save()
            return True
        err = d.get("error")
        if err == "token_het_han":
            # token ngan han -> activate lai bang key (khong doi thiet bi)
            return bool(self._data.get("key")) and self.activate(self._data["key"])[0]
        return False

    def is_licensed(self) -> bool:
        if self.force_online:
            return self.verify()
        if self._data.get("expires_at", 0) > time.time():
            return True
        return self.verify()

    def license_info(self) -> dict:
        return dict(self._data)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Dung: python client_example.py <base_url> [key]")
        raise SystemExit(1)
    g = KeyGate(sys.argv[1])
    print("UDID:", g.udid)
    if len(sys.argv) >= 3:
        print(g.activate(sys.argv[2]))
    print("Licensed:", g.is_licensed(), "|", g.license_info())
