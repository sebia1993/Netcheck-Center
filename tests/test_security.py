"""보안: 점검 DB 암호화, 접속 계정(TACACS) 가리기, 예전 평문 DB 변환, 다른 PC 키."""
import json
import logging
import os
import sqlite3
import sys
import tempfile
import unittest
import zlib
from contextlib import closing
from pathlib import Path

from nc.secure import (KeyUnavailable, RedactLogFilter, is_encrypted, load_or_create_key, protect_text, redact,
                       unprotect_text)
from nc.store import Store
from tests.test_vrrp_stability import make

USER, PW = "tacacs_kim", "S3cret!pw"


def db_bytes(path: Path) -> bytes:
    data = b""
    for f in path.parent.glob(path.name + "*"):
        data += f.read_bytes()
    return data


class Redact(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_mask_user_and_password(self):
        redact.set_account(USER, PW)
        t = ("%Oct 22 10:00:00:000 2026 BB-1 SSHS/6/SSHS_CONNECT: SSH user tacacs_kim (IP: 192.0.2.5) connected.\n"
             "%Oct 22 10:00:01:000 2026 BB-1 SHELL/5/SHELL_LOGIN: TACACS_KIM logged in. pw=S3cret!pw\n"
             "tacacs_kimchi is another user")
        out = redact(t)
        import re
        self.assertIsNone(re.search(r"(?i)tacacs_kim(?!chi)", out))
        self.assertNotIn(PW, out)
        self.assertIn("SSH user **** (IP", out)
        self.assertIn("tacacs_kimchi", out)          # 다른 아이디(단어가 다름)는 그대로

    def test_log_filter(self):
        redact.set_account(USER, PW)
        rec = logging.LogRecord("x", logging.INFO, __file__, 1, "로그인 실패: %s / %s", (USER, PW), None)
        RedactLogFilter().filter(rec)
        self.assertEqual(rec.getMessage(), "로그인 실패: **** / ****")


class Keys(unittest.TestCase):
    def test_key_roundtrip_and_tamper(self):
        d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        c1 = load_or_create_key(d / "db.key")
        c2 = load_or_create_key(d / "db.key")
        blob = c1.enc(b"hello")
        self.assertEqual(c2.dec(blob), b"hello")
        self.assertTrue(is_encrypted(blob))
        if sys.platform == "win32":
            self.assertTrue(c1.protected)                               # DPAPI로 키 잠금
            self.assertTrue((d / "db.key").read_bytes().startswith(b"DPAPI1"))
        (d / "db.key").write_bytes(b"DPAPI1" + os.urandom(64))          # 다른 PC·사용자의 키와 같은 상황
        with self.assertRaises(KeyUnavailable):
            load_or_create_key(d / "db.key")

    def test_protect_text(self):
        s = json.dumps({"u": USER, "p": PW})
        enc = protect_text(s)
        if sys.platform == "win32":
            self.assertNotIn(USER, enc)
        self.assertEqual(unprotect_text(enc), (s, False))
        self.assertEqual(unprotect_text(s), (s, True))                  # 예전 평문 형식도 읽음


class EncryptedDb(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_nothing_readable_in_db(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        eng, _ = make(tmp)
        eng.store.close()
        eng.store = Store(tmp / "enc.sqlite3", load_or_create_key(tmp / "db.key"))
        self.addCleanup(eng.store.close)
        self.addCleanup(eng.stop)
        eng.creds.set("shared", __import__("nc.credentials", fromlist=["Credential"]).Credential("op", PW), remember=False)
        for _ in range(3):
            eng.run_blocking("manual")
        st = eng.store
        run = st.get_run()
        self.assertEqual(len(run["devices"]), 22)   # 서초 14 + 서울·태평 2 + 개발망 6
        raw = st.get_raw(run["id"], "bb1", "log")
        self.assertIn("SHELL_LOGIN", raw["output"])                     # 프로그램에서는 그대로 읽힘
        self.assertIn("**** logged in", raw["output"])                   # 계정(op)은 가려짐
        self.assertTrue(st.list_events(5) is not None and st.baselines())
        data = db_bytes(tmp / "enc.sqlite3")
        # 명령 이름(show/display …)만 평문이고 장비 출력·결과·로그는 DB 파일에서 보이지 않음
        for needle in ("SHELL_LOGIN", "logged in", "192.0.2.50", "Vlan-interface", "백본 1호기 ·", "Comware Software"):
            self.assertFalse(needle.encode("utf-8") in data, needle)
        # 키 없이 열면(다른 PC) 내용을 읽을 수 없음
        with closing(sqlite3.connect(str(tmp / "enc.sqlite3"))) as con:
            blob = con.execute("SELECT data FROM device_results LIMIT 1").fetchone()[0]
            self.assertTrue(is_encrypted(blob))

    def test_migrate_old_plain_db(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        eng, _ = make(tmp)                       # make()는 암호화 없는(예전 형식) Store
        with closing(eng.store):
            redact.set_account(None, None)
            eng.run_blocking("manual")
            eng.run_blocking("manual")
        old = tmp / "db.sqlite3"
        self.assertTrue(b"SHELL_LOGIN" in db_bytes(old))                    # 예전 DB는 평문
        redact.set_account("op", PW)                                    # 데모 로그의 'op' 계정
        st = Store(old, load_or_create_key(tmp / "db.key"))
        self.addCleanup(st.close)
        self.assertGreater(st.migrated, 0)
        data = db_bytes(old)
        self.assertFalse(b"SHELL_LOGIN" in data, "평문 로그가 남음")       # 변환 후 평문 조각까지 정리
        self.assertFalse(b"Comware Software" in data, "평문 출력이 남음")
        out = st.get_raw(st.get_run()["id"], "bb1", "log")["output"]
        self.assertIn("**** logged in", out)
        self.assertEqual(len(st.list_runs(10)), 2)
        self.assertTrue(st.previous_metrics())                          # 재부팅 감지용 값도 그대로


if __name__ == "__main__":
    unittest.main()
