"""Create synthetic ZIP-era settings and encrypted records using the pinned v1.9.1 code.

Run in a separate, isolated interpreter as the same user that will import these
files. No SSH, registered tasks or desktop listeners. Only --fixture-vault
seeds synthetic saved accounts, restricted to the disposable CI user.
"""
import json
import os
import re
import secrets
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def seed_accounts(app, cfg, store):
    import win32api
    from keyring.backends.Windows import WinVaultKeyring
    if not re.fullmatch("NcTest[0-9a-f]{10}", win32api.GetUserName()):
        raise RuntimeError("Not a disposable Windows test account")
    vault = WinVaultKeyring()
    if any(vault.get_password("NetcheckCenter", k) is not None for k in ("shared", "backbone", "aruba")):
        raise RuntimeError("Disposable credential slots not empty")
    creds = app.CredentialStore()
    marker = app.Credential("nc-fixture", secrets.token_urlsafe(32))
    if creds.set("shared", marker, remember=True):
        raise RuntimeError("Unable to seed synthetic legacy account")
    device = next(row for row in cfg.get()["devices"] if row["id"] == "bb1")
    revision = cfg.account_target_revision(device)
    original = store.device_account_attachment(device, revision)
    exception = app.Credential("nc-exception", secrets.token_urlsafe(32))
    status, slot = creds.stage_device_vault(original.binding, exception)
    if (original.mode != "shared" or status != "saved" or not slot
            or not store.replace_device_account_attachment(device, revision, original, slot)
            or creds.read_device_vault(original.binding, slot) != exception):
        raise RuntimeError("Unable to seed synthetic device account")


def create(archive: Path, destination: Path, *, fixture_vault=False):
    with TemporaryDirectory() as tmp:
        with ZipFile(archive) as source:
            for name in source.namelist():
                if name == "app.py" or (name.startswith("nc/") and name.endswith(".py")):
                    source.extract(name, tmp)
        sys.path.insert(0, tmp)
        os.environ.pop("NC_VERSION_OVERRIDE", None)
        import app
        from nc.demo import DEMO_CONFIG, DemoWorld, seed_history
        if app.VERSION != "1.9.1" or Path(app.__file__).resolve().parent != Path(tmp).resolve():
            raise RuntimeError("Expected v1.9.1 source")
        destination.mkdir()
        config, data = destination / "config/config.json", destination / "data"
        config.parent.mkdir()
        data.mkdir()
        settings = dict(DEMO_CONFIG, site_name="검증 센터 123", schedule={"enabled":False},
                        remote={"enabled":True, "port":8780})
        config.write_text(json.dumps(settings, ensure_ascii=False), encoding="utf-8")
        cfg = app.ConfigStore(config)
        cfg.save(cfg.get())
        creds = app.CredentialStore(persistent=False)
        creds.set("shared", app.Credential("demo-user", "demo-pass"), remember=False)
        store = app.open_store(data)
        try:
            driver = DemoWorld(speed=0)
            engine = app.Engine(cfg, store, creds, driver, demo=True)
            seed_history(engine, driver, runs=3)
            if len(store.list_runs(3)) != 3 or len(cfg.get()["devices"]) != 22:
                raise RuntimeError("Incomplete synthetic ZIP history")
            if fixture_vault:
                seed_accounts(app, cfg, store)
        finally:
            store._db.close()


if __name__ == "__main__":
    create(Path(sys.argv[1]), Path(sys.argv[2]), fixture_vault=sys.argv[3:] == ["--fixture-vault"])
