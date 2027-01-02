"""T09: on-demand native EXE Scheduler proof with disposable synthetic accounts."""
import base64
from collections import Counter
import json
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import open_store
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore, SERVICE, SHARED, LEGACY, _keyring
from tests.mock_ssh import HOST_KEY, MockDevice
from tests.test_e2e_ssh import comware


def fixture_comware(command):
    output = comware({})(command)
    return output.replace("5940 48SFP+ 6QSFP28 Switch", "5940 Switch") if command == "display version" else output


class CountedDevice(MockDevice):
    def __init__(self, user, password):
        self.connections = 0
        def respond(command):
            if command == "display cpu-usage summary":
                return "10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes"
            return fixture_comware(command)
        super().__init__("<BB-3>", respond, user=user, pw=password)

    def _handle(self, wire):
        self.connections += 1
        return super()._handle(wire)


def quoted(value):
    return "'" + str(value).replace("'", "''") + "'"


def ps(source, timeout):
    encoded = base64.b64encode(source.encode("utf-16-le")).decode("ascii")
    return subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                          capture_output=True, text=True, timeout=timeout, check=False)


def run_task(work, state):
    task = "Netcheck Synthetic T09 " + uuid4().hex
    binary = work / "NetcheckCenter.exe"
    child = """
$ErrorActionPreference='Stop'
$env:CI='true'
$env:NC_NO_DIALOG='1'
Remove-Item Env:NC_VERSION_OVERRIDE -ErrorAction SilentlyContinue
$env:LOCALAPPDATA=__LOCAL__
$env:APPDATA=__APPDATA__
$env:USERPROFILE=__PROFILE__
$env:NC_STATE_DIR=__STATE__
$p=Start-Process -FilePath __EXE__ -ArgumentList '--auto-check' -WorkingDirectory __WORK__ -PassThru
[void]$p.Handle
$p.WaitForExit()
exit $p.ExitCode
"""
    for key, value in {"LOCAL":state/"LocalAppData", "APPDATA":state/"AppData", "STATE":state/"backup", "PROFILE":state/"Profile",
                       "EXE":binary, "WORK":work}.items():
        child=child.replace("__"+key+"__",quoted(value))
    child_encoded = base64.b64encode(child.encode("utf-16-le")).decode("ascii")
    supervisor = r"""
$ErrorActionPreference='Stop'
$name=__NAME__
$service=New-Object -ComObject 'Schedule.Service'
$service.Connect()
$folder=$service.GetFolder('\')
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$command=[Security.SecurityElement]::Escape((Get-Command powershell.exe).Source)
$work=[Security.SecurityElement]::Escape(__WORK__)
$arguments='-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand __CHILD__'
$xml=@"
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers />
<Principals><Principal id="Author"><UserId>$sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><ExecutionTimeLimit>PT90S</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>$command</Command><Arguments>$arguments</Arguments><WorkingDirectory>$work</WorkingDirectory></Exec></Actions>
</Task>
"@
$owned=$false
try{
  $registered=$folder.RegisterTask($name,$xml,2,$null,$null,3,$null)
  $owned=$true
  $before=$registered.LastRunTime
  if($registered.Definition.Principal.LogonType -ne 3){throw 'Expected InteractiveToken'}
  & schtasks.exe /Run /TN $name *> $null
  if($LASTEXITCODE -ne 0){throw 'Schedule launch request refused'}
  $deadline=[DateTime]::UtcNow.AddSeconds(100)
  do{
    Start-Sleep -Milliseconds 250
    $after=$folder.GetTask($name)
    $fresh=$after.LastRunTime -gt $before
    $result=[long]$after.LastTaskResult -band 4294967295L
    $finished=[int]$after.State -notin @(2,4)
    if($finished -and $result -eq 2147750688) {throw 'InteractiveToken: no active user session (0x80041320)'}
    if($fresh -and $finished){break}
  }while([DateTime]::UtcNow -lt $deadline)
  if(-not $fresh -or -not $finished -or $result -ne 0 -or $after.Definition.Principal.LogonType -ne 3){
    throw ('Scheduled run not verified; result ' + ('0x{0:X8}' -f $result))
  }
}finally{
  if($owned){
    $ownedTask=$folder.GetTask($name)
    if([int]$ownedTask.State -in @(2,4)){$ownedTask.Stop(0)}
    $folder.DeleteTask($name,0)
  }
}
"""
    supervisor=supervisor.replace("__NAME__",quoted(task)).replace("__WORK__",quoted(work)).replace("__CHILD__",child_encoded)
    receipt=ps(supervisor,135)
    if receipt.returncode:
        raise AssertionError("Windows Scheduler did not verify T09: " + receipt.stderr[-1200:])



DISPLAY_ALIAS = {"name": "Synthetic user hostname", "model_label": "Other display model",
                 "detected_hostname": "BB-3",
                 "detected_model_label": "HPE FF 5940"}
CPU_OVERRIDE = "display cpu-usage summary"
CPU_DEFAULT = "show cpu summary"
MEMORY_OVERRIDE = "display memory"



def save_synthetic_alias_roster(path, configuration, saved_id):
    # Real registration UI forbids loopback and duplicate management IPs.
    # The three synthetic listeners share loopback. Seed as an existing roster,
    # then persist only the reviewed display metadata via the normal save path.
    from nc.switch_identity import parse_switch_identity
    observed = parse_switch_identity(comware_version=fixture_comware("display version"),
                                    comware_name="sysname BB-3")
    assert (observed.hostname, observed.model_name) == (DISPLAY_ALIAS["detected_hostname"],
                                                       DISPLAY_ALIAS["detected_model_label"])
    seed = dict(configuration, devices=[
        {k: v for k, v in row.items() if k not in ("detected_hostname", "detected_model_label")}
        for row in configuration["devices"]])
    path.write_text(json.dumps(seed), encoding="utf-8")
    saved = ConfigStore(path).save(seed, _refreshed_display=(saved_id, observed))
    target = next(d for d in saved["devices"] if d["id"] == saved_id)
    assert all(target[k] == v for k, v in DISPLAY_ALIAS.items())

def provision_reviewed_fixture_overrides(cfg, target, store, creds):
    """Fixture-only admission: known synthetic transcript, production receipts."""
    from nc.engine import Engine
    from nc.model_command_policy import bind_verified_model
    from nc.model_command_trial import TrialObservation
    from nc.switch_identity import parse_switch_identity

    responder = fixture_comware
    identity = parse_switch_identity(comware_version=responder("display version"))
    assert identity.platform == "comware" and identity.model_name == DISPLAY_ALIAS["detected_model_label"]
    model = bind_verified_model(target["id"],cfg.account_target_revision(target,require_enabled=True),
                              role=target["role"],platform=identity.platform,
                              observed_model=identity.model_name,firmware=identity.version,evidence_complete=True)
    assert model is not None and model.key.platform == "comware" and model.key.model != target["model_label"]
    # The saved exception account must already be attached. A production
    # review binds the exact vault-slot generation; never seed an unmarked
    # legacy override or pretend that a shared account revision authorizes it.
    engine=Engine(cfg,store,creds,object())
    mode,account,stamp=engine._model_account(target)
    assert mode=="exception" and account is not None and type(stamp) is int
    mark=engine._model_approval_mark(target)
    assert isinstance(mark,str) and re.fullmatch(r"[a-f0-9]{64}",mark)
    assert cfg.remember_model(model)
    engine._reviewed_models[target["id"]]=(model,stamp,time.monotonic(),engine._gen)
    scope=dict(owner="fixture-local",authorized=lambda:True)
    for item,command,output in (("cpu",CPU_OVERRIDE,
            "10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes"),
            ("memory",MEMORY_OVERRIDE,responder(MEMORY_OVERRIDE))):
        receipt,peers=engine.prepare_model_command_review(target["id"],item,command,**scope)
        assert peers==(target["id"],)
        calls=[]
        def inspect(proof,device,credential,requested,ssh):
            assert proof==model and device["id"]==target["id"] and credential==account and requested==command
            calls.append(requested)
            return TrialObservation(proof,requested,output,True,"success")
        trial=engine.run_model_command_review(receipt,target["id"],item,command,inspect=inspect,**scope)
        assert trial and trial.ready and trial.metric.parsed and calls==[command]
        assert engine.commit_model_command_review(receipt,target["id"],item,command,**scope)
    reloaded=ConfigStore(cfg.path)
    for item,command in (("cpu",CPU_OVERRIDE),("memory",MEMORY_OVERRIDE)):
        assert reloaded.model_command_for(model,item,account_mark=mark,require_account=True)==command
    assert not store.list_runs()
    return model


def assert_saved_model_run(store, run_id, target, cpu):
    row = store.get_run(run_id)["devices"][target["id"]]
    assert row["name"] == DISPLAY_ALIAS["name"]
    assert row["connected"] is True
    raw = {item:store.get_raw(run_id,target["id"],item) for item in ("cpu","memory","version")}
    assert raw["cpu"]["command"]==cpu and raw["cpu"]["ok"] is True
    assert raw["memory"]["command"]==MEMORY_OVERRIDE and raw["memory"]["ok"] is True
    assert raw["version"]["command"]=="display version"
    assert "HPE FF 5940" in raw["version"]["output"]
    return raw


def reset_fixture_cpu(config_path, data, creds, target, model):
    """Exercise genuine restore receipt from a fixture-provided current proof."""
    from nc.engine import Engine
    cfg=ConfigStore(config_path)
    assert all(next(d for d in cfg.get()["devices"] if d["id"]==target["id"])[k]==v
               for k,v in DISPLAY_ALIAS.items())
    store=open_store(data)
    try:
        engine=Engine(cfg,store,creds,object())
        mode,account,stamp=engine._model_account(target)
        assert mode=="exception" and account is not None
        engine._reviewed_models[target["id"]]=(model,stamp,time.monotonic(),engine._gen)
        scope=dict(owner="fixture-local",authorized=lambda:True)
        receipt, affected = engine.prepare_model_restore(target["id"],"cpu",**scope)
        assert affected == (target["id"],)
        assert engine.confirm_model_restore(receipt,target["id"],"cpu",**scope)
        assert not engine.confirm_model_restore(receipt,target["id"],"cpu",**scope)
        reloaded=ConfigStore(config_path)
        assert reloaded.model_command_for(model,"cpu") is None
        assert reloaded.model_command_for(model,"memory")==MEMORY_OVERRIDE
    finally:
        store._db.close()

def age_synthetic_run_for_next_slot(data, first_id, first_snapshot, interval_minutes):
    """Represent an elapsed schedule interval in this disposable fixture only.

    The packaged EXE retains its real interval guard. Do not change the host
    clock or the configured 60-minute interval, or overwrite any evidence
    except the synthetic first run's scheduling timestamps.
    """
    assert data.parent.parent.name.startswith("netcheck-t09-")
    assert interval_minutes == 60
    store = open_store(data)
    try:
        assert store.get_run(first_id) == first_snapshot
        assert len(store.list_runs()) == 1
        shift = interval_minutes * 60 + 60
        with store._db:
            changed = store._db.execute(
                "UPDATE runs SET started=started-?, finished=finished-? WHERE id=? AND trigger='auto'",
                (shift, shift, first_id),
            ).rowcount
            assert changed == 1
        expected = dict(first_snapshot, started=first_snapshot["started"] - shift,
                        finished=first_snapshot["finished"] - shift)
        assert store.get_run(first_id) == expected
        assert time.time() - expected["started"] >= interval_minutes * 60
        return expected
    finally:
        store._db.close()


def workbook_fingerprints(work):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (work/"보고서").glob("*.xlsx")}


def scheduler_receipt(data, prior_log_size, runs, before, after, mocks, first_id):
    # Never print raw logs, values, filenames, credentials or addresses.
    recent = (data/"netcheck.log").read_bytes()[prior_log_size:].decode("utf-8", "replace")
    return {"row_count": len(runs),
            "fresh_run": bool(runs and runs[0]["id"] != first_id),
            "latest_trigger": runs[0]["trigger"] if runs else None,
            "report_count": len(after),
            "report_delta": sum(before.get(k) != v for k, v in after.items()),
            "connections": [m.connections for m in mocks],
            "interval_guard": "아직 안 돼 건너뜁니다" in recent,
            "completed": "[작업 스케줄러] 점검 완료" in recent}


def main():
    if (sys.platform!="win32" or os.environ.get("GITHUB_ACTIONS")!="true"
            or os.environ.get("NC_TEST_RUNNER")!="github-hosted"):
        raise SystemExit("T09 requires an isolated GitHub-hosted Windows worker.")
    sha=os.environ.get("GITHUB_SHA","")
    assert re.fullmatch(r"[0-9a-f]{40}",sha)
    source=Path(sys.argv[1]).resolve(strict=True)
    assert source.name.lower()=="netcheckcenter.exe"
    info=json.loads((source.parent/"_internal"/"build-info.json").read_text(encoding="utf-8-sig"))
    assert (info["commit"],info["version"])==(sha,"1.10.0")
    kr=_keyring()
    assert kr is not None
    assert all(kr.get_password(SERVICE,key) is None for key in (SHARED,*LEGACY)), (
        "Refusing to alter an existing account on this worker.")
    shared=Credential("fixture-shared",secrets.token_urlsafe(24))
    saved=Credential("fixture-saved",secrets.token_urlsafe(24))
    missing=Credential("fixture-missing",secrets.token_urlsafe(24))
    mocks=[]
    cs=CredentialStore()
    binding=reference=shared_blob=None
    try:
        for account in (shared,saved,missing):
            mocks.append(CountedDevice(account.username,account.password))
        with TemporaryDirectory(prefix="netcheck-t09-") as tmp:
            root=Path(tmp)
            work=root/"program"
            shutil.copytree(source.parent,work,ignore=shutil.ignore_patterns("data","data-demo","config","보고서"))
            (work/"config").mkdir()
            data=work/"data"
            data.mkdir()
            state=root/"state"
            for name in ("LocalAppData","AppData","backup","Profile"):
                (state/name).mkdir(parents=True)
            ids=("fixture-shared","fixture-vault","fixture-needs-reentry")
            config_path=work/"config"/"config.json"
            save_synthetic_alias_roster(config_path,{"devices":[{"id":identifier,"name":identifier,"role":"BB","host":"127.0.0.1",
                                 "port":mock.port, "platform":"comware",
                                 **(DISPLAY_ALIAS if identifier == ids[1] else {})}
                                 for identifier,mock in zip(ids,mocks)],
                      "schedule":{"enabled":True,"background":True,"interval_minutes":60},
                      "report":{"excel_auto":True,"notify":False,"open_after":False},
                      "remote":{"enabled":False},"ssh":{"retries":0}},ids[1])
            cfg=ConfigStore(config_path)
            _, target, excluded=cfg.get()["devices"]
            selected_revision=cfg.account_target_revision(target,require_enabled=True)
            excluded_revision=cfg.account_target_revision(excluded,require_enabled=True)
            assert selected_revision and excluded_revision
            from paramiko import HostKeys
            isolated_ssh = state / "Profile" / ".ssh"
            isolated_ssh.mkdir()
            known = HostKeys()
            known.add(f"[127.0.0.1]:{mocks[1].port}", HOST_KEY.get_name(), HOST_KEY)
            known.save(str(isolated_ssh / "known_hosts"))
            store=open_store(data)
            try:
                attach=store.device_account_attachment(target,selected_revision)
                binding=attach.binding
                status,reference=cs.stage_device_vault(binding,saved)
                assert status=="saved" and reference and cs.read_device_vault(binding,reference)==saved
                assert store.replace_device_account_attachment(target,selected_revision,attach,reference)
                assert store.require_session_device_account(excluded,excluded_revision)
                model=provision_reviewed_fixture_overrides(cfg,target,store,cs)
                assert not store.list_runs()
            finally:
                store._db.close()
            if cs.set("shared",shared,remember=True) is not None:
                # Retrieve only our own content in cleanup below.
                raise AssertionError("Synthetic shared account could not be persisted.")
            shared_blob=kr.get_password(SERVICE,SHARED)
            assert isinstance(shared_blob,str) and shared_blob.startswith("dpapi1:")
            run_task(work,state)
            store=open_store(data)
            try:
                runs=store.list_runs()
                assert len(runs)==1 and runs[0]["trigger"]=="auto"
                run=store.get_run(runs[0]["id"])
                assert all(run["devices"][d]["connected"] is True for d in ids[:2])
                rejected=run["devices"][ids[2]]
                assert not rejected["connected"]
                assert any(c.get("source")=="exception_required" for c in rejected["checks"])
                first_id = runs[0]["id"]
                first_saved = assert_saved_model_run(store, first_id, target, CPU_OVERRIDE)
                first_run_snapshot = run
            finally:
                store._db.close()
            assert len(list((work/"보고서").glob("*.xlsx")))==1
            assert [m.connections for m in mocks]==[1,1,0]
            assert all(mock.received for mock in mocks[:2]) and not mocks[2].received
            assert "[작업 스케줄러] 점검 완료" in (data/"netcheck.log").read_text(encoding="utf-8")

            # The app process was gone; reopen the committed config and restore only CPU.
            # Actual second scheduler action runs a fresh packaged process.
            wire_first = [Counter(m.received) for m in mocks]
            reset_fixture_cpu(cfg.path, data, cs, target, model)
            assert [m.connections for m in mocks] == [1,1,0]
            first_run_snapshot = age_synthetic_run_for_next_slot(
                data, first_id, first_run_snapshot, cfg.get()["schedule"]["interval_minutes"])
            first_workbooks = workbook_fingerprints(work)
            prior_log_size = (data/"netcheck.log").stat().st_size
            run_task(work,state)
            restart_cfg=ConfigStore(cfg.path)
            restarted_target=next(d for d in restart_cfg.get()["devices"] if d["id"]==target["id"])
            assert restarted_target["platform"] == model.key.platform == "comware"
            assert all(restarted_target[k]==v for k,v in DISPLAY_ALIAS.items())
            assert restart_cfg.model_command_for(model,"cpu") is None
            assert restart_cfg.model_command_for(model,"memory")==MEMORY_OVERRIDE
            second_store=open_store(data)
            try:
                renewed = second_store.list_runs()
                receipt = scheduler_receipt(data, prior_log_size, renewed, first_workbooks,
                                            workbook_fingerprints(work), mocks, first_id)
                print("T09 second scheduler proof: " + json.dumps(receipt, ensure_ascii=True), flush=True)
                assert not receipt["interval_guard"] and receipt["completed"], receipt
                assert len(renewed)==2 and renewed[0]["trigger"]=="auto", receipt
                assert receipt["report_delta"] >= 1, receipt
                assert renewed[1]["id"] == first_id and renewed[0]["id"] != first_id
                assert second_store.get_run(first_id)==first_run_snapshot
                assert assert_saved_model_run(second_store, first_id, target, CPU_OVERRIDE)==first_saved
                fresh = assert_saved_model_run(second_store, renewed[0]["id"], target, CPU_DEFAULT)
                assert fresh["memory"]["command"]==MEMORY_OVERRIDE
                assert all(second_store.get_run(renewed[0]["id"])["devices"][x]["connected"] is True for x in ids[:2])
                assert not second_store.get_run(renewed[0]["id"])["devices"][ids[2]]["connected"]
            finally:
                second_store._db.close()
            assert [m.connections for m in mocks]==[2,2,0]
            wire_after = [Counter(m.received)-before for m,before in zip(mocks,wire_first)]
            unchanged = wire_first[1].copy()
            assert unchanged.pop(CPU_OVERRIDE) == 1 and CPU_DEFAULT not in unchanged
            unchanged[CPU_DEFAULT] = 1
            assert wire_after == [wire_first[0], unchanged, Counter()]
            assert wire_first[1]["display version"] == 1
            assert wire_first[1][MEMORY_OVERRIDE] == 1
            assert "[작업 스케줄러] 점검 완료" in (data/"netcheck.log").read_text(encoding="utf-8")
    finally:
        for mock in mocks:
            mock.close()
        try:
            if binding and reference and not cs.discard_device_vault(binding,reference):
                raise AssertionError("Synthetic device credential cleanup could not be verified.")
        finally:
            current=kr.get_password(SERVICE,SHARED)
            if current is not None:
                # Compare-and-retire only the synthetic shared binding. Avoid
                # load_saved here: that path may also remove legacy entries.
                from nc.secure import unprotect_text
                try:
                    clear=json.loads(unprotect_text(current)[0])
                    ours=(clear.get("u"),clear.get("p"))==(shared.username,shared.password)
                except (TypeError,OSError,ValueError,AttributeError):
                    ours=False
                if current==shared_blob or ours:
                    kr.delete_password(SERVICE,SHARED)
                assert kr.get_password(SERVICE,SHARED) is None, "Unexpected remaining shared credential."
    print("T09: actual scheduled Windows EXE recovered selected persisted secret, skipped missing exception "
          "before network, completed shared device, retained reason and workbook; synthetic accounts cleaned.")
    print("M09/D06: fresh Scheduled EXE reload restored only CPU, kept memory override and prior history, "
          "and retained display aliases separate from physical Comware selection without extra SSH.")


if __name__=="__main__":
    main()
