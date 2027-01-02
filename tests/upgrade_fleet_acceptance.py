"""Paired baseline→candidate source acceptance on isolated synthetic devices.

Usage: python tests/upgrade_fleet_acceptance.py /path/to/verified-v1.6.20-tree
The caller verifies the baseline tree provenance; this script checks app version.
No network transport or credential store is used.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock


TEST_ROOT = Path(__file__).resolve().parents[1]
AUTH = {"bb2", "outside2"}
TIMED = {"bb4"}
SELECTED = {f"inside{i}" for i in range(1, 7)}
IFNET_COMMAND = "show logbuffer reverse | inc IFNET"
IFNET_CONNECTED = {"bb1","bb3","bb5","bb6"}
MODEL = {**{device:"7240XM" for device in SELECTED},
         **{f"outside{i}":"7210" for i in range(1, 5)},
         **{f"dev{i}":"7220" for i in range(1, 3)}}


def roster():
    groups = {"inside":6, "outside":4, "dev":2}
    rows = [dict(id=f"bb{i}", name=f"fixture BB {i}", role="BB",
                 platform="comware" if i <= 6 else "aos-s",
                 protocol="telnet" if i == 2 else "ssh",
                 slot={7:"seoul-bb",8:"dev-bb1"}.get(i,"")) for i in range(1,9)]
    rows.extend(dict(id=f"mm{i}", name=f"fixture MM {i}", role="MM") for i in (1,2))
    for group,count in groups.items():
        rows.extend(dict(id=f"{group}{i}", name=f"fixture {group}{i}", role="WLC",
                         platform="aos8", cluster=group, cluster_primary=i==1,
                         slot=f"dev-out{i}" if group=="dev" else "")
                    for i in range(1,count+1))
    return [dict(row,host=f"192.0.2.{n}") for n,row in enumerate(rows,1)]


def expected_legacy_html(markup, snapshot):
    """Project the approved check labels and cluster coverage onto the pinned HTML.

    Build the expectation from the old worker's stored checks, never candidate
    output. The entire resulting document is still compared byte for byte.
    """
    labels = {"crit": "장애", "warn": "주의", "unknown": "확인 불가",
              "ok": "정상", "info": "참고", "excluded": "제외"}
    order = {"BB": 0, "MM": 1, "WLC": 2}
    devices = sorted(snapshot["devices"].values(), key=lambda d: (order[d["role"]], d["name"]))
    rows = iter(devices)
    checks = iter(c for d in devices for c in d["checks"])

    def summary(match):
        counts = Counter(c["level"] for c in next(rows)["checks"])
        assert counts.keys() <= labels.keys()
        text = " · ".join(f"{label} {counts[level]}" for level, label in labels.items() if counts[level])
        return f"</span><br><small>{text}</small></td>"

    def detail(match):
        if next(checks)["level"] != "info":
            return match[0]
        assert match[0] == "<tr><td style='color:#1d7f5f;font-weight:600'>정상</td>"
        return "<tr><td style='color:#435f87;font-weight:600'>참고</td>"

    markup = re.sub(r"</span></td>", summary, markup)
    markup = re.sub(r"<tr><td style='color:[^']+'[^>]*>[^<]+</td>", detail, markup)
    assert not list(rows) and not list(checks)

    # The pinned fixture has two measured groups (60 + 40), two standalone
    # controllers and no membership state column. Preserve the reported role.
    groups = snapshot["summary"]["clusters"]
    assert [(g["name"], g["total_active"], g["standalone"]) for g in groups] == [
        ("inside", 60, False), ("outside", 40, False), ("개발 OUT", None, True)]
    markup = markup.replace("@media print{", ".clients{font-weight:600;overflow-wrap:anywhere}\n@media print{", 1)
    old = "\n<div><b>100</b>Active Client</div></div>"
    assert markup.count(old) == 1
    markup = markup.replace(old, "</div>\n<p class='clients'>Active Client 100명 · 2개 클러스터 모두 수집</p>")
    members = snapshot["summary"]["cluster"]
    assert len(members) == 12
    for row in members:
        prefix = f"<tr><td>{row['name']}</td><td>{row['ip']}</td>"
        labeled = f"<tr><td>{row['name']}<br><small>{row['cluster']}</small></td><td>{row['ip']}</td>"
        if row["cluster"] == "개발 OUT":
            before = "<td></td><td> </td><td></td><td class='n'>-</td><td class='n'>-</td>"
            after = "<td colspan='5'>단독 운영</td>"
        else:
            before = f"<td>{row['mm_status']}</td><td> Member</td>"
            after = f"<td>{row['mm_status'] or '확인 불가'}</td><td>확인 불가 (Member)</td>"
        assert markup.count(prefix + before) == 1
        markup = markup.replace(prefix + before, labeled + after)
    return markup


def compare_report_boundaries(app, snapshot, root):
    """Same stored override in local/remote run, raw and actual HTML/XLSX."""
    from contextlib import contextmanager
    from http.server import ThreadingHTTPServer
    from io import BytesIO
    from threading import Thread
    from urllib.error import HTTPError
    from urllib.parse import urlencode
    from urllib.request import Request, urlopen

    from openpyxl import load_workbook
    from nc.remote import RemoteAccess, make_remote_handler
    from nc.server import serve

    @contextmanager
    def running(server):
        with server:
            thread=Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}"
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def request(base,path,token,*,params=None,post=None,cookie=False):
        headers={"X-NC-Token":token}
        if cookie:
            headers["Cookie"]="ncs="+token
        if post is not None:
            headers["Content-Type"]="application/json"
        query="?"+urlencode(params) if params else ""
        req=Request(base+path+query,headers=headers,
                    data=json.dumps(post).encode() if post is not None else None)
        try:
            with urlopen(req,timeout=10) as reply:
                return reply.status,reply.read()
        except HTTPError as exc:
            return exc.code,exc.read()

    target=snapshot["devices"]["inside4"]
    expected=float(target["metrics"]["cpu"])
    count=len(app.engine.store.list_runs())
    ra=RemoteAccess(app,root/"synthetic-remote-auth.json")
    ra.set_password("fixture-remote-password")
    remote_token,_=ra.login("127.0.0.1","fixture-remote-password")
    assert remote_token
    report_params={"id":snapshot["id"]}
    run_params={"id":snapshot["id"]}
    raw_params={"run":snapshot["id"],"device":"inside4","cmd":"cpu"}
    with (running(serve(app,"127.0.0.1",0)) as local,
          running(ThreadingHTTPServer(("127.0.0.1",0),make_remote_handler(ra))) as remote):
        for base,token,is_remote in ((local,app.token,False),(remote,remote_token,True)):
            args={"cookie":is_remote}
            status,body=request(base,"/api/run",token,params=run_params,**args)
            assert status==200 and json.loads(body)["devices"]["inside4"]==target
            status,body=request(base,"/api/raw",token,params=raw_params,**args)
            raw=json.loads(body)
            assert status==200 and raw["command"]=="show cpu" and "idle 83.7%" in raw["output"]
            status,markup=request(base,"/report",token,params=report_params | {"t":token},**args)
            assert status==200
            html=markup.decode("utf-8")
            summary=re.search(r"<b>"+re.escape(target["name"])+r"</b>.*?</tr>",html)
            assert summary and f"{expected}%" in summary[0]
            detail=html.split("<h3>"+target["name"],1)[1].split("</table>",1)[0]
            assert "<code>show cpu</code>" in detail
            status,blob=request(base,"/report.xlsx",token,params=report_params | {"t":token},**args)
            assert status==200
            book=load_workbook(BytesIO(blob),read_only=True,data_only=True)
            try:
                row=next(r for r in book["요약"].values if len(r)>4 and r[1]==target["name"])
                assert row[4] == f"{expected:g}%"
                matches=[r for r in book["원본 출력"].values
                         if len(r)>4 and r[0]==target["name"] and r[2]=="show cpu"]
                assert len(matches)==1 and "idle 83.7%" in matches[0][4]
            finally:
                book.close()
        for endpoint in ("/api/model-command","/api/device-account","/api/switch-registration"):
            status,_=request(remote,endpoint,remote_token,post={"action":"status"},cookie=True)
            assert status==403
    assert len(app.engine.store.list_runs())==count, "read-only exports started a check"


def worker(tree, state, phase):
    sys.path.insert(0, str(tree))
    sys.path.insert(1, str(TEST_ROOT))  # common synthetic fixtures, never baseline product modules
    from nc.collector import ConnectFailure
    from nc.config import ConfigStore
    from nc.credentials import Credential, CredentialStore
    from nc.engine import Engine
    from nc.store import Store
    from nc.report import render
    import nc
    assert Path(nc.__file__).resolve().parent == tree/"nc", "product modules escaped selected source tree"
    from tests.test_e2e_ssh import aruba, comware

    class Fleet:
        def __init__(self):
            self.lock=Lock()
            self.opens=Counter()
            self.traces={}
            self.refusal_protocols={}
            self.verify_calls=[]
            self.fallback=False
            self.auth_matrix=False
            self.ifnet_new=False

        def verify_account_only(self, device, account, ssh):
            self.verify_calls.append((device["id"],account.username))
            return "success" if (device["id"],account.username)==("outside2","fixture-exception") else "rejected"

        def open(self, device, account, ssh):
            identifier=device["id"]
            with self.lock:
                self.opens[(identifier,account.username)]+=1
                traces=self.traces.setdefault(identifier,[])
            if self.auth_matrix and identifier in ("bb5","bb6"):
                kind="refused" if identifier=="bb5" else "connection"
                detail="synthetic connection refusal" if kind=="refused" else "synthetic SSH negotiation failure"
                raise ConnectFailure(kind,detail)
            if (identifier in AUTH or self.auth_matrix and identifier in ("mm1","outside4")) and account.username=="fixture-common":
                with self.lock:
                    self.refusal_protocols[identifier]=device["protocol"]
                raise ConnectFailure("auth","synthetic refused")
            if identifier in TIMED:
                raise ConnectFailure("timeout","synthetic timeout")
            role=device["role"]
            response=comware({}) if role=="BB" else aruba(role.lower())
            self_fault=self.fallback
            matrix=self.auth_matrix

            self_fixture=self
            class Session:
                def run(self, command, timeout):
                    traces.append(command)
                    if command==IFNET_COMMAND:
                        if not self_fixture.ifnet_new:return ""
                        # New filtered evidence only; the legacy full-log
                        # result remains unchanged and must never double count.
                        from nc.ifnet_history import parse_ifnet
                        raw=(TEST_ROOT/"tests/fixtures/comware_logbuffer_reverse.txt").read_text(encoding="utf-8")
                        return "\n".join(e["raw"].replace("1/0/2","1/0/1")
                                         for e in parse_ifnet(raw)["events"])
                    if self_fault and identifier=="outside1" and command.startswith("show lc-cluster"):
                        return "% Invalid input"
                    if self_fault and role=="MM" and command=="show switches":
                        return response(command).replace("192.0.2.12","192.0.2.18")
                    if matrix and identifier in ("inside5","inside6") and command in ("show cpu","show cpuload"):
                        return "Permission denied" if identifier=="inside5" else "unreadable synthetic output"
                    if command=="show lc-cluster group-membership":
                        group=set(d["host"] for d in roster() if d.get("cluster")==device["cluster"])
                        return "IP Address Connection-Type Status\n" + "\n".join(
                            f"{host:<18} L2 CONNECTED (Member)" for host in sorted(group))
                    if command=="show lc-cluster load distribution client":
                        group=set(d["host"] for d in roster() if d.get("cluster")==device["cluster"])
                        return "\n".join(f"{host} 10 1" for host in sorted(group))
                    if role=="BB" and device["platform"]=="aos-s":
                        key={"show system":"aoss_show_system.txt","show cpu":"aoss_show_cpu.txt",
                             "show system power-supply":"aoss_power.txt","show system fans":"aoss_fans.txt",
                             "show interfaces brief":"aoss_interfaces_brief.txt","show lacp":"aoss_lacp.txt",
                             "show ip ospf neighbor":"aoss_ospf.txt","show vrrp":"aoss_vrrp.txt",
                             "show logging -r":"aoss_logging_r.txt"}.get(command)
                        if key and (TEST_ROOT/"tests/fixtures"/key).is_file():
                            return (TEST_ROOT/"tests/fixtures"/key).read_text(encoding="utf-8")
                    return response(command)

                def close(self):
                    pass

                def observe_collection_model(self, current, registration, *, authorized, observed):
                    found=self.verify_collection_model(current,registration,authorized=authorized)
                    if found:
                        observed(found)

                def verify_collection_model(self, current, registration, *, authorized):
                    if identifier not in MODEL or not authorized():
                        return None
                    from nc.model_command_policy import VerifiedModel,ModelKey
                    return VerifiedModel(identifier,registration,ModelKey("WLC","aos8",MODEL[identifier]),"8.10.0.7")

                def passive_collection_model(self, current, registration, *, authorized):
                    assert traces.count("show version")==1, "existing first version response required"
                    return self.verify_collection_model(current,registration,authorized=authorized)

                def run_verified_model_command(self, key, item, command, timeout, *, authorized):
                    assert (identifier in SELECTED or identifier.startswith("outside")) and item=="cpu" and command=="show cpu" and authorized()
                    traces.append("verified:"+command)
                    if identifier=="inside3":
                        return "partial output; no idle value"
                    return "user 7.2%, system 9.1%, idle 83.7%"

            return Session()

    cfg=ConfigStore(state/"config.json")
    if phase in ("old","ifnet"):
        cfg.save({"devices":roster(),"schedule":{"enabled":False,"interval_minutes":45},
                  "thresholds":{"cpu_warn":51,"cpu_crit":72},"ssh":{"retries":0}})
    before_config=cfg.get()
    creds=CredentialStore(persistent=False)
    creds.set("shared",Credential("fixture-common","disabled outside fixture"),False)
    store=Store(state/"history.sqlite")
    fleet=Fleet()
    engine=Engine(cfg,store,creds,fleet)
    engine.demo_quiet=True
    def capture():
        fleet.opens.clear(); fleet.traces.clear(); fleet.refusal_protocols.clear()
        if phase=="candidate":
            # The legacy parity scenario intentionally excludes the newly
            # introduced command only. Use the real per-device exclusion
            # already consumed by engine; the fixture does not alter persisted
            # config, connection, parser, evaluation or comparison. The full
            # default-enabled scenario runs separately below.
            with cfg._lock:
                previous={d["id"]:list(d.get("skip",[])) for d in cfg._cfg["devices"]}
                for d in cfg._cfg["devices"]:
                    if d["role"]=="BB" and d.get("platform")=="comware":
                        d["skip"]=[*d.get("skip",[]),"ifnet"]
            try:run_id=engine.run_blocking()
            finally:
                with cfg._lock:
                    for d in cfg._cfg["devices"]:d["skip"]=previous[d["id"]]
        else:run_id=engine.run_blocking()
        result=store.get_run(run_id)
        assert result, "expected completed local synthetic run"
        return {"id":run_id,
                "opens":sorted((i,u,c) for (i,u),c in fleet.opens.items()),
                "traces":dict(sorted(fleet.traces.items())),
                "refusal_protocols":fleet.refusal_protocols.copy(),
                "result":{identifier:{"status":r["status"],"connected":r["connected"],
                                    "sources":{c["key"]:c.get("source") for c in r.get("checks",[])},
                                    "levels":{c["key"]:c.get("level") for c in r.get("checks",[])},
                                    "summaries":{c["key"]:c.get("summary") for c in r.get("checks",[])},
                                    "metrics":{k:v for k,v in r["metrics"].items() if k not in ("duration",)}}
                          for identifier,r in result["devices"].items()}}
    try:
        prior=store.get_run()
        default=capture()
        snapshot = prior or store.get_run(default["id"])
        raw_history = json.dumps(snapshot, sort_keys=True, ensure_ascii=False).encode()
        if phase == "old":
            # v1.6.20 needs an explicit title. This archived run has no saved
            # site; expect the missing-site label, keeping the full HTML hash.
            assert "site_name" not in snapshot["summary"]
            rendered = expected_legacy_html(render(snapshot, "당시 사업장명 미기록"), snapshot)
        else:
            rendered = render(snapshot, "fixture")
        report={"default":default,"config":{k:before_config[k] for k in ("schedule","thresholds")},
                "ids":[d["id"] for d in cfg.get()["devices"]], "prior":prior["id"] if prior else None,
                "legacy_history":sha256(raw_history).hexdigest(),
                "legacy_report":sha256(rendered.encode()).hexdigest()}
        if phase=="ifnet":
            from nc.ifnet_history import pending
            def history():
                rows={}
                for d in cfg.get()["devices"]:
                    if d["role"]=="BB" and d.get("platform")=="comware":
                        reg=cfg.account_target_revision(d,require_enabled=True)
                        data=store.ifnet_state(d,reg)
                        if data is not None:rows[d["id"]]=pending(data)
                return rows
            report["baseline_ifnet"]=history()
            fleet.ifnet_new=True
            report["new_ifnet_run"]=capture()
            report["new_ifnet"]=history()
            report["repeat_ifnet_run"]=capture()
            report["repeat_ifnet"]=history()
        if phase=="candidate":
            assert store.get_run(prior["id"])==prior, "legacy saved history mutated"
            models = {key: engine.reviewed_command_model(key) for key in SELECTED}
            report["eligible_models"] = sorted(k for k,p in models.items() if p)
            if set(report["eligible_models"]) != SELECTED:
                report["normalized_controller_platforms"] = sorted({d["platform"]
                    for d in cfg.get()["devices"] if d["role"]=="WLC"})
                return report
            from nc.model_command_trial import TrialObservation
            owner="isolated-fixture"
            token,scope=engine.prepare_model_command_review("inside1","cpu","show cpu",owner=owner,authorized=lambda:True)
            assert set(scope)==SELECTED
            probes=[]
            def inspect(verified,target,account,command,ssh):
                assert verified==models["inside1"] and target["id"]=="inside1"
                assert account.username=="fixture-common" and command=="show cpu"
                probes.append((target["id"],command))
                return TrialObservation(verified,command,"user 7.2%, system 9.1%, idle 83.7%",True,"success")
            trial=engine.run_model_command_review(token,"inside1","cpu","show cpu",owner=owner,
                                                 authorized=lambda:True,inspect=inspect)
            assert trial and trial.ready and trial.metric.parsed and probes==[("inside1","show cpu")]
            assert store.get_run()["id"]==default["id"], "trial created a collection run"
            assert engine.commit_model_command_review(token,"inside1","cpu","show cpu",owner=owner,authorized=lambda:True)
            changed=capture()
            report["changed"]=changed
            recent=store.get_run(changed["id"])
            receipt=engine.prepare_exception_account(changed["id"],"outside2",owner=owner,authorized=lambda:True)
            assert receipt and engine.apply_exception_account(changed["id"],"outside2",receipt,
                    Credential("fixture-exception","fixture-only"),owner=owner,authorized=lambda:True)=="applied"
            assert fleet.verify_calls==[("outside2","fixture-exception")]
            assert store.get_run()["id"]==changed["id"], "account confirmation created a collection run"
            fleet.fallback=True
            fallback=capture()
            report["fallback"]=fallback
            before=dict(fleet.opens)
            assert engine.console("outside2","show version")["ok"]
            assert engine.console("outside1","show version")["ok"]
            assert fleet.opens==Counter(before)+Counter({
                ("outside2","fixture-exception"):1,("outside1","fixture-common"):1})
            from nc.server import App
            from unittest.mock import patch
            observed=[]
            def diagnose(device,credential,ssh):
                observed.append((device["id"],credential.username))
                return {"log":f"{credential.username}: {credential.password}"}
            server=App(engine,TEST_ROOT/"web")
            with patch("nc.diagnose.diagnose",side_effect=diagnose):
                for identifier in ("outside1","outside2"):
                    code,result=server.handle_post("/api/diagnose",{"device":identifier})
                    assert code==200 and "fixture" not in result["log"], "diagnostic credential leaked"
            assert observed==[("outside1","fixture-common"),("outside2","fixture-exception")]
            assert store.get_run(changed["id"])==recent, "prior auth/incident evidence mutated"
            assert store.get_run(prior["id"])==prior, "legacy saved history mutated"
            # M08: a valid, current exception credential is not a shared
            # fallback. Reuse the same peer proof and bounded one-target trial.
            review=engine.prepare_model_command_review("outside2","cpu","show cpu",owner=owner,authorized=lambda:True)
            assert review, "valid exception-only WLC omitted from authorized model trial"
            token, peers=review
            assert "outside2" in peers
            trials=[]
            def read_exception(verified,target,account,command,ssh):
                assert target["id"]=="outside2" and account.username=="fixture-exception"
                assert command=="show cpu"
                trials.append(target["id"])
                return TrialObservation(verified,command,"user 7.2%, system 9.1%, idle 83.7%",True,"success")
            before_trial=fleet.opens.copy()
            parsed=engine.run_model_command_review(token,"outside2","cpu","show cpu",owner=owner,
                        authorized=lambda:True,inspect=read_exception)
            assert parsed and parsed.ready and trials==["outside2"] and fleet.opens==before_trial
            assert store.get_run()["id"]==fallback["id"]
            assert all(not cmd.startswith("verified:") for cmd in fallback["traces"]["outside2"])
            assert engine.commit_model_command_review(token,"outside2","cpu","show cpu",owner=owner,authorized=lambda:True)
            approved=capture()
            scope_trace=approved["traces"]["outside2"]
            assert scope_trace.count("verified:show cpu")==1, "authorized exception routine ignored configured override"
            assert scope_trace.count("show version")==1 and "show cpuload" not in scope_trace
            assert approved["opens"]==fallback["opens"], "routine override added a connection"
            token,_=engine.prepare_model_command_review("outside2","cpu","show cpu",owner=owner,authorized=lambda:True)
            parsed=engine.run_model_command_review(token,"outside2","cpu","show cpu",owner=owner,
                        authorized=lambda:True,inspect=read_exception)
            assert parsed and parsed.ready and trials==["outside2","outside2"]
            creds.set("shared",Credential("fixture-common","replacement synthetic"),False)
            assert not engine.commit_model_command_review(token,"outside2","cpu","show cpu",owner=owner,authorized=lambda:True)
            assert trials==["outside2","outside2"]
            engine._model_command_review.cancel(token,owner=owner)
            # Re-keying the shared generation also invalidates its routine
            # observations. Refresh before the unrelated CPU restore below.
            capture()
            # Keep these two accounts distinct. Do not let an enrolled WLC
            # stand in for the plain shared SSH-denial case.
            fleet.fallback=False
            fleet.auth_matrix=True
            from unittest.mock import patch
            # Remove the earlier override's synthetic CPU adapter for this
            # error-state check by restoring the approved setting via API.
            restoration, targets=engine.prepare_model_restore("inside1","cpu",owner=owner,authorized=lambda:True)
            assert set(targets)==SELECTED
            assert engine.confirm_model_restore(restoration,"inside1","cpu",owner=owner,authorized=lambda:True)
            with patch("nc.collector.time.sleep"):
                report["auth_matrix"]=capture()
            report["auth_matrix"]["targets"]=sorted(
                row["id"] for row in engine.device_account_actions() if row["action"]=="enroll")
            assert engine.prepare_model_command_review("outside4","cpu","show cpu",owner=owner,
                   authorized=lambda:True) is None
            scope=engine.prepare_model_command_review("outside2","cpu","show cpu",owner=owner,authorized=lambda:True)
            assert scope
            candidate_token,_=scope
            selected=next(row for row in cfg.get()["devices"] if row["id"]=="outside2")
            registration=cfg.account_target_revision(selected)
            engine._session_exceptions.forget_returned(selected,registration)
            assert engine.run_model_command_review(candidate_token,"outside2","cpu","show cpu",owner=owner,
                         authorized=lambda:True,inspect=read_exception) is None
            assert trials==["outside2","outside2"], "held credential admitted to the inspector"
            report["exception_model_trial"]=True
            creds.clear("shared")  # Memory-only fixture, leaves the exception under its own binding.
            report["missing_common"]=capture()
            compare_report_boundaries(server,recent,state)
            report["report_boundaries"]=True
            prior_raw=store.get_raw(changed["id"],"inside4","cpu")
            assert prior_raw and prior_raw["command"]=="show cpu"
            # M09 source-level restart uses the same auto trigger entrypoint,
            # with the original historical DB and fresh process-local state.
            rebuilt=ConfigStore(cfg.path)
            self_config=cfg.get()
            self_config["schedule"]["interval_minutes"]=65
            rebuilt.save(self_config)
            rebuilt=ConfigStore(cfg.path)
            self_cfg=rebuilt.get()
            assert self_cfg["schedule"]["interval_minutes"]==65
            persisted_shared=CredentialStore(persistent=False)
            persisted_shared.set("shared",Credential("fixture-common","restart synthetic"),False)
            fresh=Engine(rebuilt,store,persisted_shared,fleet)
            fresh.demo_quiet=True
            fleet.auth_matrix=False
            fleet.opens.clear()
            fleet.traces.clear()
            scheduled=fresh.run_blocking("auto")
            scheduled_snapshot=store.get_run(scheduled)
            assert scheduled_snapshot["trigger"]=="auto"
            assert "verified:show cpu" not in fleet.traces["inside1"]
            assert fleet.traces["inside1"].count("show cpu")==1
            # Account was explicitly replaced, then cleared, and the new
            # process uses a different unremembered credential. The saved
            # command remains recoverable, but may not execute until reapproved.
            assert "verified:show cpu" not in fleet.traces["outside3"]
            outside_proof=fresh.reviewed_command_model("outside3")
            assert outside_proof is not None and rebuilt.model_command_for(outside_proof,"cpu")=="show cpu"
            rows=fresh.model_command_choices(authorized=lambda:True)
            outside=next(d for g in rows for d in g["devices"] if d["id"]=="outside3")
            assert "cpu" in outside["inactive_overrides"]
            assert not any(device=="outside2" for device,_ in fleet.opens)
            assert any(c["source"]=="exception_required" for c in scheduled_snapshot["devices"]["outside2"]["checks"])
            assert store.get_raw(changed["id"],"inside4","cpu")==prior_raw
            assert store.get_run(changed["id"])==recent
            report["restore_restart_auto"]=True
        return report
    finally:
        store._db.close()


def run(tree, state, phase):
    call=subprocess.run([sys.executable,__file__,"--worker",str(tree),str(state),phase],
                        check=False,capture_output=True,text=True)
    if call.returncode:
        raise AssertionError(f"{phase} fixture worker failed: {call.stderr[-2500:]}")
    return json.loads(call.stdout)


def main(baseline):
    base_ver=(baseline/"app.py").read_text(encoding="utf-8")
    assert re.search(r'^VERSION\s*=\s*"1\.6\.20"$',base_ver,re.M)
    with TemporaryDirectory(prefix="netcheck-upgrade-fleet-") as tmp:
        state=Path(tmp)
        old=run(baseline,state,"old")
        current=run(TEST_ROOT,state,"candidate")
        enabled_state=state/"ifnet"
        enabled_state.mkdir()
        enabled=run(TEST_ROOT,enabled_state,"ifnet")
    assert len(old["ids"])==22 and old["ids"]==current["ids"]
    assert current["prior"]==old["default"]["id"]
    assert current["config"]==old["config"]
    assert current["legacy_history"] == old["legacy_history"], "saved historical record changed"
    assert current["legacy_report"] == old["legacy_report"], "unexpected historical report content"
    assert current["default"]["opens"]==old["default"]["opens"]
    assert current["default"]["traces"]==old["default"]["traces"]
    assert {d:{k:v for k,v in result.items() if k!="summaries"} for d,result in current["default"]["result"].items()} == {
        d:{k:v for k,v in result.items() if k!="summaries"} for d,result in old["default"]["result"].items()}
    counts={(identifier,username):attempts for identifier,username,attempts in current["default"]["opens"]}
    assert all(counts.get((i,"fixture-common"))==1 for i in AUTH)
    for i in AUTH:
        assert current["default"]["result"][i]["sources"]["ssh"]=="auth"
    for i in TIMED:
        assert current["default"]["result"][i]["sources"]["ssh"]=="timeout"
    print("Paired 22-device legacy/current no-override parity: roster, cadence, thresholds, original history, "
          "per-device command order, metrics, and authentication counts match.",flush=True)
    # No broad filtering: exactly one new command and one successful check
    # on each connected compatible device; all legacy traces, source/level
    # maps, metrics, connection outcomes and roster remain exactly equal.
    assert enabled["ids"]==old["ids"] and enabled["config"]==old["config"]
    assert set(enabled["baseline_ifnet"])==IFNET_CONNECTED
    assert all(not rows for rows in enabled["baseline_ifnet"].values())
    assert set(enabled["new_ifnet"])==IFNET_CONNECTED
    for run_ in (enabled["default"],enabled["new_ifnet_run"],enabled["repeat_ifnet_run"]):
        assert run_["opens"]==old["default"]["opens"]
        assert run_["refusal_protocols"]==old["default"]["refusal_protocols"]
        assert set(run_["traces"])==set(old["default"]["traces"])
        assert set(run_["result"])==set(old["default"]["result"])
        for device,trace in run_["traces"].items():
            assert trace==old["default"]["traces"][device]+([IFNET_COMMAND] if device in IFNET_CONNECTED else []),device
        for device,row in run_["result"].items():
            if device in IFNET_CONNECTED:
                metric=row["metrics"].get("ifnet")
                assert metric and not metric["failed"] and metric["last_success"] is not None,device
                assert row["levels"].get("ifnet") in ("ok","warn"),device
            else:assert all("ifnet" not in row[k] for k in ("metrics","sources","levels","summaries")),device
            base=old["default"]["result"][device]
            for key in ("metrics","sources","levels"):
                assert {k:v for k,v in row[key].items() if k!="ifnet"}==base[key],(device,key)
            assert row["connected"]==base["connected"],device
    # The first enabled run has no new evidence, so even aggregate device
    # severity must be identical. Only the explicitly verified IFNET key
    # is excluded from the structural baseline comparison.
    for device,row in enabled["default"]["result"].items():
        stripped={k:({kk:vv for kk,vv in v.items() if kk!="ifnet"} if k in ("sources","levels","metrics") else v)
                  for k,v in row.items() if k!="summaries"}
        assert stripped=={k:v for k,v in old["default"]["result"][device].items() if k!="summaries"},device
    for device,rows in enabled["new_ifnet"].items():
        assert len(rows)==1 and rows[0]["phy"]==1 and rows[0]["link"]==1
        assert rows[0]["count"]==2 and rows[0]["down"]==1 and rows[0]["state"]=="DOWN",device
        retry=enabled["repeat_ifnet"][device][0]
        assert retry["event_ids"]==rows[0]["event_ids"] and retry["down"]==1 and retry["count"]==2,device
    print("Separate full 22-device default-enabled IFNET: exact four new wire commands, baseline zero; 2 events/1 DOWN per BB, duplicate replay zero growth.",flush=True)
    assert set(current["eligible_models"]) == SELECTED, (
        "M02: after ordinary collection, exact six WLC model observations were not available; "
        f"eligible={len(current['eligible_models'])}/6, "
        f"normalized platforms={current.get('normalized_controller_platforms')}"
    )
    changed=current["changed"]
    traces=current["default"]["traces"]
    assert changed["opens"]==current["default"]["opens"]
    assert set(k for k,v in changed["traces"].items() if any(c.startswith("verified:") for c in v))==SELECTED
    for identifier, before in traces.items():
        after=changed["traces"][identifier]
        if identifier not in SELECTED:
            assert after==before, identifier
        else:
            assert [x for x in after if x not in ("show cpu","show cpuload","verified:show cpu")]==[
                    x for x in before if x not in ("show cpu","show cpuload","verified:show cpu")],identifier
    assert changed["result"]["inside3"]["metrics"].get("cpu") is None
    assert changed["result"]["inside4"]["metrics"].get("cpu") is not None
    assert changed["result"]["inside3"]["levels"]["cpu"]=="unknown"
    for identifier, previous in current["default"]["result"].items():
        for key,level in previous["levels"].items():
            if key!="cpu" and level in ("warn","crit"):
                assert changed["result"][identifier]["levels"][key]==level, (identifier,key)
    for identifier in ("bb7","bb8"):
        assert traces[identifier].count("show system")==1
        assert "show memory" not in traces[identifier]
        assert current["default"]["result"][identifier]["metrics"].get("mem") is not None
    assert "show ip ospf neighbor" not in traces["bb8"]
    assert all(not cmd.startswith("show lc-cluster") for target in ("dev1","dev2") for cmd in traces[target])
    assert current["default"]["refusal_protocols"]=={"bb2":"telnet","outside2":"ssh"}
    fallback=current["fallback"]
    connections={(device,user):count for device,user,count in fallback["opens"]}
    assert connections[("outside2","fixture-exception")]==2
    assert not any(device=="outside2" and user!="fixture-exception" for device,user in connections)
    assert not any(device!="outside2" and user=="fixture-exception" for device,user in connections)
    assert fallback["traces"]["outside2"].count("show lc-cluster group-membership")==1
    assert fallback["traces"]["outside2"].count("show lc-cluster load distribution client")==1
    recovered_auth=fallback["result"]["outside2"]
    assert recovered_auth["connected"] and recovered_auth["metrics"]["mm_status"].lower()=="down"
    assert recovered_auth["levels"]["mm_status"]=="crit" and recovered_auth["status"]=="crit"
    assert current["exception_model_trial"] and current["restore_restart_auto"]
    print("Paired fleet M09 source: restore and stored unrelated override survive reload, changed account requires new approval, old raw preserved.",flush=True)
    print("Paired fleet M08: one exact valid exception trial; held/stale authority rejected; default routine preserved.",flush=True)
    assert current["report_boundaries"]
    print("Paired fleet reports: historical override CPU and command agree in detail/raw/HTML/XLSX; remote cannot edit.",flush=True)
    auth = current["auth_matrix"]
    denied = {"bb2":"telnet","mm1":"ssh","outside4":"ssh"}
    assert auth["refusal_protocols"]==denied and set(auth["targets"])==set(denied)
    attempts={(device,user):count for device,user,count in auth["opens"]}
    assert all(attempts[(device,"fixture-common")]==1 for device in denied)
    assert auth["result"]["bb5"]["sources"]["ssh"]=="refused"
    assert auth["result"]["bb6"]["sources"]["ssh"]=="connection"
    for identifier in ("inside5","inside6"):
        item=auth["result"][identifier]
        assert item["connected"] and item["levels"]["cpu"]=="unknown"
        assert item["metrics"].get("cpu") is None and identifier not in auth["targets"]
    assert auth["result"]["inside5"]["summaries"]["cpu"]!=auth["result"]["inside6"]["summaries"]["cpu"]
    missing=current["missing_common"]
    assert not any(user=="fixture-common" for _,user,_ in missing["opens"])
    assert missing["result"]["bb1"]["sources"]["ssh"]=="credential"
    print("Paired fleet auth: BB Telnet, MM and WLC SSH refusal each admitted once; "
          "missing/connection/command/parse failures do not become auth targets.",flush=True)
    print("Paired fleet compound: MM Down survives exception login, fallback, console and diagnosis use exact "
          "target accounts, rejected plan entries do not reappear, prior severity evidence stays.",flush=True)
    print("Paired 22-device baseline/candidate parity and 6/22 scoped CPU override passed.")


if __name__=="__main__":
    if sys.argv[1]=="--worker":
        print(json.dumps(worker(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])))
    else:
        main(Path(sys.argv[1]).resolve(strict=True))
