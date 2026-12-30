"""Round-trip real cluster result evaluation and history with unrestricted labels."""
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest import TestCase
from nc.config import ConfigStore
from nc.collector import CmdResult,DeviceCollection
from nc.evaluate import evaluate_run
from nc.store import Store

def group(ip,active,source):
    def result(key,output):
        return CmdResult(key,key,"show lc-cluster "+key,output,True)
    return {"membership":result("membership",f"IP Address       Connection-Type\n----------       ---------------\n{ip}       Type-A\n"),
            "load":result("load",f"IP Address       Active Clients    Standby Clients\n{ip}       {active}               110\nTotal: Active Clients {active}\n"),
            "membership_source":source,"membership_source_id":source,
            "load_source":source,"load_source_id":source}

class ClusterNameStability(TestCase):
    def evaluate_and_roundtrip(self,names,legacy=False):
        with TemporaryDirectory() as tmp:
            p=Path(tmp);cfg=ConfigStore(p/"cfg.json")
            cfg.save({"devices":[dict(id=f"w{i}",name=f"w{i}",role="WLC",host=f"192.0.2.{11+i}",
                                      site="서초",cluster=name) for i,name in enumerate(names)]})
            settings=cfg.get();devices=settings["devices"]
            self.assertEqual([d["cluster"] for d in devices],list(names))
            clusters={d["cluster"]:group(d["host"],100+i,d["id"]) for i,d in enumerate(devices)}
            if legacy:clusters=clusters[""]
            collections={d["id"]:DeviceCollection(d["id"],True) for d in devices}
            ev,baselines=evaluate_run(settings,collections,clusters,{}, {},now=100000)
            store=Store(p/"obs.db")
            try:
                with store.atomic():
                    rid=store.save_run(100000,100001,"manual",ev,collections,clusters)
                    store.save_baselines(baselines)
            finally:store._db.close()
            store=Store(p/"obs.db")
            try:
                actual=store.get_run(rid)
                self.assertEqual(actual["summary"],ev["summary"])
                self.assertEqual(actual["summary"]["total_active"],sum(100+i for i in range(len(names))))
                self.assertEqual([c["name"] for c in actual["summary"]["clusters"]],list(names))
                for i,d in enumerate(devices):
                    with self.subTest(group=d["cluster"]):
                        res=actual["devices"][d["id"]]
                        checks={c["key"]:c for c in res["checks"]}
                        self.assertEqual((checks["cluster"]["level"],checks["clients"]["level"]),("ok","ok"))
                        self.assertEqual((checks["cluster"]["source"],checks["clients"]["source"]),(d["id"],d["id"]))
                        self.assertEqual(res["metrics"]["active"],100+i)
                        selected=clusters if legacy else clusters[d["cluster"]]
                        for key in ("membership","load"):
                            raw=store.get_raw(rid,d["id"],key)
                            self.assertEqual(raw["output"],selected[key].output)
                self.assertEqual(store.baselines()["__cluster__"]["conn_type"],{d["host"]:"Type-A" for d in devices})
            finally:store._db.close()
    def test_literal_membership(self):self.evaluate_and_roundtrip(["membership"])
    def test_mixed_case_and_groups(self):self.evaluate_and_roundtrip(["IN","OUT","membership","Membership","MEMBERSHIP","load","source"])
    def test_normal_groups(self):self.evaluate_and_roundtrip(["IN","OUT","in"])
    def test_legacy_single_cluster(self):self.evaluate_and_roundtrip([""],legacy=True)

    def test_store_independently_accepts_literal_membership_group(self):
        with TemporaryDirectory() as tmp:
            store=Store(Path(tmp)/"obs.db")
            evidence=group("192.0.2.11",100,"w")
            try:
                ev={"summary":{"overall":"ok"},"devices":{}}
                rid=store.save_run(1,2,"manual",ev,{},{"membership":evidence})
                self.assertEqual(store.get_raw(rid,"w","membership")["output"],evidence["membership"].output)
                self.assertEqual(store.get_raw(rid,"w","load")["output"],evidence["load"].output)
            finally:store._db.close()
