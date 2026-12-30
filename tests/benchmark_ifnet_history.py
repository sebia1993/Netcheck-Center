"""Exact deterministic retained-history benchmark; local synthetic only."""
import argparse,datetime,hashlib,json,math,statistics,time,tracemalloc
from nc.ifnet_history import parse_ifnet,advance,pending,acknowledge

def line(i,ports):
    stamp=datetime.datetime(2025,1,1)+datetime.timedelta(seconds=i)
    port=f"Ten-GigabitEthernet1/0/{i%ports+1}"
    direction="down" if (i//ports)%2==0 else "up"
    return f"%{stamp:%b %d %H:%M:%S} 2025 BB-LAB IFNET/3/PHY_UPDOWN: Physical state on the interface {port} changed to {direction}."

def fixture(n,ports):
    events=parse_ifnet("\n".join(line(i,ports) for i in range(n)))["events"]
    assert len(events)==n
    state={"ports":{},"last_success":n,"window_start":n-1,"last_ids":sorted(e["id"] for e in events[-1000:]),"counters":{}}
    # Construct exactly the persistent event representation outside measurements;
    # avoid exhausting the benchmark on the baseline's initial quadratic append.
    for e in events:
        p=state["ports"].setdefault(e["port"],{"seed":"UP","events":[],"uncertain":False})
        p["events"].append({**e,"acked":False,"collected":n,"uncertain":False})
    response="\n".join(line(i,ports) for i in range(max(0,n-1000),n+10))
    return state,response

def trial(state,response,n):
    start=time.perf_counter()
    updated=advance(state,response,observed=n+1,interface_states={})
    after_advance=time.perf_counter()
    views=pending(updated);after_pending=time.perf_counter()
    ids=views[0]["event_ids"][:500]
    acknowledged=acknowledge(updated,views[0]["target"],ids);after_ack=time.perf_counter()
    return (updated,views,acknowledged,ids),[after_advance-start,after_pending-after_advance,after_ack-after_pending]

def summarize(result):
    updated,views,acknowledged,ids=result
    post=pending(acknowledged)
    evidence={"counts":{r["target"]:r["down"] for r in views},
              "events":{r["target"]:r["event_ids"] for r in views},
              "ack_ids":ids,"remaining":{r["target"]:r["event_ids"] for r in post},
              "remaining_down":{r["target"]:r["down"] for r in post}}
    def digest(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return {"events":sum(len(r["events"]) for r in views),"ports":len(views),
            "down":sum(evidence["counts"].values()),"acked":len(ids),
            "remaining_events":sum(len(r["events"]) for r in post),"remaining_down":sum(evidence["remaining_down"].values()),
            "evidence_sha256":digest(evidence),"full_state_sha256":digest(updated),
            "ack_state_sha256":digest(acknowledged)}

def main():
    parser=argparse.ArgumentParser();parser.add_argument("--samples",type=int,default=5)
    args=parser.parse_args()
    for n in (1000,10000,100000):
        for kind,ports in (("concentrated",1),("distributed",1000)):
            state,response=fixture(n,ports)
            timings=[];evidence=None
            for _ in range(args.samples):
                result,times=trial(state,response,n);timings.append(times)
                if evidence is None:evidence=summarize(result)
                del result
            tracemalloc.start()
            result,_=trial(state,response,n)
            _,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
            assert summarize(result)==evidence
            del result
            stages={}
            for i,name in enumerate(("advance","pending","ack")):
                values=sorted(row[i] for row in timings)
                stages[name]={"median_s":statistics.median(values),"p95_s":values[math.ceil(.95*len(values))-1],"samples_s":values}
            print(json.dumps({"n":n,"distribution":kind,"incoming":min(n,1000)+10,"samples":args.samples,
                "peak_traced_bytes":peak,"timings":stages,**evidence},sort_keys=True),flush=True)

if __name__=="__main__":main()
