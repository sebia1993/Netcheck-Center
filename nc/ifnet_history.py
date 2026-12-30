"""Read-only Comware IFNET evidence and durable per-port review state.

The caller supplies an authenticated complete filtered command result. Neither
this module nor acknowledgement has any device-side or transport capability.
State goes into the existing encrypted per-device baseline transaction.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
from hashlib import sha256
import json
import re

from .parsers import LOG_LINE_RE, PROMPT_RE, clean

_EVENT = re.compile(r"\bIFNET/[0-9]/(PHY|LINK)_UPDOWN:\s*(.*?)\s*$")
_ECHO = re.compile(r"(?:<[^>]+>\s*)?(?:show|display) logbuffer reverse(?:\s*\|\s*inc(?:lude)? IFNET)?", re.I)
_META = re.compile(r"Log buffer:\s*(?:Enabled|Disabled)|(?:Max buffer size|Actual buffer size|Current messages):\s*\d+", re.I)
_BODY = {
    "PHY": re.compile(r"Physical state on the interface ([A-Za-z][\w./:-]{0,95}) changed to (up|down)\.?$", re.I),
    "LINK": re.compile(r"Line protocol state on the interface ([A-Za-z][\w./:-]{0,95}) changed to (up|down)\.?$", re.I),
}
_MONTHS = {name:i+1 for i,name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_DATE = re.compile(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?::(\d{1,6}))?\s+(\d{4})$")
_PORTS = (
    (r"^(?:xge|ten-gigabitethernet)(?=\d)","ten-gigabitethernet"),
    (r"^(?:ge|gigabitethernet)(?=\d)","gigabitethernet"),
    (r"^(?:eth|ethernet)(?=\d)","ethernet"),
    (r"^(?:bagg|bridge-aggregation)(?=\d)","bridge-aggregation"),
)

def normalize_port(value):
    port=value.strip().casefold()
    for pattern,canonical in _PORTS:
        port=re.sub(pattern,canonical,port)
    return port


def _stamp(value):
    match=_DATE.fullmatch(value or "")
    if not match:return None,None
    month,day,h,m,s,sub,year=match.groups()
    try:
        stamp=datetime(int(year),_MONTHS[month],int(day),int(h),int(m),int(s),
                       int((sub or "").ljust(6,"0") or "0"))
    except (ValueError,KeyError):return None,None
    # No local timezone conversion: these are device-clock ordering values.
    return stamp.isoformat(timespec="microseconds"),len(sub or "")


def parse_ifnet(text):
    """Exact known event codes. Keep malformed timestamp evidence, never infer time."""
    events={}
    gaps=False
    counters={}
    lines=clean(text)
    # A filtered command with no matching lines is a successful observation.
    # A nonempty response in an unfamiliar format is not evidence of zero events.
    recognized=not lines.strip()
    for line in lines.splitlines():
        raw=line.strip()
        if not raw or PROMPT_RE.fullmatch(raw) or _ECHO.fullmatch(raw) or _META.fullmatch(raw):
            continue
        marker=re.fullmatch(r"(Dropped|Overwritten) messages:\s*(\d+)",raw,re.I)
        if marker:counters[marker[1].casefold()]=int(marker[2]);continue
        msg=LOG_LINE_RE.match(raw)
        if msg and msg["mod"]=="IFNET":recognized=True
        match=_EVENT.search(raw)
        if not match:
            # An intact unrelated record is harmless. An unrecognised line
            # or truncated transition must not disappear behind valid rows.
            if not msg or (msg["mod"]=="IFNET" and msg["tag"] in ("PHY_UPDOWN", "LINK_UPDOWN")):
                gaps=True
            continue
        kind,body=match.groups()
        if msg and (msg["mod"]!="IFNET" or msg["tag"]!=kind+"_UPDOWN"):continue
        parsed=_BODY[kind].fullmatch(body)
        if not parsed:
            gaps=True
            continue
        name,direction=parsed.groups();port=normalize_port(name)
        ts=msg["ts"] if msg else ""
        order,precision=_stamp(ts)
        if order is None:gaps=True
        identity=[port,order,precision,kind,direction.upper(),None if order else raw]
        event_id=sha256(json.dumps(identity,ensure_ascii=True,separators=(",",":")).encode()).hexdigest()
        events.setdefault(event_id,dict(id=event_id,port=port,display_port=name,kind=kind,
            direction=direction.upper(),time=ts,order=order,precision=precision,raw=raw))
    return {"events":list(events.values()),"counters":counters,"uncertain":gaps,
            "readable":not gaps and (recognized or bool(counters))}


def _projection(port):
    seed=port["seed"]
    logical=seed if seed in ("UP","DOWN") else None
    source={}
    episodes=[]
    active=None
    conflict=False
    ordered=sorted((event for event in port["events"] if event["order"] is not None),
                   key=lambda e:(e["order"],e["id"]))
    groups={}
    for event in ordered:groups.setdefault(event["order"],[]).append(event)
    for group in groups.values():
        if any(e.get("uncertain") for e in group):
            logical=None;active=None;conflict=True
            continue
        directions={e["direction"] for e in group}
        for event in group:source[event["kind"]]=event["direction"]
        if len(directions)>1:
            conflict=True;logical=None;active=None
            continue
        direction=next(iter(directions))
        if direction=="DOWN":
            if logical=="UP":
                active=[e["id"] for e in group];episodes.append(active)
            elif logical=="DOWN" and active is not None:
                active.extend(e["id"] for e in group)
            logical="DOWN"
        else:
            # The same kind can recover alone when the other stream is not
            # observed. With observed disagreement, wait for evidence of UP.
            if all(v=="UP" for v in source.values()):
                logical="UP";active=None;conflict=False
    waiting={e["id"] for e in port["events"] if not e["acked"]}
    count=sum(bool(set(episode)&waiting) and set(episode)<=waiting for episode in episodes)
    last=max(ordered,key=lambda e:(e["order"],e["id"]),default=None)
    state=("확인 불가" if port["uncertain"] or any(e["order"] is None for e in port["events"])
           else "상태 상이" if conflict or len(set(source.values()))>1
           else logical or "확인 불가")
    return state,count,last


def advance(previous,text,*,observed,interface_states):
    """Apply one successful complete response without mutating previous state.

    Baseline suppresses existing logs. New events persist in exact order even
    if acknowledged. A no-overlap buffer or increased lost-message counter
    is marked uncertain instead of synthesizing a new recovery.
    """
    return advance_parsed(previous,parse_ifnet(text),observed=observed,interface_states=interface_states)


def advance_parsed(previous,parsed,*,observed,interface_states):
    """Reuse the same parse for review coverage and the historical baseline."""
    if not parsed["readable"] and not parsed["events"]:
        return previous
    first=previous is None or previous.get("last_success") is None
    state=deepcopy(previous) if previous is not None else {
        "ports":{},"last_success":None,"window_start":None,"last_ids":[],"counters":{}}
    incoming={e["id"] for e in parsed["events"]}
    old_ids=set(state["last_ids"])
    lost=bool(old_ids and not old_ids.intersection(incoming))
    lost|=any(k in state["counters"] and state["counters"][k]!=n
              for k,n in parsed["counters"].items())
    if lost and parsed["readable"]:
        for p in state["ports"].values():p["uncertain"]=True
    known={normalize_port(k):v for k,v in interface_states.items() if parsed["readable"] and v in ("UP","DOWN")}
    logged_ports={e["port"] for e in parsed["events"]}
    for key,value in known.items():
        # An interface may appear after the device's first collection. Its
        # snapshot establishes a baseline only when this response has no
        # event for that port; a simultaneous snapshot is not evidence of
        # the state *before* a newly received historical transition. Keep
        # existing port baselines and their event chronology unchanged.
        if first or key not in logged_ports:
            state["ports"].setdefault(key,{"seed":value,"events":[],"uncertain":False})
    # Build membership once per touched port rather than repeatedly
    # scanning the entire durable history for each overlapping log row.
    ids_by_port={}
    for event in parsed["events"]:
        target=event["port"]
        port=state["ports"].setdefault(target,{"seed":None,"events":[],"uncertain":False})
        if target not in ids_by_port:
            ids_by_port[target]={row["id"] for row in port["events"]}
        ids=ids_by_port[target]
        if event["id"] in ids:continue
        ids.add(event["id"])
        port["events"].append({**event,"acked":first,"collected":observed,
                               "uncertain":bool(lost or parsed["uncertain"])})
        if lost or event["order"] is None or parsed["uncertain"]:port["uncertain"]=True
    if not parsed["readable"]:
        # Keep partial evidence for deduplication and review. Only a complete
        # buffer can replace the previous observation window or loss counters.
        return state
    state["window_start"]=state["last_success"]
    state["last_success"]=observed;state["last_ids"]=sorted(incoming);state["counters"]=parsed["counters"]
    return state


def pending(state):
    if not state:return []
    result=[]
    for target,port in sorted(state["ports"].items()):
        events=[e for e in port["events"] if not e["acked"]]
        if not events:continue
        status,down,last=_projection(port)
        # Prior observed transitions remain counted after a gap. Only
        # new events without proven continuity are barred from transitions.
        events.sort(key=lambda e:(e["order"] or "",e["id"]))
        result.append(dict(target=target,display_port=events[-1]["display_port"],
            phy=sum(e["kind"]=="PHY" for e in events),link=sum(e["kind"]=="LINK" for e in events),
            count=len(events),down=down,state=status,last_time=last["time"] if last else "",
            event_ids=[e["id"] for e in events],events=events,last_success=state["last_success"],
            window_start=state["window_start"]))
    return result


def acknowledge(state,target,event_ids):
    """Ack only the exact observed ID set; later arrivals remain unacknowledged."""
    if not state or type(event_ids) is not list or not event_ids or len(event_ids)!=len(set(event_ids)):
        raise ValueError("exact IFNET review required")
    updated=deepcopy(state);port=updated["ports"].get(target)
    selected=set(event_ids)
    if not port or not selected<={r["id"] for r in port["events"] if not r["acked"]}:
        raise ValueError("IFNET review changed")
    for event in port["events"]:
        if event["id"] in selected:event["acked"]=True
    return updated
