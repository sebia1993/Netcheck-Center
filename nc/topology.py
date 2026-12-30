"""Display-only topology, keyed by stable configuration identities."""
import math
import re

AREAS = (("seocho","서초"),("dev","개발망"),("backbone","서울·태평 백본"),("unclassified","미분류"))
GROUPS = (("bb","seocho","백본"),("mm","seocho","MM"),("in","seocho","WLC IN"),
          ("out","seocho","WLC OUT"),("dev-bb","dev","백본"),("dev-in","dev","WLC 개발 IN"),
          ("dev-out","dev","WLC 개발 OUT"),("seoul-bb","backbone","서울 백본"),
          ("taepyeong-bb","backbone","태평 백본"))
_ID = re.compile(r"[a-zA-Z0-9_-]{1,60}\Z")

def default_group(d):
    site,role,cluster=d.get("site",""),d.get("role"),d.get("cluster","").upper()
    if "개발" in site or "개발" in cluster:
        return {"BB":"dev-bb","WLC":"dev-out" if "OUT" in cluster else "dev-in"}.get(role)
    if role=="BB":
        return "seoul-bb" if "서울" in site else "taepyeong-bb" if "태평" in site else "bb"
    return "mm" if role=="MM" else ("out" if "OUT" in cluster else "in") if role=="WLC" else None

def normalize(raw, devices):
    if raw is None:
        raw={"version":1,"areas":[dict(id=i,name=n,hidden=False) for i,n in AREAS],
             "groups":[dict(id=i,area=a,name=n,hidden=False) for i,a,n in GROUPS],
             "membership":{},"positions":{}}
    if type(raw) is not dict or set(raw)!={"version","areas","groups","membership","positions"} or type(raw["version"]) is not int or raw["version"]!=1:
        raise ValueError("구성도 형식을 확인하세요.")
    def rows(key,groups=False):
        values=raw[key]; seen=set(); names=set(); result=[]
        if type(values) is not list or len(values)>(512 if groups else 64):
            raise ValueError("구성도 목록을 확인하세요.")
        for r in values:
            if type(r) is not dict or set(r)!={"id","name","hidden"}|({"area"} if groups else set()):
                raise ValueError("구성도 항목을 확인하세요.")
            i,n,h=r["id"],r["name"],r["hidden"]
            a=r.get("area")
            if (type(i) is not str or not _ID.fullmatch(i) or i in seen or type(n) is not str
                    or not 1<=len(n.strip())<=32 or any(ord(c)<32 for c in n) or type(h) is not bool
                    or groups and (type(a) is not str or a not in area_ids or a=="unclassified")):
                raise ValueError("구성도 이름·소속을 확인하세요.")
            n=n.strip(); name=(a,n.casefold())
            if name in names: raise ValueError("같은 단계에 중복 이름이 있습니다.")
            seen.add(i); names.add(name); result.append({**r,"name":n})
        return result
    areas=rows("areas"); area_ids={r["id"] for r in areas}
    if "unclassified" not in area_ids or not any(not a["hidden"] and a["id"]!="unclassified" for a in areas):
        raise ValueError("표시 영역을 하나 이상 남겨 주세요.")
    groups=rows("groups",True); group_map={g["id"]:g["area"] for g in groups}
    if type(raw["membership"]) is not dict or type(raw["positions"]) is not dict:
        raise ValueError("구성도 소속과 위치를 확인하세요.")
    members={}
    for d in devices:
        i=d["id"]; chosen=raw["membership"].get(i,default_group(d))
        if chosen is not None and type(chosen) is not str:
            raise ValueError("장비 소속을 확인하세요.")
        members[i]=chosen if chosen in group_map else None
    positions={}
    for area, entries in raw["positions"].items():
        if area not in area_ids: continue
        if type(entries) is not dict or len(entries)>5000: raise ValueError("위치 목록을 확인하세요.")
        pos={}
        for i,xy in entries.items():
            if i not in members or (group_map.get(members[i]) or "unclassified")!=area: continue
            if type(xy) is not list or len(xy)!=2 or any(type(c) not in (int,float) or not 0<=c<=1 or not math.isfinite(c) for c in xy):
                raise ValueError("장비 위치가 영역 밖입니다.")
            pos[i]=xy[:]
        if pos: positions[area]=pos
    return dict(version=1,areas=areas,groups=groups,membership=members,positions=positions)
