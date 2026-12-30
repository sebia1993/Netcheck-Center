"""Persistent model inventory, independent of command execution authority.

A manual entry is not an observation. Persisted observations are display-only
until a current trusted session re-verifies the same physical registration.
"""
from dataclasses import dataclass
import re
import uuid
from .model_command_policy import ModelKey, VerifiedModel

_ROLE_OS={"WLC":{"aos8"},"MM":{"aos8"},"BB":{"comware","aos-s"}}
_MAX_MODELS=512
_MAX_LINKS=2048

def _label(value):
    if type(value) is not str:
        raise ValueError("모델 정보가 필요합니다.")
    value=" ".join(value.strip().upper().split())
    if not 1<=len(value)<=80 or not value.isprintable() or any(c in value for c in "\\<>;"):
        raise ValueError("모델명 또는 제조사를 확인하세요.")
    return value

def identity(manufacturer,model,role,platform):
    if type(role) is not str or type(platform) is not str:
        raise ValueError("장비 구분과 OS 계열을 확인하세요.")
    role,platform=role.strip().upper(),platform.strip().lower()
    if platform not in _ROLE_OS.get(role,()):
        raise ValueError("장비 구분과 OS 계열이 일치하지 않습니다.")
    return (_label(manufacturer),_label(model),role,platform)

def observed_identity(proof):
    if type(proof) is not VerifiedModel or type(proof.key) is not ModelKey:
        raise ValueError("모델 확인 근거가 없습니다.")
    role,platform,model=proof.key.role,proof.key.platform,proof.key.model
    return identity("HPE" if platform=="comware" else "ARUBA",model,role,platform)

def _clean_id(id_,reg):
    return (type(id_) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,40}",id_) is not None
            and type(reg) is str and re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{64}",reg) is not None)

def _draft_fields(title,command,mode):
    from .commands import check_console_command
    if (type(title) is not str or not 1<=len(title.strip())<=80 or not title.isprintable()
            or type(command) is not str or not 1<=len(command)<=160 or not command.isascii()
            or not command.isprintable() or any(c in command for c in "|\\")
            or check_console_command(command) is not None or mode not in ("required","once","unused")):
        raise ValueError("초안 이름·한 줄 조회 명령·실행 분류를 확인하세요.")
    return " ".join(title.split())," ".join(command.split()),mode


def _draft_public(row):
    key,id_,title,command,mode,revision=row
    return dict(id=id_,title=title,command=command,mode=mode,revision=revision,applied=False)


@dataclass(frozen=True)
class ModelRegistry:
    # models: (key, origin); links: (device ID, registration, key, origin, firmware, conflict candidate)
    models:tuple=()
    links:tuple=()
    drafts:tuple=()
    modes:tuple=()

    def record(self):
        return {"version":3,
                "modes":[{"key":list(key),"item":item,"mode":mode} for key,item,mode in self.modes],
                "drafts":[{"key":list(row[0]),**{k:v for k,v in _draft_public(row).items() if k!="applied"}} for row in self.drafts],
                "models":[{"key":list(key),"origin":origin} for key,origin in self.models],
                "links":[{"id":id_,"registration":reg,"key":list(key),"origin":origin,
                          "firmware":firmware,"conflict":list(conflict) if conflict else None}
                         for id_,reg,key,origin,firmware,conflict in self.links]}

    def backup_record(self):
        # A new-folder restore retains inert models/drafts, never prior
        # registration proof, session credentials, or command approval.
        return ModelRegistry(self.models,(),self.drafts,self.modes).record()

    @classmethod
    def load(cls,raw):
        try:
            if (type(raw) is not dict or type(raw.get("version")) is not int
                or raw["version"] not in (1,2,3)
                or set(raw)!=({"version","models","links"} | ({"drafts"} if raw["version"]>=2 else set()) | ({"modes"} if raw["version"]==3 else set()))
                or type(raw["models"]) is not list or type(raw["links"]) is not list
                or len(raw["models"])>_MAX_MODELS or len(raw["links"])>_MAX_LINKS):return cls()
            models,links={},{}
            for row in raw["models"]:
                if type(row) is not dict or set(row)!={"key","origin"} or type(row["key"]) is not list or len(row["key"])!=4:
                    return cls()
                key=identity(*row["key"])
                if list(key)!=row["key"] or key in models or row["origin"] not in ("manual","automatic","both"):
                    return cls()
                models[key]=row["origin"]
            for row in raw["links"]:
                if type(row) is not dict or set(row)!={"id","registration","key","origin","firmware","conflict"}:return cls()
                id_,reg,key,origin,fw,conflict=(row[k] for k in ("id","registration","key","origin","firmware","conflict"))
                if (not _clean_id(id_,reg) or id_ in links or type(key) is not list or tuple(key) not in models
                        or origin not in ("manual","automatic") or type(fw) is not str
                        or (fw and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+() _-]{0,79}",fw))):return cls()
                if conflict is not None:
                    if type(conflict) is not list or len(conflict)!=4 or tuple(conflict)!=identity(*conflict):return cls()
                links[id_]=(id_,reg,tuple(key),origin,fw,tuple(conflict) if conflict else None)
            registry=cls(tuple(sorted(models.items())),tuple(sorted(links.values())))
            # A malformed draft list cannot create authority or erase a valid
            # model/device catalog. Preserve only the independently valid catalog.
            if raw["version"]>=2:
                try:
                    drafts=raw["drafts"]
                    if type(drafts) is not list or len(drafts)>2048:raise ValueError("draft capacity")
                    seen=set()
                    for row in drafts:
                        if (type(row) is not dict or set(row)!={"key","id","title","command","mode","revision"}
                                or type(row["key"]) is not list or tuple(row["key"]) not in models
                                or type(row["id"]) is not str or not re.fullmatch(r"[a-f0-9]{32}",row["id"])
                                or row["id"] in seen or type(row["revision"]) is not int or not 1<=row["revision"]<2**31):
                            raise ValueError("draft record")
                        validated=_draft_fields(row["title"],row["command"],row["mode"])
                        if validated!=(row["title"],row["command"],row["mode"]):raise ValueError("draft normalization")
                        registry,_=registry._draft_write(tuple(row["key"]),row["id"],*validated,row["revision"])
                        seen.add(row["id"])
                except (TypeError,ValueError,KeyError):
                    registry=cls(registry.models,registry.links)
            if raw["version"]==3:
                try:
                    from .model_execution_modes import validate_entry
                    entries=raw["modes"]
                    if type(entries) is not list or len(entries)>8192:raise ValueError("mode capacity")
                    for row in entries:
                        if type(row) is not dict or set(row)!={"key","item","mode"} or type(row["key"]) is not list:
                            raise ValueError("mode item")
                        key,item,mode=validate_entry(tuple(row["key"]),row["item"],row["mode"])
                        if any((key,item)==r[:2] for r in registry.modes):raise ValueError("duplicate mode")
                        registry=registry.save_mode(key,item,mode)
                except (TypeError,ValueError,KeyError):
                    registry=cls(registry.models,registry.links,registry.drafts)
            return registry
        except (ValueError,TypeError,KeyError):
            return cls()

    def register(self,key,*,device=None):
        models=dict(self.models);links={row[0]:row for row in self.links}
        if key not in models and len(models)>=_MAX_MODELS:raise ValueError("저장 모델 수 제한입니다.")
        models[key]="both" if models.get(key) in ("automatic","both") else "manual"
        if device:
            id_,reg=device
            if not _clean_id(id_,reg):raise ValueError("장비 등록을 다시 확인하세요.")
            old=links.get(id_)
            if old and old[1]==reg:
                if old[2]!=key or old[5]:raise ValueError("기존 모델 연결 또는 관측값과 다릅니다. 먼저 확인하세요.")
            elif len(links)>=_MAX_LINKS and id_ not in links:raise ValueError("연결 장비 수 제한입니다.")
            else:links[id_]=(id_,reg,key,"manual","",None)
        return ModelRegistry(tuple(sorted(models.items())),tuple(sorted(links.values())),self.drafts,self.modes)

    def observe(self,proof):
        key=observed_identity(proof)
        if not _clean_id(proof.device_id,proof.registration) or type(proof.firmware) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+() _-]{0,79}",proof.firmware):
            return self,False
        models=dict(self.models);links={r[0]:r for r in self.links}
        if proof.device_id not in links and len(links)>=_MAX_LINKS:return self,False
        old=links.get(proof.device_id)
        if old and old[1]==proof.registration and (old[2]!=key or old[5] is not None):
            links[proof.device_id]=(*old[:5],key)
            return ModelRegistry(self.models,tuple(sorted(links.values())),self.drafts,self.modes),False
        if key not in models and len(models)>=_MAX_MODELS:return self,False
        models[key]="both" if models.get(key) in ("manual","both") else "automatic"
        links[proof.device_id]=(proof.device_id,proof.registration,key,"automatic",proof.firmware,None)
        return ModelRegistry(tuple(sorted(models.items())),tuple(sorted(links.values())),self.drafts,self.modes),True

    def conflict(self,proof):
        key=observed_identity(proof)
        return next((r for r in self.links if r[0]==proof.device_id and r[1]==proof.registration and r[5]==key),None)

    def confirm_conflict(self,proof):
        record=self.conflict(proof)
        if record is None:raise ValueError("현재 관측 충돌 근거를 다시 확인하세요.")
        # Retain model inventory and history, change exactly this link.
        links=tuple(r for r in self.links if r!=record)
        updated,valid=ModelRegistry(self.models,links,self.drafts,self.modes).observe(proof)
        if not valid:raise ValueError("모델 확인 저장 실패")
        return updated

    def compatible(self,proof):
        key=observed_identity(proof)
        record=next((r for r in self.links if r[0]==proof.device_id and r[1]==proof.registration),None)
        return record is None or (record[2]==key and record[5] is None)

    def current_links(self,registrations):
        return ModelRegistry(self.models,tuple(r for r in self.links if registrations.get(r[0])==r[1]),self.drafts,self.modes)

    def _draft_write(self,key,id_,title,command,mode,revision):
        if key not in dict(self.models):raise ValueError("먼저 모델을 등록하세요.")
        remaining=tuple(r for r in self.drafts if r[1]!=id_)
        if len(remaining)>=2048 or sum(r[0]==key for r in remaining)>=100:
            raise ValueError("모델 초안 수 제한입니다.")
        if any(r[0]==key and (r[2].casefold()==title.casefold() or r[3].casefold()==command.casefold()) for r in remaining):
            raise ValueError("같은 모델에 중복 이름 또는 명령이 있습니다.")
        row=(key,id_,title,command,mode,revision)
        return ModelRegistry(self.models,self.links,tuple(sorted((*remaining,row))),self.modes),_draft_public(row)

    def save_draft(self,key,id_,revision,title,command,mode):
        title,command,mode=_draft_fields(title,command,mode)
        if id_ is None:
            if revision is not None:raise ValueError("새 초안에 기존 수정 번호를 지정할 수 없습니다.")
            return self._draft_write(key,uuid.uuid4().hex,title,command,mode,1)
        row=next((r for r in self.drafts if r[0]==key and r[1]==id_),None)
        if row is None or type(revision) is not int or row[-1]!=revision or revision>=2**31-1:
            raise ValueError("초안이 변경되었거나 존재하지 않습니다.")
        return self._draft_write(key,id_,title,command,mode,revision+1)

    def delete_draft(self,key,id_,revision):
        row=next((r for r in self.drafts if r[0]==key and r[1]==id_),None)
        if row is None or type(revision) is not int or row[-1]!=revision:
            raise ValueError("초안이 변경되었거나 존재하지 않습니다.")
        return ModelRegistry(self.models,self.links,tuple(r for r in self.drafts if r!=row),self.modes)

    def save_mode(self,key,item,mode):
        from .model_execution_modes import validate_entry
        row=validate_entry(key,item,mode)
        if key not in dict(self.models):raise ValueError("먼저 모델을 등록하세요.")
        remaining=tuple(r for r in self.modes if r[:2]!=row[:2])
        if len(remaining)>=8192:raise ValueError("실행 분류 수 제한입니다.")
        return ModelRegistry(self.models,self.links,self.drafts,tuple(sorted((*remaining,row))))

    def execution_modes(self,proof):
        if not self.compatible(proof):return ()
        key=observed_identity(proof)
        return tuple((item,mode) for model,item,mode in self.modes if model==key)

    def public(self,devices,registrations,proofs):
        names={d["id"]:d.get("name") or d["id"] for d in devices}
        models={key:dict(manufacturer=key[0],model=key[1],role=key[2],platform=key[3],
                         origin=origin,devices=[],drafts=[_draft_public(r) for r in self.drafts if r[0]==key]) for key,origin in self.models}
        from .model_execution_modes import items_for
        for key,model in models.items():
            explicit={(k,item):mode for k,item,mode in self.modes}
            model["execution_items"]=[dict(id=spec.id,label=spec.label,mode=explicit.get((key,spec.id),"required"))
                                      for spec in items_for(key)]
        linked=set()
        for id_,reg,key,origin,fw,conflict in self.links:
            if registrations.get(id_)!=reg or id_ not in names:continue
            linked.add(id_);p=proofs.get(id_)
            verified=(type(p) is VerifiedModel and p.registration==reg and observed_identity(p)==key and p.firmware==fw)
            state="conflict" if conflict else "verified" if verified else "manual" if origin=="manual" else "pending"
            models[key]["devices"].append(dict(id=id_,name=names[id_],firmware=fw or None,state=state))
        return {"models":list(models.values()),"unknown":[dict(id=d["id"],name=names[d["id"]],role=d["role"],platform=d.get("platform") or "aos8")
                    for d in devices if d["id"] not in linked]}
