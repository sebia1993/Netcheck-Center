"""Portable settings are data, not local registration or execution authority."""
from __future__ import annotations
import copy
import ipaddress
import json
import math
import os
import hashlib
import tempfile
import re

from .config import ConfigError
from .model_registry import identity, _draft_fields
from .model_command_policy import ModelKey, checked_model_command

FORMAT = 'netcheck-config'
VERSION = 1
MAX_BYTES = 2 * 1024 * 1024
DEVICE_REQUIRED = {'id','name','role','host','port','protocol','device_type','enabled','cluster_primary','cluster','slot','skip','group','site','platform'}
DEVICE_OPTIONAL = {'model_label','detected_model_label','detected_hostname'}
_ID = re.compile(r'[A-Za-z0-9_-]{1,40}\Z')
_SECRET = re.compile(r'(?i)(?:\b(?:password|passwd|username|enable\s+secret|api[_ -]?key|access[_ -]?token|token|private[_ -]?key|credential|authorization|secret|계정|비밀번호|사용자명)\s*[:=]\s*\S|-----BEGIN [A-Z ]*PRIVATE KEY-----|://[^\s/@:]+:[^\s/@]+@)')


def reject_known_account_values(raw, account):
    """Compare only allowlisted output text with known current account values.

    Nothing is logged, persisted, or returned; avoid substring matches for
    ordinary short account names, but fail closed on password/secret literals.
    """
    if account is None:return
    user=getattr(account,'username','');password=getattr(account,'password','');secret=getattr(account,'secret','')
    def visit(value):
        if isinstance(value,dict):
            for v in value.values():visit(v)
        elif isinstance(value,list):
            for v in value:visit(v)
        elif isinstance(value,str):
            def literal(text,*,ignore_case=False):
                if not text:return False
                if not ignore_case and len(text)>=4:return text in value
                return bool(re.search(r'(?<![\w-])'+re.escape(text)+r'(?![\w-])',value,re.I if ignore_case else 0))
            if literal(password) or literal(secret) or literal(user,ignore_case=True):invalid('자유 텍스트 인증값')
    visit(raw)


def invalid(where):
    # Never interpolate imported keys or values, which may contain secrets.
    raise ConfigError('공유 설정 형식 또는 참조를 확인하세요: '+where)


def fields(row, required, optional=(), *, where):
    if type(row) is not dict or not required <= set(row) <= required | set(optional):invalid(where)


def string(v, limit, where, *, empty=False):
    if type(v) is not str or len(v)>limit or (not empty and not v) or (v and not v.isprintable()) or _SECRET.search(v):invalid(where)
    return v


def identifier(v, where):
    if type(v) is not str or not _ID.fullmatch(v):invalid(where)
    return v


def _endpoint(row):
    host=row['host']
    if not host:return None
    try:return str(ipaddress.ip_address(host))
    except ValueError:return host.casefold().rstrip('.')


def _device(row):
    fields(row, DEVICE_REQUIRED, DEVICE_OPTIONAL, where='장비')
    identifier(row['id'],'장비 ID')
    for k in set(row)-{'id','port','enabled','cluster_primary','skip'}:
        string(row[k],253 if k=='host' else 80,'장비 '+k,empty=k!='name')
    if row['role'] not in ('BB','MM','WLC') or row['protocol'] not in ('ssh','telnet'):invalid('장비 역할/프로토콜')
    if type(row['port']) is not int or not 1<=row['port']<=65535:invalid('장비 포트')
    if any(type(row[k]) is not bool for k in ('enabled','cluster_primary')):invalid('장비 상태')
    if not row['host'] and row['enabled']:invalid('빈 주소 장비')
    if row['host']:
        try:ipaddress.ip_address(row['host'])
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9.-]{1,253}',row['host']):invalid('장비 주소')
    if type(row['skip']) is not list or len(row['skip'])>50 or len(set(row['skip']))!=len(row['skip']):invalid('장비 점검 제외')
    for value in row['skip']:string(value,80,'장비 점검 제외')
    from .config import normalize_device
    try:
        canonical=normalize_device(row,0)
        if any(canonical.get(k)!=v for k,v in row.items()):invalid('장비 설정 정규형')
    except (ValueError,TypeError,KeyError):invalid('장비 설정')
    return copy.deepcopy(row)


def _topology(raw, ids):
    fields(raw,{'version','areas','groups','membership','positions'}, where='구성도')
    if type(raw['version']) is not int or raw['version']!=1:invalid('구성도 버전')
    if any(type(raw[k]) is not list or len(raw[k])>2048 for k in ('areas','groups')):invalid('구성도 목록')
    areas={}; groups={}
    for row in raw['areas']:
        fields(row,{'id','name','hidden'},where='영역');i=string(row['id'],60,'영역 ID');
        if not re.fullmatch(r'[A-Za-z0-9_-]+',i):invalid('영역 ID')
        if i in areas or type(row['hidden']) is not bool:invalid('영역')
        string(row['name'],80,'영역 이름');areas[i]=row
    for row in raw['groups']:
        fields(row,{'id','area','name','hidden'},where='그룹');i=string(row['id'],60,'그룹 ID');
        if not re.fullmatch(r'[A-Za-z0-9_-]+',i):invalid('그룹 ID')
        if i in groups or row['area'] not in areas or type(row['hidden']) is not bool:invalid('그룹 참조')
        string(row['name'],80,'그룹 이름');groups[i]=row
    if type(raw['membership']) is not dict or not set(raw['membership'])<=ids:invalid('장비 소속')
    for g in raw['membership'].values():
        if g is not None and (type(g) is not str or g not in groups):invalid('장비 소속 참조')
    if type(raw['positions']) is not dict or not set(raw['positions'])<=set(areas):invalid('좌표 영역')
    for area,rows in raw['positions'].items():
        if type(rows) is not dict or not set(rows)<=ids:invalid('좌표 장비')
        for d,xy in rows.items():
            group=raw['membership'].get(d)
            if (groups.get(group,{}).get('area') or 'unclassified')!=area:invalid('좌표 소속 영역')
            if type(xy) is not list or len(xy)!=2 or any(type(x) not in (int,float) or not math.isfinite(x) or not 0<=x<=1 for x in xy):invalid('상대 좌표')
    return copy.deepcopy(raw)


def _model(row):
    fields(row,{'key','commands'},where='모델')
    if type(row['key']) is not list or len(row['key'])!=4:invalid('모델 ID')
    for v in row['key']:string(v,80,'모델 이름')
    try:key=identity(*row['key'])
    except ValueError:invalid('모델 ID')
    if list(key)!=row['key'] or type(row['commands']) is not list or len(row['commands'])>2048:invalid('모델 명령')
    seen=set();orders=set()
    for item in row['commands']:
        fields(item,{'id','title','command','mode','order','kind'},{'criteria'},where='명령')
        string(item['id'],160,'명령 ID');string(item['title'],80,'명령 제목');string(item['command'],160,'명령')
        if item['id'] in seen or type(item['order']) is not int or not 0<=item['order']<2048 or item['mode'] not in ('required','once','unused') or item['kind'] not in ('draft','override','mode'):invalid('명령 설정')
        if item['order'] in orders:invalid('명령 순서 중복')
        orders.add(item['order']);seen.add(item['id'])
        if item['kind']=='draft' and not re.fullmatch(r'[a-f0-9]{32}',item['id']):invalid('초안 ID')
        if 'criteria' in item:
            from .model_command_metrics import parse_criteria
            if item['kind']=='mode':invalid('판정 기준 대상')
            try:
                criteria=parse_criteria(item['criteria']).as_dict()
                if criteria!=item['criteria']:invalid('판정 기준 정규형')
                for k,v in criteria.items():string(v,80,'판정 기준 '+k)
            except (ValueError,TypeError):invalid('판정 기준')
        try:
            if item['kind']=='draft':_draft_fields(item['title'],item['command'],item['mode'])
            elif item['kind']=='mode':
                from .model_execution_modes import validate_entry,items_for
                validate_entry(key,item['id'],item['mode'])
                if item['command'] not in next(spec.commands for spec in items_for(key) if spec.id==item['id']):invalid('기본 명령 분류')
            else:checked_model_command(ModelKey(key[2],key[3],key[1]),item['id'],item['command'])
        except ValueError:invalid('조회 명령')
    return copy.deepcopy(row)


def validate_payload(raw):
    fields(raw,{'format','version','sections'},where='파일')
    if raw['format']!=FORMAT or type(raw['version']) is not int or raw['version']!=VERSION:invalid('파일 버전')
    sections=raw['sections'];fields(sections,set(),{'devices','models','topology'},where='항목')
    if not sections or ('topology' in sections and 'devices' not in sections):invalid('항목 범위')
    out={};ids=set();hosts=set()
    if 'devices' in sections:
        rows=sections['devices']
        if type(rows) is not list or len(rows)>2048:invalid('장비 수')
        out['devices']=[]
        for row in rows:
            row=_device(row);endpoint=_endpoint(row)
            if row['id'] in ids or (endpoint and endpoint in hosts):invalid('장비 ID 또는 IP 중복')
            ids.add(row['id']);hosts.add(endpoint);out['devices'].append(row)
    if 'models' in sections:
        rows=sections['models'];seen=set()
        if type(rows) is not list or len(rows)>512:invalid('모델 수')
        out['models']=[]
        for row in rows:
            row=_model(row);key=tuple(row['key'])
            if key in seen:invalid('모델 중복')
            seen.add(key);out['models'].append(row)
    if 'topology' in sections:
        from .topology import normalize
        raw_topology=_topology(sections['topology'],ids)
        try:
            normalized=normalize(raw_topology,out['devices'])
            if normalized!=raw_topology:invalid('구성도 참조 또는 이름')
        except ValueError:invalid('구성도')
        out['topology']=raw_topology
    return {'format':FORMAT,'version':VERSION,'sections':out}


def decode(text):
    if type(text) is not str or len(text.encode('utf-8'))>MAX_BYTES:invalid('파일 크기')
    def unique(items):
        result={}
        for k,v in items:
            if k in result:invalid('중복 필드')
            result[k]=v
        return result
    try:return validate_payload(json.loads(text,object_pairs_hook=unique,parse_constant=lambda _:invalid('숫자')))
    except (ValueError,TypeError,KeyError,RecursionError,OverflowError):invalid('파일')


def export_payload(cfg, models, *, devices=True, commands=True, topology=True, model_keys=None):
    if topology and not devices:invalid('구성도는 장비 포함 필요')
    sections={}
    if devices:
        sections['devices']=[{k:copy.deepcopy(v) for k,v in row.items() if k in DEVICE_REQUIRED|DEVICE_OPTIONAL} for row in cfg['devices']]
        for row in sections['devices']:
            pending=cfg.get('portable_pending_devices',{}).get(row['id'])
            if pending and row['host']:
                row['enabled']=pending['enabled']
                row.update({k:v for k,v in pending.get('desired',{}).items() if k in DEVICE_OPTIONAL|{'platform','device_type'}})
    if commands:
        if model_keys is not None and not set(model_keys)<={tuple(row['key']) for row in models}:invalid('내보내기 모델 변경')
        sections['models']=[]
        for row in models:
            if model_keys is not None and tuple(row['key']) not in model_keys:continue
            commands=[]
            for c in row['commands']:
                command={k:copy.deepcopy(v) for k,v in c.items() if k in {'id','title','command','mode','order','kind'}}
                if c.get('criteria') is not None:
                    command['criteria']={k:copy.deepcopy(v) for k,v in c['criteria'].items() if k in {'label','unit','direction','warning','critical'}}
                commands.append(command)
            sections['models'].append({'key':list(row['key']),'commands':commands})
    if topology:
        raw=cfg.get('topology',{'version':1,'areas':[],'groups':[],'membership':{},'positions':{}})
        sections['topology']={'version':raw['version'],'areas':[{k:r[k] for k in ('id','name','hidden')} for r in raw['areas']],
            'groups':[{k:r[k] for k in ('id','area','name','hidden')} for r in raw['groups']],
            'membership':copy.deepcopy(raw['membership']),'positions':copy.deepcopy(raw['positions'])}
    return validate_payload({'format':FORMAT,'version':VERSION,'sections':sections})


def preview(local, incoming):
    """No mutation; compare per stable identity, reject cross-ID IP collisions."""
    local=validate_payload(local)['sections'];incoming=validate_payload(incoming)['sections'];diff=[]
    if 'devices' in incoming:
        lrows={r['id']:r for r in local.get('devices',[])}
        addresses={_endpoint(r):r['id'] for r in lrows.values() if _endpoint(r)}
        for r in incoming['devices']:
            if _endpoint(r) in addresses and addresses[_endpoint(r)]!=r['id']:invalid('다른 장비의 동일 IP')
    for part,key in (('devices',lambda r:r['id']),('models',lambda r:tuple(r['key']))):
        if part not in incoming:continue
        old={key(r):r for r in local.get(part,[])};new={key(r):r for r in incoming[part]}
        for id in sorted(old.keys()|new.keys()):
            before,after=old.get(id),new.get(id)
            if part=='models':
                # A model is a container; command choices must not discard
                # unrelated local commands or overwrite all rules at once.
                status='new' if before is None else 'local_only' if after is None else 'same'
                diff.append({'section':part,'id':list(id),'status':status,'default':'file' if status=='new' else 'local','local':{'key':list(id)} if before else None,'file':{'key':list(id)} if after else None})
                old_cmd={r['id']:r for r in (before or {}).get('commands',[])};new_cmd={r['id']:r for r in (after or {}).get('commands',[])}
                for item in sorted(old_cmd.keys()|new_cmd.keys()):
                    l,r=old_cmd.get(item),new_cmd.get(item);flag='new' if l is None else 'local_only' if r is None else 'same' if l==r else 'changed'
                    diff.append({'section':'commands','id':[*id,item],'status':flag,'default':'file' if flag=='new' else 'local','local':l,'file':r})
            else:
                status='new' if before is None else 'local_only' if after is None else 'same' if before==after else 'changed'
                diff.append({'section':part,'id':id,'status':status,'default':'file' if status=='new' else 'local','local':before,'file':after})
    if 'topology' in incoming:
        before=local.get('topology');after=incoming['topology'];diff.append({'section':'topology','id':'layout','status':'new' if before is None else 'same' if before==after else 'changed','default':'file' if before is None else 'local','local':before,'file':after})
    return diff


def consume_pending_model_command(cfg, key, item, command, mode, criteria=None):
    """Called only after the existing local, exact model review commits.

    No remote/import proof is accepted here. A differing proposal stays visible.
    The caller commits the returned config with the independently approved state.
    """
    key=tuple(key);candidate=copy.deepcopy(cfg);pending=[]
    for row in candidate.get('portable_pending_models',[]):
        if tuple(row['key'])!=key:pending.append(row);continue
        remaining=[r for r in row['commands'] if not (r['id']==item and r['command']==command and r['mode']==mode and r.get('criteria')==criteria)]
        if remaining:pending.append({'key':list(key),'commands':remaining})
    if 'portable_pending_models' in candidate:candidate['portable_pending_models']=pending
    return candidate


def consume_pending_device(cfg, device, *, verified_target, verified_driver, account_verified):
    """Only call after actual owner-selected local target/auth/driver proof.

    Binding must equal the originally imported intent and current device. No
    caller-supplied file can call this through the portable endpoint.
    Return a new config, leaving a reviewed device paused for explicit resume.
    """
    candidate=copy.deepcopy(cfg);id=device.get('id')
    pending=candidate.get('portable_pending_devices',{}).get(id)
    target=tuple(device.get(k) for k in ('host','port','protocol','role'))
    if (not pending or account_verified is not True or tuple(verified_target)!=target
            or tuple(pending.get('target',()))!=target):return candidate
    desired=pending.get('desired',{});driver=(desired.get('platform'),desired.get('device_type'))
    # An empty imported driver is an explicit default, not a different
    # transport; compare the normalized exact tested choice.
    try:
        from .driver_review import resolve_driver
        expected=resolve_driver({**device,"platform":driver[0],"device_type":driver[1]})
        actual=resolve_driver(device)
        checked=resolve_driver({**device,"platform":verified_driver[0],"device_type":verified_driver[1]})
        if checked!=expected or actual!=expected:return candidate
    except (ValueError,TypeError,IndexError):return candidate
    current=next((row for row in candidate['devices'] if row['id']==id),None)
    if not current or tuple(current.get(k) for k in ('host','port','protocol','role'))!=target:return candidate
    current['enabled']=False;current.pop('driver_review_required',None);current.pop('registration_hold',None)
    candidate['portable_pending_devices'].pop(id)
    candidate.setdefault('portable_reviewed_devices',{})[id]={'target':list(target),'driver':list(driver),'enabled':pending['enabled']}
    return candidate


def consume_pending_model_mode(cfg,key,item,mode):
    """Exact explicit local classification save; not an imported approval.

    A pending overridden command must still go through the actual command
    trial, even if the operator changes its execution classification.
    """
    from .model_execution_modes import items_for,validate_entry
    key=tuple(key);validate_entry(key,item,mode)
    spec=next(spec for spec in items_for(key) if spec.id==item)
    candidate=copy.deepcopy(cfg);pending=[]
    for row in candidate.get('portable_pending_models',[]):
        if tuple(row['key'])!=key:pending.append(row);continue
        remaining=[r for r in row['commands'] if not (r['kind']=='mode' and r['id']==item
            and r['mode']==mode and r.get('criteria') is None and r['command'] in spec.commands)]
        if remaining:pending.append({'key':list(key),'commands':remaining})
    if 'portable_pending_models' in candidate:candidate['portable_pending_models']=pending
    return candidate


def command_order(cfg,key):
    """Display/eligible approved ordering only. No command creation/authority."""
    row=next((r for r in cfg.get('model_command_order',[]) if tuple(r['key'])==tuple(key)),None)
    return tuple(row['items']) if row else ()


def _record_order(cfg,key,commands):
    previous=command_order(cfg,key);ordered=tuple(r['id'] for r in sorted(commands,key=lambda r:(r['order'],r['id'])))
    ordered=(*ordered,*(i for i in previous if i not in ordered))
    records=[r for r in cfg.get('model_command_order',[]) if tuple(r['key'])!=key]
    records.append({'key':list(key),'items':list(ordered)});cfg['model_command_order']=sorted(records,key=lambda r:r['key'])


def catalog_models(store):
    """Project local command definitions, never peer proofs/approval/account marks."""
    from .model_execution_modes import items_for
    from .model_command_policy import extra_item_parts,extra_command_item
    rules=store._cfg.get('model_metric_rules',{})
    records={key:[] for key,_ in store._model_registry.models}
    for key,id_,title,command,mode,revision in store._model_registry.drafts:
        row=dict(id=id_,title=title,command=command,mode=mode,kind='draft',order=len(records[key]))
        if rule:=rules.get(extra_command_item(id_,revision,mode)):row['criteria']=copy.deepcopy(rule)
        records.setdefault(key,[]).append(row)
    for row in store._model_overrides._entries:
        key=next((k for k in records if k[1:]==(row.key.model,row.key.role,row.key.platform)),None)
        if key is None:
            key=identity('HPE' if row.key.platform=='comware' else 'ARUBA',row.key.model,row.key.role,row.key.platform)
            records.setdefault(key,[])
        parts=extra_item_parts(row.item)
        if parts and any(r['id']==parts[0] for r in records[key]):continue
        command=dict(id=row.item,title=row.item,command=row.command,mode=parts[2] if parts else 'required',kind='override',order=len(records[key]))
        if rule:=rules.get(row.item):command['criteria']=copy.deepcopy(rule)
        records[key].append(command)
    for key,item,mode in store._model_registry.modes:
        existing=next((r for r in records[key] if r['id']==item),None)
        if existing:existing['mode']=mode;continue
        spec=next((s for s in items_for(key) if s.id==item),None)
        if spec:records[key].append(dict(id=item,title=item,command=spec.commands[0],mode=mode,kind='mode',order=len(records[key])))
    for row in store._cfg.get('portable_pending_models',[]):
        key=tuple(row['key']); existing={r['id']:r for r in records.get(key,[])}
        existing.update({r['id']:copy.deepcopy(r) for r in row['commands']});records[key]=list(existing.values())
    result=[]
    for k,rows in sorted(records.items()):
        order={item:index for index,item in enumerate(command_order(store._cfg,k))}
        rows.sort(key=lambda r:(order.get(r['id'],len(order)+r['order']),r['id']))
        for index,row in enumerate(rows):row['order']=index
        result.append({'key':list(k),'commands':rows})
    return result


def merge_topology(local, incoming, *, use_file, remap):
    empty={'version':1,'areas':[],'groups':[],'membership':{},'positions':{}}
    old=copy.deepcopy(local or empty);new=copy.deepcopy(incoming)
    # Preserve local-only definitions and coordinates. Imported conflicting
    # definitions only replace local when explicitly selected.
    for part in ('areas','groups'):
        index={r['id']:r for r in old[part]}
        for row in new[part]:
            if use_file or row['id'] not in index:index[row['id']]=row
        old[part]=list(index.values())
    for id,g in new['membership'].items():
        id=remap.get(id,id)
        if use_file or id not in old['membership']:old['membership'][id]=g
    for area,positions in new['positions'].items():
        dest=old['positions'].setdefault(area,{})
        for id,xy in positions.items():
            id=remap.get(id,id)
            if use_file or id not in dest:dest[id]=xy
    return old


class PortableSettings:
    """Local engine owns scheduling exclusion. No transport or credential API here."""
    def __init__(self,store):
        self.store=store
        self._undo=None
        self.backup_path=store.path.with_name('.portable-restore.dat')

    @staticmethod
    def _serialized(state):
        cfg,registrations,catalog,overrides=state
        return {'config':cfg,'registrations':registrations,'models':catalog.record(),'overrides':overrides.private_record()}

    @classmethod
    def _fingerprint(cls,state):
        return hashlib.sha256(json.dumps(cls._serialized(state),sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

    def _backup(self,old,new):
        from .secure import protect_text,dpapi_available
        if not dpapi_available():invalid('Windows 사용자 보호 저장소')
        payload=json.dumps({'version':1,'before':self._serialized(old),'after':self._fingerprint(new)},ensure_ascii=False)
        protected=protect_text(payload)
        if not protected.startswith('dpapi1:'):invalid('로컬 복원 파일 보호')
        self._write_backup_bytes(protected.encode('utf-8'))

    def _write_backup_bytes(self,data):
        if self.backup_path.is_symlink():invalid('로컬 복원 파일')
        fd,name=tempfile.mkstemp(prefix='.portable-restore-',dir=self.backup_path.parent)
        try:
            with os.fdopen(fd,'wb') as out:
                out.write(data);out.flush();os.fsync(out.fileno())
            os.replace(name,self.backup_path)
        finally:
            if os.path.exists(name):os.unlink(name)

    def export(self,**options):
        with self.store._lock:return export_payload(self.store._cfg,catalog_models(self.store),**options)

    @staticmethod
    def _target(row):
        return tuple(row.get(k) for k in ('host','port','protocol','role'))

    def _mapped(self,payload):
        incoming=validate_payload(payload);sections=incoming['sections']
        current={r['id']:r for r in self.store._cfg['devices']}; mapping={}
        for row in sections.get('devices',[]):
            key=row['id']; target=self.store._cfg.get('portable_source_ids',{}).get(key)
            if target in current:
                candidate={**row,'id':target}
                if self._target(candidate)==self._target(current[target]):
                    mapping[key]=target;row['id']=target
        if mapping and 'topology' in sections:
            topo=sections['topology'];topo['membership']={mapping.get(k,k):v for k,v in topo['membership'].items()}
            topo['positions']={area:{mapping.get(k,k):v for k,v in positions.items()} for area,positions in topo['positions'].items()}
        return validate_payload(incoming)

    def _restore_state(self):
        """Admit memory and same-user durable undo against the same exact state."""
        revision=self.store._review_revision
        fingerprint=self._fingerprint(self._snapshot())
        if self._undo and self._undo[0]==revision and self._undo[2]==fingerprint:
            return self._undo[1]
        # Only trusted user-scope DPAPI local snapshots survive process
        # restart. An imported .nccfg can never manufacture this receipt.
        from .secure import unprotect_text,dpapi_available
        from .model_registry import ModelRegistry
        from .model_command_overrides import ModelCommandOverrides
        if not dpapi_available() or not self.backup_path.is_file() or self.backup_path.is_symlink():invalid('복원 대상 변경')
        try:
            protected=self.backup_path.read_text(encoding='utf-8')
            if not protected.startswith('dpapi1:'):invalid('복원 파일 보호')
            raw=json.loads(unprotect_text(protected)[0])
            if raw['version']!=1 or raw['after']!=fingerprint:invalid('복원 대상 변경')
            before=raw['before'];state=(before['config'],before['registrations'],ModelRegistry.load(before['models']),ModelCommandOverrides.from_private_record(before['overrides']))
            if self._serialized(state)!=before:invalid('복원 파일 검증')
            return state
        except (ValueError,KeyError,TypeError,OSError):invalid('복원 파일 검증')

    def _restore_available(self):
        try:
            self._restore_state()
            return True
        except (ValueError,KeyError,TypeError,OSError):
            return False

    def status(self):
        s=self.store
        with s._lock:
            models=[_model(row) for row in s._cfg.get('portable_pending_models',[])]
            devices=[]
            for id,row in s._cfg.get('portable_pending_devices',{}).items():
                identifier(id,'장비 ID');fields(row,{'enabled','reason','desired','target'},where='로컬 연결 확인')
                if type(row['enabled']) is not bool or row['reason']!='local_review_required':invalid('로컬 연결 확인')
                desired=row['desired'];fields(desired,set(),{'platform','device_type','detected_model_label','detected_hostname'},where='로컬 연결 확인')
                for key,value in desired.items():string(value,80,'로컬 연결 '+key,empty=True)
                devices.append({'id':id,'enabled':row['enabled'],'desired':copy.deepcopy(desired),
                    'review_supported':row['target'][2]=='ssh'})
            return {'revision':s._review_revision,'models':[list(k) for k,_ in s._model_registry.models],
                'restore_available':self._restore_available(),'pending_models':models,'pending_devices':devices}

    def compare(self,payload):
        with self.store._lock:
            local=self.export();return {'revision':self.store._review_revision,'differences':preview(local,self._mapped(payload))}

    def _snapshot(self):
        s=self.store
        return (copy.deepcopy(s._cfg),copy.deepcopy(s._device_registrations),s._model_registry,s._model_overrides)

    def _publish(self,state):
        s=self.store;cfg,registrations,catalog,overrides=state
        s._replace_config(cfg,registrations,registry=catalog,overrides=overrides)
        s._cfg,s._device_registrations,s._model_registry,s._model_overrides=state
        s._enabled_device_ids=frozenset(d['id'] for d in cfg['devices'] if d['enabled'])
        s._review_revision+=1

    def apply(self,payload,revision,choices):
        from .config import validate, _registration_fingerprint, _advance_device_registrations
        import hashlib
        s=self.store;payload=validate_payload(payload)
        if type(choices) is not list:invalid('병합 선택')
        with s._lock:
            if type(revision) is not int or revision!=s._review_revision:invalid('최신 미리보기')
            old=self._snapshot();cfg,registrations,catalog,overrides=copy.deepcopy(old)
            payload=self._mapped(payload)
            diffs=preview(self.export(),payload);selection={}
            for row in choices:
                fields(row,{'section','id','choice'},where='병합 선택')
                key=(row['section'],tuple(row['id']) if type(row['id']) is list else row['id'])
                if key in selection or row['choice'] not in ('local','file'):invalid('병합 선택')
                selection[key]=row['choice']
            valid_keys={(r['section'],tuple(r['id']) if type(r['id']) is list else r['id']) for r in diffs}
            if not set(selection)<=valid_keys:invalid('병합 선택 대상')
            remap={};removed=set(cfg.get('removed_device_ids',[]));pending=copy.deepcopy(cfg.get('portable_pending_devices',{}))
            current={r['id']:r for r in cfg['devices']};chosen_commands={}
            for row in diffs:
                id=row['id'];part=row['section'];key=(part,tuple(id) if type(id) is list else id)
                apply=selection.get(key,row['default'])=='file' and row['file'] is not None and row['status']!='same'
                if part=='devices' and apply:
                    incoming=copy.deepcopy(row['file']);existing=current.get(id)
                    if incoming.get('slot') in cfg.get('removed_fixed_slots',[]) and existing is None:invalid('삭제된 기본 장비는 명시 재등록 필요')
                    if id in removed and existing is None:invalid('삭제된 장비 ID는 명시 재등록 필요')
                    changed=existing is None or self._target(incoming)!=self._target(existing)
                    driver_changed=existing is None or (existing['platform'],existing['device_type'])!=(incoming['platform'],incoming['device_type'])
                    desired={k:incoming[k] for k in ('platform','device_type','detected_model_label','detected_hostname') if k in incoming}
                    # Sender observation labels are never receiver evidence.
                    for k in ('detected_model_label','detected_hostname'):
                        incoming.pop(k,None)
                        if existing and not changed and existing.get(k):incoming[k]=existing[k]
                    if existing is not None and changed:
                        # New endpoint gets a new local history identity. Never
                        # reuse an old account or historical device ID.
                        dest=incoming['role'].lower()+'-'+hashlib.sha256(json.dumps([id,_registration_fingerprint(incoming)],sort_keys=True).encode()).hexdigest()[:32]
                        if dest in current or dest in removed:invalid('변경 접속 대상 ID 충돌')
                        remap[id]=dest;removed.add(id);current.pop(id);incoming['id']=dest
                        cfg.setdefault('portable_source_ids',{})[id]=dest
                        for source,target in tuple(cfg['portable_source_ids'].items()):
                            if target==id:cfg['portable_source_ids'][source]=dest
                        pending.pop(id,None)
                    reviewed=cfg.get('portable_reviewed_devices',{}).get(incoming['id'])
                    reviewed_exact=bool(reviewed and reviewed['target']==list(self._target(incoming)) and reviewed['driver']==[incoming['platform'],incoming['device_type']] and reviewed['enabled']==incoming['enabled'])
                    # Verified default aliases become an explicit stored
                    # driver after the local test. An identical portable intent
                    # must not re-arm it or override the operator's later pause.
                    if reviewed_exact and existing and not changed:
                        from .driver_review import resolve_driver
                        try:reviewed_exact=resolve_driver(existing)==resolve_driver(incoming)
                        except ValueError:reviewed_exact=False
                        if reviewed_exact:
                            incoming['platform'],incoming['device_type']=existing['platform'],existing['device_type']
                            incoming['enabled']=existing['enabled'];driver_changed=False
                    if changed or driver_changed or (existing is not None and not existing['enabled'] and incoming['enabled'] and not reviewed_exact):
                        pending[incoming['id']]={'enabled':incoming['enabled'],'reason':'local_review_required','desired':desired,'target':list(self._target(incoming))}
                        incoming['enabled']=False
                        incoming['driver_review_required']=True
                        if existing and not changed:
                            incoming['platform'],incoming['device_type']=existing['platform'],existing['device_type']
                    if existing and not changed:
                        for k in ('registration_hold','driver_review_required'):
                            if existing.get(k):incoming[k]=existing[k];incoming['enabled']=False
                    current[incoming['id']]=incoming
                elif part=='models' and apply:
                    catalog=catalog.register(tuple(id))
                elif part=='commands' and apply:
                    model=tuple(id[:4])
                    if model not in dict(catalog.models):
                        # Parent model explicitly declined; no command applied.
                        continue
                    chosen_commands.setdefault(model,[]).append(row['file'])
            for model,commands in chosen_commands.items():
                _record_order(cfg,model,commands)
                # Definitions await current local command verification.
                # Existing approved local commands and modes are untouched.
                staged={tuple(r['key']):r for r in cfg.get('portable_pending_models',[])}
                before={r['id']:r for r in staged.get(model,{'commands':[]})['commands']}
                for command in commands:
                    before[command['id']]=copy.deepcopy(command)
                    if command['kind']=='draft':
                        draft_id=command['id']
                        if not re.fullmatch(r'[a-f0-9]{32}',draft_id):invalid('초안 ID')
                        prior=next((r for r in catalog.drafts if r[1]==draft_id),None)
                        if prior and prior[0]!=model:invalid('다른 모델 초안 ID 충돌')
                        desired=(command['title'],command['command'],command['mode'])
                        from .model_command_policy import extra_command_item
                        rules=cfg.setdefault('model_metric_rules',{})
                        previous_rule=rules.get(extra_command_item(draft_id,prior[-1],prior[4])) if prior else None
                        rule=command.get('criteria')
                        if not prior or prior[2:5]!=desired or previous_rule!=rule:
                            version=prior[-1]+1 if prior else 1
                            if version>=2**31:invalid('초안 수정 번호')
                            catalog,_=catalog._draft_write(model,draft_id,*desired,version)
                            if rule is not None:rules[extra_command_item(draft_id,version,command['mode'])]=copy.deepcopy(rule)
                        before.pop(draft_id,None)
                if before:staged[model]={'key':list(model),'commands':list(before.values())}
                else:staged.pop(model,None)
                cfg['portable_pending_models']=list(staged.values())
            cfg['devices']=list(current.values());cfg['removed_device_ids']=sorted(removed);cfg['portable_pending_devices']=pending
            if remap and cfg.get('topology'):
                for oldid,newid in remap.items():
                    topo=cfg['topology'];membership=topo['membership']
                    if oldid in membership:membership[newid]=membership.pop(oldid)
                    for positions in topo['positions'].values():
                        if oldid in positions:positions[newid]=positions.pop(oldid)
            for row in diffs:
                if row['section']=='topology':
                    use_file=selection.get(('topology','layout'),row['default'])=='file'
                    cfg['topology']=merge_topology(cfg.get('topology'),row['file'],use_file=use_file,remap=remap)
            cfg=validate(cfg)
            # Validate canonical result again before touching any file.
            if 'topology' in cfg:_topology(cfg['topology'],{r['id'] for r in cfg['devices']})
            registrations=_advance_device_registrations(cfg['devices'],registrations)
            catalog=catalog.current_links({k:v[1] for k,v in registrations.items()})
            new=(cfg,registrations,catalog,overrides)
            if new==old:return {'changed':False,'revision':s._review_revision}
            # Hold exact local rollback snapshot, no credential database/history write.
            # Atomic ConfigStore replacement publishes memory only after commit succeeds.
            if self.backup_path.is_symlink():invalid('로컬 복원 파일')
            prior_backup=self.backup_path.read_bytes() if self.backup_path.exists() else None
            self._backup(old,new)
            try:self._publish(new)
            except OSError:
                # ConfigStore's final atomic replace failed; do not discard an
                # earlier valid manual restore point or claim this write succeeded.
                if prior_backup is not None:self._write_backup_bytes(prior_backup)
                raise
            self._undo=(s._review_revision,old,self._fingerprint(new))
            s._write_backup(cfg)
            return {'changed':True,'revision':s._review_revision,'restore_available':True}

    def restore(self,revision):
        s=self.store
        with s._lock:
            if type(revision) is not int or revision!=s._review_revision:invalid('복원 대상 변경')
            state=self._restore_state()
            self._publish(state);self._undo=None
            s._write_backup(state[0])
            return {'changed':True,'revision':s._review_revision,'restore_available':False}
