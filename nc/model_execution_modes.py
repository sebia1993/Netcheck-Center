"""Explicit persistent execution classification, independent of failure severity.

Only compiled user-check items are admitted here. Identification and internal
cluster coordination never enter the selectable list. A manual run selection is
ephemeral, not part of this configuration format.
"""
from .commands import commands_for
from .model_registry import identity

MODES=("required","once","unused")

def items_for(key):
    normalized=identity(*key)
    if key!=normalized:raise ValueError("모델 식별자를 확인하세요.")
    role,platform=key[2:]
    specs=tuple(spec for spec in commands_for(role,platform=platform) if spec.id not in ("version","switches") and not spec.cluster)
    if platform=="aos-s":
        from .commands import CommandSpec
        specs+=(CommandSpec("memory","메모리 (버전 정보와 함께 조회)",("show system",)),)
    return specs

def validate_entry(key,item,mode):
    if type(item) is not str or mode not in MODES or item not in {spec.id for spec in items_for(key)}:
        raise ValueError("내부 식별 명령 또는 지원하지 않는 점검 항목입니다.")
    return key,item,mode

def select_specs(specs,modes,*,selected=(),manual=False):
    """Select only supplied, verified model specs; never introduce a command."""
    mapping=dict(modes)
    if len(mapping)!=len(modes) or any(mode not in MODES for mode in mapping.values()):
        raise ValueError("실행 분류가 올바르지 않습니다.")
    selectable={spec.id for spec in specs if spec.id not in ("version","switches") and not spec.cluster}
    if set(mapping)-selectable:
        # Per-device skip can remove approved model items. They may not be
        # reintroduced via a selection; filter the mode entries, not the skip.
        mapping={item:mode for item,mode in mapping.items() if item in selectable}
    if (type(selected) is not tuple or len(selected)!=len(set(selected))
            or any(type(item) is not str or mapping.get(item)!="once" for item in selected)
            or selected and manual is not True):
        raise ValueError("이번 점검에서 선택할 수 없는 항목입니다.")
    included=[];excluded=[]
    for spec in specs:
        mode=mapping.get(spec.id,"required")
        if mode=="unused" or mode=="once" and spec.id not in selected:
            excluded.append(spec)
        else:
            included.append(spec)
    return included,excluded
