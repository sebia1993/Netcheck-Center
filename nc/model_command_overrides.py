"""Immutable, private configuration model for approved read-only overrides.

Application code must independently verify the calling owner, account/config
revisions, and current device observations under its save lock. This module
does not read or write config files, trust display labels, or run commands.
"""
from dataclasses import dataclass,replace
import re

from .model_command_policy import ModelKey, VerifiedModel, checked_model_command, extra_item_parts


@dataclass(frozen=True, slots=True)
class _ApprovedOverride:
    key: ModelKey
    item: str
    command: str
    peers: tuple[VerifiedModel, ...]
    account_marks: tuple[tuple[str,str], ...] = ()


@dataclass(frozen=True, slots=True)
class ModelCommandOverrides:
    _entries: tuple[_ApprovedOverride, ...] = ()

    def apply(self, review, token, tested, peers, item, command, *, owner,
              config_revision, account_revision, account_marks=()):
        # Freeze the roster once. Use the exact same membership that passes
        # the one-shot review, even if a trusted caller supplied a list.
        if type(tested) is not VerifiedModel or type(peers) not in (list,tuple) or len(peers)>2048:
            return None
        roster = tuple(peers)
        marks = tuple(account_marks)
        if marks and (len(marks)!=len(roster) or {p.device_id for p in roster}!={i for i,_ in marks}
                      or any(type(m) is not str or not re.fullmatch(r"[a-f0-9]{64}",m) for _,m in marks)):
            return None
        remaining = self.restore(tested.key, item)
        parts=extra_item_parts(item)
        if parts:
            remaining=ModelCommandOverrides(tuple(e for e in remaining._entries
                if not (e.key==tested.key and extra_item_parts(e.item) and extra_item_parts(e.item)[0]==parts[0])))
        if (len(remaining._entries)>=128
                or sum(len(e.peers) for e in remaining._entries)+len(roster)>4096):
            return None
        normalized = review.claim(
            token,tested,roster,item,command,owner=owner,
            config_revision=config_revision,account_revision=account_revision,
        )
        if normalized is None:
            return None
        replacement = _ApprovedOverride(tested.key,item,normalized,roster,marks)
        return ModelCommandOverrides((*remaining._entries,replacement))

    def restore_binding(self, verified, item):
        """Exact stored affected roster, including currently disabled members."""
        if type(verified) is not VerifiedModel or type(item) is not str:
            return None
        for e in self._entries:
            if e.key==verified.key and e.item==item and verified in e.peers:
                return e.command,e.peers
        return None

    def restore(self, key, item):
        """Remove this override only; absence means use the built-in default."""
        return ModelCommandOverrides(tuple(e for e in self._entries
                                           if (e.key,e.item)!=(key,item)))

    def without_device(self,device_id,registration):
        entries=[]
        for e in self._entries:
            roster=tuple(p for p in e.peers if (p.device_id,p.registration)!=(device_id,registration))
            if roster:
                ids={p.device_id for p in roster}
                entries.append(replace(e,peers=roster,account_marks=tuple(m for m in e.account_marks if m[0] in ids)))
        return ModelCommandOverrides(tuple(entries))

    def has_candidate(self, device_id, registration, *, metric_only=False):
        """Private preflight; this is not evidence of current physical model."""
        return any(p.device_id==device_id and p.registration==registration
                   for e in self._entries if not metric_only or extra_item_parts(e.item) is None for p in e.peers)

    def command_for(self, verified, item, *, account_mark=None, require_account=False):
        """Return no override when firmware, registration or model is no longer exact."""
        if type(verified) is not VerifiedModel or type(item) is not str:
            return None
        for e in self._entries:
            if (e.key==verified.key and e.item==item and verified in e.peers
                    and (not require_account or account_mark is not None and dict(e.account_marks).get(verified.device_id)==account_mark)):
                return checked_model_command(e.key,e.item,e.command)
        return None


    def extra_modes_for(self,device_id,registration):
        return tuple((e.item,extra_item_parts(e.item)[2]) for e in self._entries
            if extra_item_parts(e.item) and any(p.device_id==device_id and p.registration==registration for p in e.peers))

    def extra_items_for(self, key):
        return tuple((e.item,e.command) for e in self._entries if e.key==key and extra_item_parts(e.item))

    def extra_commands_for(self, verified, *, account_mark=None, require_account=False):
        if type(verified) is not VerifiedModel:return ()
        return tuple((e.item,checked_model_command(e.key,e.item,e.command))
                     for e in self._entries if e.key==verified.key and verified in e.peers and extra_item_parts(e.item)
                     and (not require_account or account_mark is not None and dict(e.account_marks).get(verified.device_id)==account_mark))

    def private_record(self):
        """Encode an already approved state for the protected local config."""
        entries = []
        for entry in self._entries:
            entries.append({
                "role":entry.key.role, "platform":entry.key.platform, "model":entry.key.model,
                "item":entry.item, "command":entry.command,
                "peers":[{"id":p.device_id, "registration":p.registration, "firmware":p.firmware, "account_mark":dict(entry.account_marks).get(p.device_id,"")}
                         for p in sorted(entry.peers, key=lambda p:p.device_id)],
            })
        return {"version":2, "entries":entries}

    @classmethod
    def from_private_record(cls, raw):
        """Load only from the app-owned file; never accept a submitted config dict.

        This is structural validation, not approval or device attestation.
        Corrupt or unsupported records activate no overrides.
        """
        if (type(raw) is not dict or set(raw)!={"version","entries"}
                or type(raw["version"]) is not int or raw["version"] not in (1,2)
                or type(raw["entries"]) is not list or len(raw["entries"])>128):
            return cls()
        entries,seen,extra_seen,total = [],set(),set(),0
        for row in raw["entries"]:
            if (type(row) is not dict
                    or set(row)!={"role","platform","model","item","command","peers"}
                    or type(row["peers"]) is not list or not 1<=len(row["peers"])<=2048):
                return cls()
            total += len(row["peers"])
            if total>4096:
                return cls()
            key=ModelKey(row["role"],row["platform"],row["model"])
            item,command=row["item"],row["command"]
            try:
                if checked_model_command(key,item,command)!=command or (key,item) in seen:
                    return cls()
            except ValueError:
                return cls()
            roster=[]
            marks=[]
            ids=set()
            for peer in row["peers"]:
                if (type(peer) is not dict or set(peer)!=({"id","registration","firmware"} if raw["version"]==1 else {"id","registration","firmware","account_mark"})
                        or any(type(v) is not str for v in peer.values())
                        or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",peer["id"])
                        or not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{64})",peer["registration"])
                        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+() _-]{0,79}",peer["firmware"])
                        or peer["id"] in ids):
                    return cls()
                mark=peer.get("account_mark","")
                if mark and not re.fullmatch(r"[a-f0-9]{64}",mark):return cls()
                if mark:marks.append((peer["id"],mark))
                ids.add(peer["id"])
                roster.append(VerifiedModel(peer["id"],peer["registration"],key,peer["firmware"]))
            parts=extra_item_parts(item)
            if parts:
                if (key,parts[0]) in extra_seen:return cls()
                extra_seen.add((key,parts[0]))
            seen.add((key,item))
            entries.append(_ApprovedOverride(key,item,command,tuple(roster),tuple(marks)))
        return cls(tuple(entries))
