"""Parse selected switch identity responses, without device I/O or settings writes."""

from dataclasses import dataclass, replace
import re


@dataclass(frozen=True, slots=True)
class SwitchIdentity:
    platform: str | None = None
    hostname: str | None = None
    model_name: str | None = None
    product_code: str | None = None
    version: str | None = None
    status: str = "unknown"
    role: str = "BB"


# Output variants are intentionally explicit. Do not infer missing values from CLI prompts.
_MEMORY_HEADER = re.compile(r"^RAM and Flash\s*[-–]\s*System Memory Information\s*$", re.I | re.M)
_HOST = r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}"
_SKU = r"[A-Z][A-Z0-9]\d{3}[A-Z]"
_SYSTEM_NAME = re.compile(r"^\s*System Name[ \t]*(?:\n[ \t]*)?:[ \t]*("+_HOST+r")[ \t]*$", re.I | re.M)
_PRODUCT = re.compile(r"^\s*Product SKU[ \t]*(?:\n[ \t]*)?:[ \t]*("+_SKU+r")[ \t]*$", re.I | re.M)
_SOFTWARE = re.compile(r"^\s*Software revision[ \t]*:[ \t]*([A-Z]{2}[.][0-9][0-9.]{2,25})[ \t]*$", re.I | re.M)
_MEMBER = re.compile(r"^[ \t]*(?:VSF[- ])?Member[ \t]*:?[ \t]*(\d+)[ \t]*$", re.I | re.M)
_CW_NAME = re.compile(r"^[ \t]*sysname[ \t]+("+_HOST+r")[ \t]*$", re.I | re.M)
_CW_VERSION = re.compile(r"^[ \t]*(?:HPE?[ \t]+|H3C[ \t]+)?Comware Software,[ \t]*Version[ \t]+"
                         r"(\d+(?:\.\d+){1,5})(?:,[ \t]*(?:Release|ESS)[ \t]+([A-Z0-9]{1,16}))?(?=[ \t]|$)", re.I | re.M)
_CW_MODEL = re.compile(r"^[ \t]*((?:HPE?|H3C)[ \t]+[A-Z0-9][ A-Z0-9+./()-]{1,80}?)"
                       r"(?:[ \t]+Switch)?[ \t]+uptime is[ \t]+\d+", re.I | re.M)
_DENIED = re.compile(r"^[ \t]*%?[ \t]*(?:access denied|permission denied|authorization failed|"
                     r"unrecognized command|invalid input|unknown command)\b", re.I | re.M)
_PARTIAL = re.compile(r"(?:-+\s*MORE\s*-+|\[(?:truncated|incomplete)\])", re.I)
_AOS_NAMES = {code: f"Aruba 3810M {code}" for code in
              ("JL071A", "JL072A", "JL073A", "JL074A", "JL075A", "JL076A")}


def _body(value):
    if not isinstance(value, str) or len(value) > 65536:
        return ""
    value = value.replace("\r\n","\n")
    if any(not c.isprintable() and c not in "\n\t" for c in value) or _DENIED.search(value):
        return ""
    return value


def _one(values):
    unique = set(values)
    return next(iter(unique)) if len(unique) == 1 else None


def parse_switch_identity(*, aos_memory="", aos_system="", comware_version="", comware_name=""):
    """Parse only responses from an already verified session, not banners or guessed names."""
    memory, system, cw, cw_name = map(_body, (aos_memory, aos_system, comware_version, comware_name))
    aos = bool(_MEMORY_HEADER.search(memory))
    cw_versions = _CW_VERSION.findall(cw)
    if aos and cw_versions:
        return SwitchIdentity(status="ambiguous")
    if aos:
        name = _one(_SYSTEM_NAME.findall(memory))
        codes = {x.upper() for x in _PRODUCT.findall(memory)}
        parts = _MEMBER.split(memory)
        numbers = parts[1::2]
        declared = re.findall(r"^[ \t]*(?:VSF[- ])?Member\b", memory, re.M | re.I)
        labels = re.findall(r"^[ \t]*Product SKU\b", memory, re.M | re.I)
        incomplete = (len(declared) != len(numbers)
                      or len(labels) != len(_PRODUCT.findall(memory))
                      or _PARTIAL.search(memory)
                      or len(set(numbers)) != len(numbers)
                      or (numbers and (_PRODUCT.search(parts[0])
                          or any(len(_PRODUCT.findall(part)) != 1 for part in parts[2::2]))))
        version = None if _PARTIAL.search(system) else _one(_SOFTWARE.findall(system))
        if len(codes) > 1:
            return SwitchIdentity("aos-s", name, version=version, status="ambiguous")
        code = None if incomplete else _one(codes)
        return SwitchIdentity("aos-s", name, _AOS_NAMES.get(code,code), code, version,
                              "verified" if name and code else "partial")
    if cw_versions:
        names = () if _PARTIAL.search(cw_name) else _CW_NAME.findall(cw_name)
        models = {" ".join(model.split()) for model in _CW_MODEL.findall(cw)}
        name, ver = _one(names), _one(cw_versions)
        version = (ver[0]+(" R"+ver[1] if ver[1] else "")) if ver and not _PARTIAL.search(cw) else None
        # A single system-level model does not prove all units in an IRF stack.
        multi_device = re.search(r"^[ \t]*(?:IRF[ \t]+member|Chassis)[ \t]+(?:[2-9]|[1-9]\d+)\b", cw, re.M | re.I)
        if len(models) > 1 or len(set(cw_versions)) > 1 or multi_device:
            return SwitchIdentity("comware",name,version=version,status="ambiguous")
        model = _one(models) if version else None
        return SwitchIdentity("comware",name,model,version=version,status="verified" if name and model else "partial")
    return SwitchIdentity()

_KEEP = object()


def _display_text(value):
    if value is None:
        return None
    if type(value) is not str or len(value)>80 or any(not ch.isprintable() for ch in value):
        raise ValueError("표시 이름을 확인하세요.")
    return value.strip() or None


def _product_basis(identity):
    code = identity.product_code or (identity.model_name if identity.platform=="comware" else None)
    return (identity.platform,code) if identity.platform in ("aos-s","comware") and code else None


@dataclass(frozen=True, slots=True)
class SwitchDisplay:
    """Observed identity is independent of editable labels and command scope."""
    observed: SwitchIdentity
    label: str | None = None
    model_label: str | None = None
    model_changed: bool = False

    @property
    def model_basis(self):
        return (_product_basis(self.observed)
                if self.observed.status=="verified" and not self.model_changed else None)

    def edit(self, *, label=_KEEP, model_label=_KEEP):
        return replace(self,
                       label=self.label if label is _KEEP else _display_text(label),
                       model_label=self.model_label if model_label is _KEEP else _display_text(model_label))

    def display_name(self, fallback):
        return self.label or self.observed.hostname or fallback

    def display_model(self):
        return self.model_label or self.observed.model_name or "미확인"


def merge_switch_identity(saved, observed):
    """Keep prior displayable values after incomplete evidence, not its authority.

    A confirmed replacement is sticky until a distinct user re-approval;
    reading the replacement a second time cannot silently authorize commands.
    """
    if type(saved) is not SwitchDisplay or type(observed) is not SwitchIdentity:
        raise ValueError("장비 식별 정보를 다시 확인하세요.")
    previous = saved.observed
    before, after = _product_basis(previous), _product_basis(observed)
    if observed.status != "verified" or after is None:
        # Do not combine a partial result from another OS with old model data.
        compatible = observed.platform is not None and observed.platform == previous.platform
        return replace(saved,observed=replace(previous,
            hostname=(observed.hostname or previous.hostname) if compatible else previous.hostname,
            status=observed.status if observed.status != "verified" else "partial"))
    return replace(saved,observed=observed,model_changed=bool(saved.model_changed or before and before!=after))
