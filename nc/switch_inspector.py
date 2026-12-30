"""Explicit, bounded SSH identity inspection for one approved switch address.

Only known host keys are admitted before password auth. No retry, autodetect
probe, page-advance input, privilege escalation or configuration command.
"""
import re
import socket
from ipaddress import ip_address
from time import monotonic
from .device_account_transport import _known_key
from .switch_identity_session import read_switch_identity
from .switch_registration_review import SwitchEndpoint,checked_switch_endpoint
from .switch_identity import _PARTIAL

_PROMPT=re.compile(r"(?m)^(?:<[A-Za-z0-9][A-Za-z0-9._-]{0,62}>|[A-Za-z0-9][A-Za-z0-9._-]{0,62}[>#])$")
_COMMANDS={
    "comware":("display version","display current-configuration | include sysname"),
    "aos-s":("show version","show system memory","show system information"),
    "aos8":("show version",),
}


class _InspectionResult(Exception):pass


class TrustedSwitchInspector:
    def __init__(self,*,connect=socket.create_connection,transport_factory=None,check_host_key=_known_key,clock=monotonic):
        self.connect=connect;self.factory=transport_factory;self.check=check_host_key;self.clock=clock

    def trial(self,tested,device,account,command,ssh,*,item,authorized):
        from .model_command_policy import VerifiedModel,checked_model_command,model_identity_platform
        if (type(tested) is not VerifiedModel or device.get("id")!=tested.device_id
                or device.get("role")!=tested.key.role or model_identity_platform(device)!=tested.key.platform
                or not ((tested.key.role=="BB" and tested.key.platform in ("comware","aos-s"))
                    or (tested.key.role in ("WLC","MM") and tested.key.platform=="aos8"))
                or device.get("protocol")!="ssh"):
            return None
        try:
            normalized=checked_model_command(tested.key,item,command)
            endpoint=checked_switch_endpoint(device["host"],device["port"],())
        except (KeyError,ValueError):return None
        result=self(endpoint,account,ssh,authorized=authorized,trial_scope=(tested,item,normalized))
        from .model_command_trial import TrialObservation
        return result if type(result) is TrialObservation else None

    def __call__(self,endpoint,account,ssh,*,authorized,trial_scope=None):
        from paramiko import Transport,AuthenticationException,BadAuthenticationType,SSHException
        try:
            if (type(endpoint) is not SwitchEndpoint or checked_switch_endpoint(endpoint.host,endpoint.port,())!=endpoint
                    or not callable(authorized) or authorized() is not True):
                return "unverified"
            timeout=ssh.get("connect_timeout",15)
            if type(timeout) not in (int,float) or not 0<timeout<=120:return "unverified"
            deadline=self.clock()+min(timeout,30)
        except (ValueError,TypeError,AttributeError):return "unverified"
        wire=transport=channel=None
        outcome="unverified"
        def remaining():
            if authorized() is not True:raise ValueError("scope changed")
            seconds=deadline-self.clock()
            if not seconds>0:raise TimeoutError()
            return seconds
        try:
            wire=self.connect((endpoint.host,endpoint.port),timeout=remaining())
            peer=wire.getpeername()
            if (str(ip_address(peer[0]))!=endpoint.host or peer[1]!=endpoint.port):raise ValueError("peer changed")
            transport=(self.factory or Transport)(wire)
            transport.start_client(timeout=remaining())
            key=transport.get_remote_server_key()
            name=endpoint.host if endpoint.port==22 else f"[{endpoint.host}]:{endpoint.port}"
            if self.check(name,key) is not True:
                raise _InspectionResult("trust_required")
            transport.auth_timeout=remaining()
            transport.auth_password(account.username,account.password,fallback=False)
            if transport.is_authenticated() is not True:raise _InspectionResult("auth_rejected")
            def current():
                return (authorized() is True and transport.is_active() is True
                        and transport.is_authenticated() is True and self.check(name,transport.get_remote_server_key()) is True)
            def receive(prompt=None,*,limit=65536):
                chunks=bytearray()
                while True:
                    if not current():raise ValueError("scope changed")
                    channel.settimeout(remaining())
                    block=channel.recv(min(4096,limit-len(chunks)+1))
                    if type(block) is not bytes or not block:raise ValueError("incomplete response")
                    chunks.extend(block)
                    if len(chunks)>limit:raise ValueError("response too large")
                    # An incomplete UTF-8 sequence may straddle a channel packet.
                    try:text=chunks.decode("utf-8").replace("\r\n","\n")
                    except UnicodeDecodeError as exc:
                        if exc.reason=="unexpected end of data":continue
                        raise ValueError("response encoding")
                    if any(not ch.isprintable() and ch not in "\n\r\t" for ch in text) or _PARTIAL.search(text):
                        raise ValueError("unverified response framing")
                    lines=text.rstrip("\n\r ").splitlines()
                    if not lines:continue
                    last=lines[-1]
                    if prompt is None and _PROMPT.fullmatch(last):return last
                    if prompt is not None and last==prompt:return lines[:-1]
            channel=transport.open_session(timeout=remaining())
            channel.settimeout(remaining())
            channel.get_pty(term="dumb",width=200,height=1000)
            channel.invoke_shell()
            prompt=receive(limit=4096)
            controller_trial=(trial_scope is not None and trial_scope[0].key.platform=="aos8")
            if controller_trial and not prompt.endswith("#"):raise ValueError("controller prompt not verified")
            platform="aos8" if controller_trial else "comware" if prompt.startswith("<") else "aos-s"
            admitted_trial=None
            class Reader:
                trusted=authenticated=True
                def read(self,command,*,max_bytes):
                    if command not in _COMMANDS[platform] and command!=admitted_trial or not current():raise ValueError("scope changed")
                    channel.settimeout(remaining())
                    channel.sendall((command+"\n").encode("ascii"))
                    lines=receive(prompt,limit=max_bytes)
                    if not lines or lines[0].strip() not in (command,prompt+command,prompt+" "+command):
                        raise ValueError("command echo not confirmed")
                    if not current():raise ValueError("scope changed")
                    return "\n".join(lines[1:])
            reader=Reader();reader.endpoint=endpoint;reader.platform=platform
            outcome=None
            if not controller_trial:
                if trial_scope is None and platform=="aos-s" and prompt.endswith("#"):
                    from .model_command_policy import bind_controller_version
                    from .switch_identity import SwitchIdentity,_HOST,_one
                    version=reader.read("show version",max_bytes=65536)
                    if re.search(r"^Aruba Operating System Software\.[ \t]*$",version,re.M):
                        proofs=[p for role in ("WLC","MM") if (p:=bind_controller_version("discovery","a"*32,role=role,output=version))]
                        if len(proofs)!=1:raise ValueError("controller identity not verified")
                        proof=proofs[0]
                        hostname=_one(re.findall(r"^[ \t]*Hostname[ \t]*:[ \t]*("+_HOST+r")[ \t]*$",version,re.M|re.I))
                        outcome=SwitchIdentity("aos8",hostname,proof.key.model,proof.key.model,proof.firmware,
                                               "verified" if hostname else "partial",proof.key.role)
                if outcome is None:outcome=read_switch_identity(reader,endpoint,authorized=current)
            if trial_scope is not None:
                from .model_command_policy import VerifiedModel,bind_verified_model,bind_controller_version,checked_model_command
                from .model_command_trial import TrialObservation
                from .switch_identity import SwitchIdentity
                tested,item,command=trial_scope
                if type(tested) is not VerifiedModel:raise ValueError("unverified model")
                if controller_trial:
                    proof=bind_controller_version(tested.device_id,tested.registration,role=tested.key.role,
                            output=reader.read("show version",max_bytes=65536))
                else:
                    if type(outcome) is not SwitchIdentity or outcome.status!="verified":raise ValueError("unverified model")
                    proof=bind_verified_model(tested.device_id,tested.registration,role="BB",platform=outcome.platform,
                              observed_model=outcome.model_name,firmware=outcome.version,evidence_complete=True)
                    if outcome.platform=="aos-s" and outcome.product_code!=tested.key.model:raise ValueError("model changed")
                if proof!=tested or not current():
                    raise ValueError("model changed")
                admitted_trial=checked_model_command(tested.key,item,command)
                raw=reader.read(admitted_trial,max_bytes=65536)
                if not current():raise ValueError("scope changed")
                outcome=TrialObservation(tested,admitted_trial,raw,True,"success")
        except _InspectionResult as exc:outcome=str(exc)
        except TimeoutError:outcome="timeout"
        except BadAuthenticationType:outcome="unverified"
        except AuthenticationException as exc:
            outcome="timeout" if str(exc)=="Authentication timeout." else "auth_rejected" if str(exc)!="Authentication failed: transport shut down or saw EOF" else "unverified"
        except (OSError,SSHException,EOFError,ValueError,TypeError,AttributeError):outcome="unverified"
        finally:
            for obj in (channel,transport,wire):
                if obj is not None:
                    try:obj.close()
                    except Exception:outcome="unverified"
        return outcome
