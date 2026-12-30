"""Validate a bounded result before completing an already-started model review.

This module performs no transport. The caller must supply an independently
verified observation from its authenticated, single-device trial, never data
supplied by an HTTP form.
"""
from dataclasses import dataclass

from .model_command_metrics import CommandMetric, assess_model_command
from .model_command_policy import VerifiedModel, checked_model_command


@dataclass(frozen=True, slots=True, repr=False)
class TrialObservation:
    """Private result of one independently verified, injected read adapter."""
    device: VerifiedModel
    command: str
    output: str
    complete: bool
    status: str


@dataclass(frozen=True, slots=True)
class TrialResult:
    ready: bool
    metric: CommandMetric


def finish_model_command_trial(
    review, token, tested, peers, item, command, *, observed_device,
    observed_command, output, complete, transport_status, thresholds, owner,
    config_revision, account_revision, criteria=None,
):
    normalized = checked_model_command(tested.key, item, command)
    if (type(observed_device) is not VerifiedModel or observed_device != tested
            or type(observed_command) is not str or observed_command != normalized):
        metric = CommandMetric(False, "unknown", None, "response_scope_unverified")
    else:
        metric = assess_model_command(
            tested.key, item, normalized, output, thresholds,
            complete=complete, transport_status=transport_status, criteria=criteria,
        )
    ready = review.complete(
        token, tested, peers, item, normalized, parsed=metric.parsed,
        owner=owner, config_revision=config_revision, account_revision=account_revision,
    )
    return TrialResult(ready, metric)


def read_reviewed_model_command(session, endpoint, tested, item, command, *, account_revision, authorized):
    """Read one allowlisted metric through an already authenticated session.

    This function neither opens a connection nor authorizes a session. A
    trusted caller provides the verified model, endpoint, current account
    scope and prompt-complete bounded reader. Never map a partial reply to a
    successful metric or return raw data through a user-facing route.
    """
    from .switch_registration_review import SwitchEndpoint

    if (type(endpoint) is not SwitchEndpoint or type(tested) is not VerifiedModel
            or type(account_revision) is not int or account_revision < 0 or not callable(authorized)):
        return None
    try:
        normalized=checked_model_command(tested.key,item,command)
    except ValueError:
        return None
    def current():
        return (getattr(session,"endpoint",None)==endpoint
                and getattr(session,"verified_model",None)==tested
                and type(getattr(session,"account_revision",None)) is int
                and session.account_revision==account_revision
                and getattr(session,"trusted",None) is True
                and getattr(session,"authenticated",None) is True
                and authorized() is True)
    if not current() or not callable(getattr(session,"read_complete",None)):
        return None
    try:
        output,complete=session.read_complete(normalized,max_bytes=65536)
        if (type(output) is not str or type(complete) is not bool
                or len(output.encode("utf-8"))>65536):
            return None
        status="success"
    except PermissionError:
        output,complete,status="",False,"permission_denied"
    except TimeoutError:
        output,complete,status="",False,"timeout"
    except (OSError,EOFError,ValueError,TypeError,UnicodeError):
        return None
    if not current():
        return None
    return TrialObservation(tested,normalized,output,complete,status)
