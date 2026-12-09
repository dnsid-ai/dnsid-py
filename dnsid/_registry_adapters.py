"""Management API routes, wire formats, and submission recovery rules."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Generator
from dataclasses import replace
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote

from .exceptions import ArgumentError, ParseError, UnsupportedRegistry, ValidationError
from .models import (
    AgentListItem,
    AgentListResponse,
    AgentRegistration,
    AgentRegistrationInput,
    LifecycleResult,
    LogRef,
    SubmissionResult,
    SubmissionSearch,
)

if TYPE_CHECKING:
    from .registry_client import _RegistryCall


class V1Adapter:
    """Identity Digital management API."""

    api = "v1"
    prefix = "/api/v1"
    registration_status: int | tuple[int, ...] = 201
    list_cursor = "cursor"
    list_next = "next_cursor"
    list_item_fields = {
        "id": "id", "domain": "domain", "domain_display": "domain_display",
        "status": "status", "created_at": "created_at", "environment": "environment",
        "updated_at": "updated_at",
    }

    def require_status_auth(self, client: Any) -> None:
        pass

    def status_error(self, path: str, response: Any, domain: str) -> Exception:
        from .enums import VerificationCode
        from .exceptions import VerificationError

        return VerificationError(
            VerificationCode.LOG_ERROR,
            f"Registry status returned HTTP {response.status_code} for {domain!r}",
            transient=response.status_code >= 500,
        )

    def transport_failure(self, cause: Exception | None = None) -> SubmissionResult:
        if cause is not None:
            raise cause
        return SubmissionResult(state="pending", error_code="TLOG_SUBMISSION_TRANSPORT_ERROR")

    def lifecycle_failure_steps(self, client: Any, domain: str, agent_id: str, error: Any) -> Any:
        return iter(())

    def submit_steps(
        self,
        client: Any,
        domain: str,
        data: bytes,
        key: str,
        search: SubmissionSearch | None,
    ) -> Generator[_RegistryCall, Any, SubmissionResult]:
        steps = client._submit_prepared_event_steps(domain, data, key)
        return cast(SubmissionResult, (yield from steps))

    def require_supported(self, operation: str) -> None:
        pass

    def route(self, operation: str, domain: str = "") -> str:
        if operation in {"register_agent", "list_agents"}:
            return f"{self.prefix}/agent"
        if operation == "get_organization_onboarding":
            return f"{self.prefix}/org/onboarding"
        if operation == "unregister_agent":
            return f"{self.prefix}/agent/{quote(domain, safe='')}"
        suffix = {
            "get_registration": "status",
            "prepare_issuance": "tlog/issuance/prepare",
            "prepare_key_rotation": "tlog/key-rotation/prepare",
            "submit_prepared_event": "tlog/events",
        }.get(operation, operation)
        return f"{self.prefix}/agent/{quote(domain, safe='')}/{suffix}"

    def idempotency_headers(self, key: str) -> dict[str, str]:
        return {"Idempotency-Key": key} if key else {}

    def validate_registration(self, input: AgentRegistrationInput, key: str | None) -> None:
        pass

    def registration_body(self, body: dict[str, Any]) -> dict[str, Any]:
        return body

    def agent_list(self, data: dict[str, Any]) -> AgentListResponse:
        from .registry_client import _require_str, _require_string

        agents = data.get("agents")
        if not isinstance(agents, list) or any(not isinstance(row, dict) for row in agents):
            raise ValidationError("registry agent list must contain an agents array of objects")
        result = AgentListResponse(
            next_cursor=_require_string(
                {self.list_next: data.get(self.list_next, "")},
                self.list_next, "registry agent list",
            ),
        )
        for row in agents:
            fields: dict[str, Any] = {}
            for name, wire_name in self.list_item_fields.items():
                if name.endswith("_at"):
                    value = row.get(wire_name)
                    if value is None or value == "":
                        fields[name] = None
                        continue
                    try:
                        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
                        if parsed.tzinfo is None:
                            raise ValueError("timestamp requires a timezone")
                    except (AttributeError, TypeError, ValueError) as exc:
                        raise ValidationError(
                            f"registry agent list has invalid {wire_name}",
                        ) from exc
                    fields[name] = parsed
                else:
                    read = _require_str if name in {"id", "domain", "status"} else _require_string
                    fields[name] = read(
                        {wire_name: row.get(wire_name, "")}, wire_name, "registry agent list item",
                    )
            result.agents.append(AgentListItem(**fields))
        return result

    def created_registration(
        self,
        domain: str,
        url: str,
        data: dict[str, Any],
    ) -> AgentRegistration | None:
        return None

    def registration(
        self,
        domain: str,
        url: str,
        data: dict[str, Any],
    ) -> AgentRegistration:
        from .registry_client import _registration_from_response

        return _registration_from_response(domain, url, data)

    def status_document(self, data: dict[str, Any]) -> dict[str, Any]:
        return data

    def lifecycle_request(
        self,
        operation: str,
        domain: str,
        agent_id: str,
        reason: str = "",
    ) -> tuple[str, dict[str, Any] | None]:
        if reason == "superseded":
            raise ArgumentError("v1 does not support the superseded revocation reason")
        body = {"agent_id": agent_id} if operation != "cancel" else None
        if reason and body is not None:
            body["reason"] = reason
        return self.route(operation, domain), body

    def lifecycle_result(self, domain: str, data: dict[str, Any]) -> LifecycleResult:
        from .registry_client import _lifecycle_result_from_response

        return _lifecycle_result_from_response(data)

    def submission(self, response: Any, entry_bytes: bytes) -> SubmissionResult:
        from .enums import VerificationCode
        from .exceptions import VerificationError
        from .registry_client import _submission_result_from_response

        try:
            data = response.json()
        except Exception:
            data = None
        if not isinstance(data, dict):
            return SubmissionResult(
                state=(
                    "pending" if response.is_success or response.status_code >= 500 else "rejected"
                ),
                error_code=f"TLOG_SUBMISSION_HTTP_{response.status_code}",
                status_code=response.status_code,
            )
        if response.is_success:
            try:
                result = _submission_result_from_response(data)
            except VerificationError:
                return SubmissionResult(
                    state="pending",
                    error_code="TLOG_SUBMISSION_INVALID_RESPONSE",
                    raw=data,
                    status_code=response.status_code,
                )
        else:
            error_code = str(data.get("error") or "")
            if error_code in {
                "TLOG_SUBMISSION_BUSY",
                "submission_busy",
                "TLOG_SUBMISSION_INDETERMINATE",
            }:
                result = SubmissionResult(state="pending", error_code=error_code, raw=data)
            elif response.status_code in (400, 404, 409, 422):
                result = SubmissionResult(state="rejected", error_code=error_code, raw=data)
            else:
                result = SubmissionResult(
                    state="pending" if response.status_code >= 500 else "rejected",
                    error_code=error_code or f"TLOG_SUBMISSION_HTTP_{response.status_code}",
                    raw=data,
                )
        result.status_code = response.status_code
        if result.accepted and result.entry_hash != hashlib.sha256(entry_bytes).hexdigest():
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                "registry accepted a different prepared-event byte sequence",
            )
        return result

    def recovery_action(self, registration: Any, entry_bytes: bytes) -> str | SubmissionResult:
        return "resubmit"


class V2Adapter(V1Adapter):
    """Open DNSid Server management API, contract 0.3.0."""

    api = "v2"
    prefix = "/v2"
    registration_status = (201, 200)
    list_cursor = "next"
    list_next = "next_token"
    list_item_fields = {
        "id": "stream_id", "domain": "fqdn", "domain_display": "fqdn_display",
        "status": "state", "created_at": "created_at",
    }

    def require_status_auth(self, client: Any) -> None:
        client._require_auth("get_status")

    def status_error(self, path: str, response: Any, domain: str) -> Exception:
        from .exceptions import RegistryRequestError
        from .registry_client import _registry_error_code

        return RegistryRequestError(path, response.status_code, _registry_error_code(response))

    def transport_failure(self, cause: Exception | None = None) -> SubmissionResult:
        return SubmissionResult(state="indeterminate", error_code="TLOG_SUBMISSION_TRANSPORT_ERROR")

    def lifecycle_failure_steps(self, client: Any, domain: str, agent_id: str, error: Any) -> Any:
        from .exceptions import DNSidError
        from .registry_client import _RegistryCall

        status = getattr(error, "status_code", None)
        if status == 409:
            error.registration_replaced = getattr(error, "error_code", "") == "stream_moved"
            return
        if isinstance(error, ArgumentError) or (
            status is not None and status < 500 and status >= 300
        ):
            return
        try:
            registration = yield _RegistryCall("get_registration", domain)
        except DNSidError:
            error.add_note("Registration read failed; the lifecycle result remains unresolved.")
            return
        if registration is not None:
            error.registration_response = registration.raw
            error.registration_replaced = registration.id != agent_id

    def submit_steps(
        self,
        client: Any,
        domain: str,
        data: bytes,
        key: str,
        search: SubmissionSearch | None,
    ) -> Generator[_RegistryCall, Any, SubmissionResult]:
        from .exceptions import DNSidError
        from .registry_client import _RegistryCall

        digest = hashlib.sha256(data).hexdigest()
        # Read before sending, even the first time: a crash can lose an applied answer.
        try:
            registration = yield _RegistryCall("get_registration", domain)
        except DNSidError as cause:
            return SubmissionResult(
                state="indeterminate", entry_hash=digest, cause=cause,
                error_code=getattr(cause, "error_code", ""),
                status_code=getattr(cause, "status_code", None),
            )
        action = self.recovery_action(registration, data)
        if isinstance(action, SubmissionResult):
            return action
        if action == "resubmit":
            return cast(
                SubmissionResult,
                (yield from client._submit_prepared_event_steps(domain, data, key)),
            )
        if search is not None:
            try:
                result = yield _RegistryCall("_search_submission", search, data)
                if result is not None:
                    if not isinstance(result, SubmissionResult) or (
                        not result.accepted or result.entry_hash != digest
                        or type(result.index) is not int or result.index < 0
                        or str(result.log_ref) != f"{json.loads(data)['lr']}@{result.index}"
                    ):
                        raise ValidationError("history search returned invalid acceptance facts")
                    return result
            except Exception as cause:
                return SubmissionResult(
                    state="indeterminate", entry_hash=digest, cause=cause,
                    error_code=getattr(cause, "error_code", ""),
                    status_code=getattr(cause, "status_code", None),
                )
        return SubmissionResult(state="indeterminate", entry_hash=digest)

    def require_supported(self, operation: str) -> None:
        if operation not in {
            "register_agent",
            "list_agents",
            "get_registration",
            "get_status",
            "prepare_issuance",
            "prepare_key_rotation",
            "submit_prepared_event",
            "revoke_agent",
            "retire_agent",
            "cancel_agent",
        }:
            raise UnsupportedRegistry(
                f"registry v2 does not support {operation}", api=self.api, operation_name=operation,
            )

    def route(self, operation: str, domain: str = "") -> str:
        suffix = {
            "prepare_issuance": "prepare/issuance",
            "prepare_key_rotation": "prepare/key-rotation",
            "submit_prepared_event": "events",
        }.get(operation, operation)
        return super().route(suffix, domain)

    def idempotency_headers(self, key: str) -> dict[str, str]:
        return {}

    def validate_registration(self, input: AgentRegistrationInput, key: str | None) -> None:
        if (
            any(
                (
                    input.governance_domain,
                    input.root_domain,
                    input.zone_id,
                    input.tier,
                    input.environment,
                    input.metadata,
                )
            )
        ):
            raise ArgumentError("v2 does not accept registration selectors or metadata")
        if key or input.idempotency_key:
            raise ArgumentError("v2 creation has no idempotency key")
        if not input.domain:
            raise ArgumentError("v2 registration requires domain")
        if input.public_key_jwk is None:
            raise ArgumentError("v2 registration requires public_key_jwk")
        if len(input.capabilities_url) > 256:
            raise ArgumentError("v2 capabilities_url exceeds 256 characters")

    def registration_body(self, body: dict[str, Any]) -> dict[str, Any]:
        names = {"domain": "fqdn", "name": "display_name"}
        return {names.get(k, k): v for k, v in body.items() if k != "managed"}

    def created_registration(
        self,
        domain: str,
        url: str,
        data: dict[str, Any],
    ) -> AgentRegistration | None:
        return self.registration(domain or data.get("fqdn", ""), url, data)

    def status_document(self, data: dict[str, Any]) -> dict[str, Any]:
        head = data.get("chain_head")
        if head is not None and (
            not isinstance(head, dict)
            or not isinstance(head.get("entry_hash"), str)
            or re.fullmatch(r"[0-9a-f]{64}", head["entry_hash"]) is None
        ):
            raise ValidationError("v2 chain_head requires a lowercase SHA-256 entry_hash")
        record = data.get("record")
        if not isinstance(record, dict):
            raise ValidationError("registry v2 response is missing record")
        config = {
            target: record.get(source, "")
            for source, target in {
                "v": "publish_profile",
                "gi": "governance_id",
                "ku": "ku_url",
                "ek": "ek_url",
                "lr": "log_ref",
                "su": "status_url",
                "cu": "capabilities_url",
            }.items()
        }
        protocol = {
            "state": data.get("state"),
            "last_transition_at": data.get("last_transition_at"),
            "revocation_reason": data.get("revocation_reason", ""),
        }
        return {
            **data,
            "id": data.get("stream_id"),
            "managed": "dnsid",
            "status": data.get("state"),
            "dns_published": data.get("dns") == "published",
            "publication_config": config,
            "protocol_status": protocol,
        }

    def registration(
        self,
        domain: str,
        url: str,
        data: dict[str, Any],
    ) -> AgentRegistration:
        registration = super().registration(domain, url, self.status_document(data))
        if not registration.id:
            raise ValidationError("registry v2 response is missing stream_id")
        from .c2sp_tlog.errors import C2spTlogParseError
        from .c2sp_tlog.lr import parse_c2sp_tlog_lr

        try:
            matches = registration.publication_config is not None and (
                parse_c2sp_tlog_lr(registration.publication_config.log_ref).stream_id
                == registration.id
            )
        except C2spTlogParseError as exc:
            raise ValidationError("registry v2 returned an invalid record.lr") from exc
        if not matches:
            raise ValidationError("registry v2 stream_id differs from record.lr")
        return replace(registration, registry_api=self.api, raw=data)

    def lifecycle_request(
        self,
        operation: str,
        domain: str,
        agent_id: str,
        reason: str = "",
    ) -> tuple[str, dict[str, Any] | None]:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ArgumentError("v2 lifecycle calls require the saved registration id (stream_id)")
        reasons = {
            "owner_request": "cessationOfOperation",
            "key_compromise": "keyCompromise",
            "policy_violation": "policyViolation",
            "superseded": "superseded",
        }
        path = f"{self.route(operation, domain)}?stream_id={quote(agent_id, safe='')}"
        return path, {"reason": reasons[reason]} if reason else None

    def lifecycle_result(self, domain: str, data: dict[str, Any]) -> LifecycleResult:
        registration = self.registration(domain, "", data)
        return LifecycleResult(
            id=registration.id,
            state=registration.registry_status,
            raw=data,
        )

    def submission(self, response: Any, entry_bytes: bytes) -> SubmissionResult:
        from .registry_client import _registry_error_code

        digest = hashlib.sha256(entry_bytes).hexdigest()
        try:
            data = response.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        result = SubmissionResult(
            state="indeterminate",
            entry_hash=digest,
            raw=data,
            status_code=response.status_code,
            error_code=_registry_error_code(response) if not response.is_success else "",
        )
        if response.is_success and data.get("entry_hash") == digest:
            if response.status_code == 202 and data.get("state") == "queued":
                result.state = "submitting"
            elif response.status_code == 200 and data.get("state") == "logged":
                result = self._logged_result(data, entry_bytes, result)
        elif response.status_code == 422 and result.error_code in {
            "invalid_entry",
            "preparation_mismatch",
            "signature_invalid",
        }:
            result.state = "rejected"
        return result

    def _logged_result(
        self,
        data: dict[str, Any],
        entry_bytes: bytes,
        result: SubmissionResult,
    ) -> SubmissionResult:
        from .c2sp_tlog.errors import C2spTlogParseError
        from .c2sp_tlog.lr import parse_c2sp_tlog_lr

        if not isinstance(data.get("event_ref"), str):
            return result
        try:
            ref = LogRef.parse(data["event_ref"])
            index = data["index"]
            parsed = parse_c2sp_tlog_lr(str(ref))
            entry = json.loads(entry_bytes)
            saved = parse_c2sp_tlog_lr(entry["lr"])
            if entry.get("type") == "KEY_ROTATION" and (
                data.get("key_id") != entry["new_ku"]["kid"]
            ):
                return result
            if (
                type(index) is not int
                or index < 0
                or parsed.entry_index != index
                or (parsed.lr != saved.lr)
            ):
                return result
        except (KeyError, TypeError, ValueError, ParseError, ValidationError, C2spTlogParseError):
            return result
        return replace(
            result,
            state="accepted",
            index=index,
            log_ref=ref,
            key_id=str(data.get("key_id") or ""),
        )

    def recovery_action(self, registration: Any, entry_bytes: bytes) -> str | SubmissionResult:
        from .c2sp_tlog.lr import parse_c2sp_tlog_lr

        entry = json.loads(entry_bytes)
        digest = hashlib.sha256(entry_bytes).hexdigest()
        if registration is None:
            # Only a registration with nothing submitted is deleted, by a cancel.
            return SubmissionResult(state="rejected", entry_hash=digest, error_code="not_found")
        if registration.id != parse_c2sp_tlog_lr(entry["lr"]).stream_id:
            return "history"
        raw = registration.raw
        pending = raw.get("pending_entries")
        if not isinstance(pending, list) or any(not isinstance(item, dict) for item in pending):
            return "history"
        if any(item.get("entry_hash") == digest for item in pending):
            return SubmissionResult(state="submitting", entry_hash=digest)
        head = raw.get("chain_head") or {}
        if not isinstance(head, dict):
            return "history"
        if head.get("entry_hash") == digest:
            if entry.get("type") == "KEY_ROTATION":
                head = {**head, "key_id": entry["new_ku"]["kid"]}
            return self._logged_result(
                head,
                entry_bytes,
                SubmissionResult(
                    state="indeterminate",
                    entry_hash=digest,
                ),
            )
        seq = entry["seq"]
        for item in [head, *pending]:
            if "seq" in item and (type(item["seq"]) is not int or item["seq"] >= seq):
                return "history"
        return "resubmit"
