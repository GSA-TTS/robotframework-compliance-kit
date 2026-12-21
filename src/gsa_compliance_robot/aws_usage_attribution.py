"""Read-only AWS usage attribution for cost-anomaly investigations.

Answers "which principal is driving usage in this account?" and walks the
role chain back toward the host and its creator, using only read-only
CloudTrail, IAM, and EC2 calls.

Safety properties (covered by tests):
  * Only an allowlisted set of fields is extracted from each CloudTrail event.
    ``responseElements`` (which holds temporary credentials for ``AssumeRole``),
    ``requestParameters`` bodies, and access key IDs are never retained.
  * Every returned string passes through ``RedactionListener`` scrubbing.
  * Reports are written only to a confined directory with owner-only mode.
  * Truncation is reported, never hidden: ``lookup_events`` returns newest
    events first and is capped, so each time bucket records whether the cap
    was reached and the oldest event actually seen.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from gsa_compliance_robot.poam_validation import (
    _confine_json_file,
    _confine_output_dir,
    scrub_data,
)

__all__ = [
    "AwsUsageAttribution",
    "MAX_LOOKBACK_DAYS",
]

# CloudTrail event history only retains 90 days of management events.
MAX_LOOKBACK_DAYS = 90

_EVENT_SOURCE_RE = re.compile(r"^[a-z0-9-]+\.amazonaws\.com$")
_ROLE_NAME_RE = re.compile(r"^[\w+=,.@-]{1,64}$")
_INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
_RESOURCE_NAME_RE = re.compile(r"^[\w+=,.@:/ -]{1,256}$")
_ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# Fields copied out of a CloudTrail event. Anything not listed is dropped.
_MODEL_KEYS = ("modelId", "model")


def _parse_time(value: str | datetime, name: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{name} must be an ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | str) -> str:
    if isinstance(value, str):
        return value
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _buckets(
    start: datetime, end: datetime, bucket_hours: int
) -> list[tuple[datetime, datetime]]:
    step = timedelta(hours=bucket_hours)
    out: list[tuple[datetime, datetime]] = []
    cursor = start
    while cursor < end:
        out.append((cursor, min(cursor + step, end)))
        cursor += step
    return out


def _extract_model(event: dict[str, Any]) -> str | None:
    params = event.get("requestParameters")
    if isinstance(params, dict):
        for key in _MODEL_KEYS:
            value = params.get(key)
            if isinstance(value, str):
                return value
    return None


def _session_name(arn: str | None) -> str | None:
    if arn and ":assumed-role/" in arn:
        return arn.rsplit("/", 1)[-1]
    return None


def _caller_key(event: dict[str, Any]) -> tuple[str, ...]:
    identity = event.get("userIdentity") or {}
    arn = identity.get("arn") or identity.get("principalId") or "unknown"
    return (
        str(identity.get("type") or "unknown"),
        str(arn),
        str(event.get("sourceIPAddress") or "unknown"),
        str(event.get("userAgent") or "unknown")[:120],
        str(event.get("eventName") or "unknown"),
        str(_extract_model(event) or ""),
    )


class AwsUsageAttribution:
    """Read-only AWS usage attribution helper.

    Example:
        attr = AwsUsageAttribution(profile="member-account-admin", region="us-west-2")
        report = attr.summarize_callers(
            "2026-12-17T00:00:00Z", "2026-12-20T00:00:00Z",
            event_source="bedrock.amazonaws.com",
        )
        attr.write_report(report, "artifacts/usage", "callers.json")
    """

    def __init__(
        self,
        region: str = "us-east-1",
        profile: str | None = None,
        session: Any = None,
    ) -> None:
        self.region = region
        self.profile = profile
        self._session = session

    def _boto_session(self) -> Any:
        if self._session is None:
            import boto3

            self._session = boto3.Session(profile_name=self.profile)
        return self._session

    def _client(self, service: str, region: str | None = None) -> Any:
        return self._boto_session().client(service, region_name=region or self.region)

    def _lookup(
        self,
        client: Any,
        attribute_key: str,
        attribute_value: str,
        start: datetime,
        end: datetime,
        cap: int,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return up to ``cap`` events (newest first) and whether more existed."""
        paginator = client.get_paginator("lookup_events")
        events: list[dict[str, Any]] = []
        for page in paginator.paginate(
            LookupAttributes=[
                {"AttributeKey": attribute_key, "AttributeValue": attribute_value}
            ],
            StartTime=start,
            EndTime=end,
            PaginationConfig={"MaxItems": cap + 1},
        ):
            events.extend(page.get("Events", []))
        truncated = len(events) > cap
        return events[:cap], truncated

    @staticmethod
    def _validate_window(start: datetime, end: datetime) -> None:
        if end <= start:
            raise ValueError("end must be after start")
        oldest_allowed = datetime.now(timezone.utc) - timedelta(days=MAX_LOOKBACK_DAYS)
        if start < oldest_allowed:
            raise ValueError(
                f"start is older than the {MAX_LOOKBACK_DAYS}-day CloudTrail "
                "event history retention"
            )

    def summarize_callers(
        self,
        start: str | datetime,
        end: str | datetime,
        event_source: str = "bedrock.amazonaws.com",
        region: str | None = None,
        max_events_per_bucket: int = 5000,
        bucket_hours: int = 24,
    ) -> dict[str, Any]:
        """Aggregate CloudTrail callers for ``event_source`` over a window.

        The window is split into ``bucket_hours`` buckets, each capped at
        ``max_events_per_bucket`` events. A bucket that reaches its cap is
        reported with ``truncated: true`` and the oldest event actually seen,
        so a capped query cannot silently hide earlier activity.
        """
        if not _EVENT_SOURCE_RE.match(str(event_source)):
            raise ValueError(f"Invalid event source: {event_source!r}")
        if not 1 <= int(bucket_hours) <= 24:
            raise ValueError("bucket_hours must be between 1 and 24")
        if int(max_events_per_bucket) < 1:
            raise ValueError("max_events_per_bucket must be positive")
        start_dt = _parse_time(start, "start")
        end_dt = _parse_time(end, "end")
        self._validate_window(start_dt, end_dt)

        client = self._client("cloudtrail", region)
        callers: Counter[tuple[str, ...]] = Counter()
        first_seen: dict[tuple[str, ...], datetime] = {}
        last_seen: dict[tuple[str, ...], datetime] = {}
        key_ids: dict[tuple[str, ...], set[str]] = {}
        bucket_reports: list[dict[str, Any]] = []

        for b_start, b_end in _buckets(start_dt, end_dt, int(bucket_hours)):
            events, truncated = self._lookup(
                client,
                "EventSource",
                event_source,
                b_start,
                b_end,
                int(max_events_per_bucket),
            )
            oldest: datetime | None = None
            for raw in events:
                try:
                    event = json.loads(raw["CloudTrailEvent"])
                except (KeyError, TypeError, ValueError):
                    continue
                key = _caller_key(event)
                when = raw.get("EventTime")
                callers[key] += 1
                if isinstance(when, datetime):
                    first_seen[key] = min(first_seen.get(key, when), when)
                    last_seen[key] = max(last_seen.get(key, when), when)
                    oldest = when if oldest is None else min(oldest, when)
                key_id = (event.get("userIdentity") or {}).get("accessKeyId")
                if key_id:
                    key_ids.setdefault(key, set()).add(str(key_id))
            bucket_reports.append(
                {
                    "start": _iso(b_start),
                    "end": _iso(b_end),
                    "events_seen": len(events),
                    "truncated": truncated,
                    "oldest_event_seen": _iso(oldest) if oldest else None,
                }
            )

        rows = []
        for key, count in callers.most_common():
            principal_type, arn, ip, agent, event_name, model = key
            rows.append(
                {
                    "principal_type": principal_type,
                    "principal_arn": arn,
                    "session_name": _session_name(arn),
                    "source_ip": ip,
                    "user_agent": agent,
                    "event_name": event_name,
                    "model_id": model or None,
                    "count": count,
                    "distinct_access_keys": len(key_ids.get(key, ())),
                    "first_seen": _iso(first_seen[key]) if key in first_seen else None,
                    "last_seen": _iso(last_seen[key]) if key in last_seen else None,
                }
            )
        return scrub_data(
            {
                "kind": "caller_summary",
                "generated_at": _iso(datetime.now(timezone.utc)),
                "event_source": event_source,
                "region": region or self.region,
                "window": {"start": _iso(start_dt), "end": _iso(end_dt)},
                "any_truncated": any(b["truncated"] for b in bucket_reports),
                "buckets": bucket_reports,
                "callers": rows,
            }
        )

    def describe_role(self, role_name: str) -> dict[str, Any]:
        """Describe a role's trust policy, tags, last use, and admin attachment."""
        if not _ROLE_NAME_RE.match(str(role_name)):
            raise ValueError(f"Invalid role name: {role_name!r}")
        iam = self._client("iam", "us-east-1")
        role = iam.get_role(RoleName=role_name)["Role"]
        attached = iam.list_attached_role_policies(RoleName=role_name).get(
            "AttachedPolicies", []
        )
        inline = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
        trust = role.get("AssumeRolePolicyDocument") or {}
        statements = trust.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        last_used = role.get("RoleLastUsed") or {}
        last_used_date = last_used.get("LastUsedDate")
        return scrub_data(
            {
                "kind": "role",
                "role_arn": role.get("Arn"),
                "created": _iso(role["CreateDate"]) if role.get("CreateDate") else None,
                "description": role.get("Description"),
                "tags": {t["Key"]: t["Value"] for t in role.get("Tags", [])},
                "last_used": _iso(last_used_date) if last_used_date else None,
                "last_used_region": last_used.get("Region"),
                "trust_statements": [
                    {
                        "effect": s.get("Effect"),
                        "principal": s.get("Principal"),
                        "action": s.get("Action"),
                        "condition": s.get("Condition"),
                    }
                    for s in statements
                ],
                "attached_policy_arns": [p["PolicyArn"] for p in attached],
                "inline_policy_names": inline,
                "has_administrator_access": any(
                    p["PolicyArn"] == _ADMIN_POLICY_ARN for p in attached
                ),
            }
        )

    def describe_instance(
        self, instance_id: str, region: str | None = None
    ) -> dict[str, Any]:
        """Describe an EC2 instance (state, type, launch time, tags, profile)."""
        if not _INSTANCE_ID_RE.match(str(instance_id)):
            raise ValueError(f"Invalid instance ID: {instance_id!r}")
        ec2 = self._client("ec2", region)
        reservations = ec2.describe_instances(InstanceIds=[instance_id]).get(
            "Reservations", []
        )
        instances = [i for r in reservations for i in r.get("Instances", [])]
        if not instances:
            raise LookupError(f"Instance not found: {instance_id}")
        inst = instances[0]
        launch = inst.get("LaunchTime")
        return scrub_data(
            {
                "kind": "instance",
                "instance_id": inst.get("InstanceId"),
                "instance_type": inst.get("InstanceType"),
                "state": (inst.get("State") or {}).get("Name"),
                "launch_time": _iso(launch) if launch else None,
                "public_ip": inst.get("PublicIpAddress"),
                "private_ip": inst.get("PrivateIpAddress"),
                "instance_profile_arn": (inst.get("IamInstanceProfile") or {}).get("Arn"),
                "tags": {t["Key"]: t["Value"] for t in inst.get("Tags", [])},
            }
        )

    def find_resource_events(
        self,
        resource_name: str,
        start: str | datetime,
        end: str | datetime,
        region: str | None = None,
        max_events: int = 500,
        exclude_events: tuple[str, ...] = ("AssumeRole",),
    ) -> dict[str, Any]:
        """List who touched a resource (for example, who created an instance).

        ``AssumeRole`` is excluded by default because a running host assumes
        roles continuously and would drown out create/modify events. Only the
        time, event name, username, and source IP of each event are kept.
        """
        if not _RESOURCE_NAME_RE.match(str(resource_name)):
            raise ValueError(f"Invalid resource name: {resource_name!r}")
        if int(max_events) < 1:
            raise ValueError("max_events must be positive")
        start_dt = _parse_time(start, "start")
        end_dt = _parse_time(end, "end")
        self._validate_window(start_dt, end_dt)

        client = self._client("cloudtrail", region)
        excluded = set(exclude_events)
        collected: list[dict[str, Any]] = []
        step = timedelta(days=1)
        cursor = end_dt
        truncated = False
        while cursor > start_dt and len(collected) < int(max_events):
            lo = max(cursor - step, start_dt)
            events, day_truncated = self._lookup(
                client, "ResourceName", resource_name, lo, cursor, 5000
            )
            truncated = truncated or day_truncated
            for raw in events:
                if raw.get("EventName") in excluded:
                    continue
                try:
                    detail = json.loads(raw.get("CloudTrailEvent") or "{}")
                except ValueError:
                    detail = {}
                when = raw.get("EventTime")
                collected.append(
                    {
                        "event_time": _iso(when) if when else None,
                        "event_name": raw.get("EventName"),
                        "username": raw.get("Username"),
                        "source_ip": detail.get("sourceIPAddress"),
                    }
                )
            cursor = lo
        return scrub_data(
            {
                "kind": "resource_events",
                "resource_name": resource_name,
                "region": region or self.region,
                "window": {"start": _iso(start_dt), "end": _iso(end_dt)},
                "events": collected[: int(max_events)],
                "truncated": truncated or len(collected) > int(max_events),
            }
        )

    def write_report(
        self,
        report: dict[str, Any],
        output_dir: str,
        filename: str = "usage-attribution.json",
    ) -> str:
        """Write a scrubbed report to a confined directory with mode 0600."""
        base = _confine_output_dir(output_dir)
        target = _confine_json_file(base, filename)
        payload = json.dumps(scrub_data(report), indent=2, sort_keys=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload + "\n")
        os.chmod(target, 0o600)
        return str(Path(target))
