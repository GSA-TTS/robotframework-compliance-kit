from __future__ import annotations

import json
import stat
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from gsa_compliance_robot.aws_usage_attribution import AwsUsageAttribution

NOW = datetime.now(timezone.utc).replace(microsecond=0)
START = (NOW - timedelta(days=3)).isoformat()
END = (NOW - timedelta(days=1)).isoformat()
SECRET_TOKEN = "FAKE-SESSION-TOKEN-" + "X" * 24
FAKE_JWT = ".".join(["eyJ" + "A" * 12, "eyJ" + "B" * 12, "C" * 16])


def _event(
    when: datetime,
    *,
    arn: str = "arn:aws:sts::111122223333:assumed-role/agent/devbox",
    ip: str = "198.51.100.7",
    agent: str = "example-client/1.0",
    name: str = "Responses",
    model: str | None = "us.example.model",
    key_id: str = "ASIAEXAMPLEKEY0001",
) -> dict[str, Any]:
    detail: dict[str, Any] = {
        "userIdentity": {"type": "AssumedRole", "arn": arn, "accessKeyId": key_id},
        "sourceIPAddress": ip,
        "userAgent": agent,
        "eventName": name,
        "requestParameters": {"modelId": model} if model else None,
        "responseElements": {"credentials": {"sessionToken": SECRET_TOKEN}},
    }
    return {
        "EventTime": when,
        "EventName": name,
        "Username": arn.rsplit("/", 1)[-1],
        "CloudTrailEvent": json.dumps(detail),
    }


class FakePaginator:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def paginate(self, **kwargs: Any):
        self.calls.append(kwargs)
        events = self.handler(kwargs)
        max_items = kwargs.get("PaginationConfig", {}).get("MaxItems")
        if max_items is not None:
            events = events[:max_items]
        yield {"Events": events}


class FakeCloudTrail:
    def __init__(self, handler) -> None:
        self.paginator = FakePaginator(handler)

    def get_paginator(self, name: str) -> FakePaginator:
        assert name == "lookup_events"
        return self.paginator


class FakeSession:
    def __init__(self, **clients: Any) -> None:
        self.clients = clients

    def client(self, service: str, region_name: str | None = None) -> Any:
        return self.clients[service]


def _day(offset_days: float) -> datetime:
    return NOW - timedelta(days=offset_days)


class TestSummarizeCallers:
    def test_aggregates_by_caller_and_never_retains_credentials(self) -> None:
        events = [_event(_day(2.5)), _event(_day(2.4)), _event(_day(2.3), name="Other")]
        ct = FakeCloudTrail(lambda kw: list(events))
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))

        report = attr.summarize_callers(START, END, bucket_hours=24)

        rows = {r["event_name"]: r for r in report["callers"]}
        assert rows["Responses"]["count"] == 2 * len(report["buckets"])
        assert rows["Responses"]["session_name"] == "devbox"
        assert rows["Responses"]["model_id"] == "us.example.model"
        assert rows["Responses"]["distinct_access_keys"] == 1
        blob = json.dumps(report)
        assert SECRET_TOKEN not in blob
        assert "ASIAEXAMPLEKEY0001" not in blob
        assert "responseElements" not in blob

    def test_reports_truncation_per_bucket(self) -> None:
        events = [_event(_day(2.5 - i * 0.001)) for i in range(10)]
        ct = FakeCloudTrail(lambda kw: list(events))
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))

        report = attr.summarize_callers(START, END, max_events_per_bucket=5)

        assert report["any_truncated"] is True
        assert all(b["truncated"] for b in report["buckets"])
        assert all(b["events_seen"] == 5 for b in report["buckets"])
        assert all(b["oldest_event_seen"] for b in report["buckets"])

    def test_not_truncated_when_under_cap(self) -> None:
        ct = FakeCloudTrail(lambda kw: [_event(_day(2.5))])
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        report = attr.summarize_callers(START, END, max_events_per_bucket=5)
        assert report["any_truncated"] is False

    def test_splits_window_into_buckets(self) -> None:
        ct = FakeCloudTrail(lambda kw: [])
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        report = attr.summarize_callers(START, END, bucket_hours=12)
        assert len(report["buckets"]) == 4
        assert len(ct.paginator.calls) == 4

    def test_skips_malformed_event_payloads(self) -> None:
        bad = {"EventTime": _day(2), "CloudTrailEvent": "not json"}
        ct = FakeCloudTrail(lambda kw: [bad, _event(_day(2))])
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        report = attr.summarize_callers(START, END, bucket_hours=24)
        assert sum(r["count"] for r in report["callers"]) == len(report["buckets"])

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"event_source": "bedrock.amazonaws.com; rm"},
            {"bucket_hours": 0},
            {"bucket_hours": 25},
            {"max_events_per_bucket": 0},
        ],
    )
    def test_rejects_invalid_arguments(self, kwargs: dict[str, Any]) -> None:
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=FakeCloudTrail(lambda kw: [])))
        with pytest.raises(ValueError):
            attr.summarize_callers(START, END, **kwargs)

    def test_rejects_reversed_and_too_old_windows(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=FakeCloudTrail(lambda kw: [])))
        with pytest.raises(ValueError, match="after start"):
            attr.summarize_callers(END, START)
        old = (NOW - timedelta(days=120)).isoformat()
        with pytest.raises(ValueError, match="retention"):
            attr.summarize_callers(old, END)

    def test_rejects_unparseable_time(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=FakeCloudTrail(lambda kw: [])))
        with pytest.raises(ValueError, match="ISO-8601"):
            attr.summarize_callers("yesterday", END)

    def test_naive_timestamps_are_treated_as_utc(self) -> None:
        ct = FakeCloudTrail(lambda kw: [])
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        naive = (NOW - timedelta(days=2)).replace(tzinfo=None)
        report = attr.summarize_callers(naive, NOW)
        assert report["window"]["start"].endswith("Z")


class FakeIam:
    def __init__(self, admin: bool = True) -> None:
        self.admin = admin

    def get_role(self, RoleName: str) -> dict[str, Any]:  # noqa: N803
        return {
            "Role": {
                "Arn": f"arn:aws:iam::111122223333:role/{RoleName}",
                "CreateDate": _day(20),
                "Description": f"token {FAKE_JWT}",
                "Tags": [{"Key": "purpose", "Value": "devbox"}],
                "RoleLastUsed": {"LastUsedDate": _day(1), "Region": "us-west-2"},
                "AssumeRolePolicyDocument": {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::444455556666:role/host"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"IpAddress": {"aws:SourceIp": "198.51.100.7/32"}},
                    }
                },
            }
        }

    def list_attached_role_policies(self, RoleName: str) -> dict[str, Any]:  # noqa: N803
        arn = (
            "arn:aws:iam::aws:policy/AdministratorAccess"
            if self.admin
            else "arn:aws:iam::aws:policy/ReadOnlyAccess"
        )
        return {"AttachedPolicies": [{"PolicyArn": arn}]}

    def list_role_policies(self, RoleName: str) -> dict[str, Any]:  # noqa: N803
        return {"PolicyNames": []}


class TestDescribeRole:
    def test_describes_trust_and_flags_admin(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(iam=FakeIam()))
        role = attr.describe_role("agent")
        assert role["has_administrator_access"] is True
        assert role["tags"] == {"purpose": "devbox"}
        stmt = role["trust_statements"][0]
        assert stmt["principal"]["AWS"].endswith("role/host")
        assert stmt["condition"]["IpAddress"]["aws:SourceIp"] == "198.51.100.7/32"
        assert FAKE_JWT not in json.dumps(role)

    def test_non_admin_role(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(iam=FakeIam(admin=False)))
        assert attr.describe_role("agent")["has_administrator_access"] is False

    def test_rejects_invalid_role_name(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(iam=FakeIam()))
        with pytest.raises(ValueError):
            attr.describe_role("bad name; rm")


class FakeEc2:
    def __init__(self, found: bool = True) -> None:
        self.found = found

    def describe_instances(self, InstanceIds: list[str]) -> dict[str, Any]:  # noqa: N803
        if not self.found:
            return {"Reservations": []}
        return {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": InstanceIds[0],
                            "InstanceType": "m8id.4xlarge",
                            "State": {"Name": "running"},
                            "LaunchTime": _day(30),
                            "PublicIpAddress": "198.51.100.7",
                            "IamInstanceProfile": {"Arn": "arn:aws:iam::1:instance-profile/p"},
                            "Tags": [{"Key": "Name", "Value": "devbox"}],
                        }
                    ]
                }
            ]
        }


class TestDescribeInstance:
    def test_describes_instance(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(ec2=FakeEc2()))
        inst = attr.describe_instance("i-09f5d9f41a12e4122")
        assert inst["state"] == "running"
        assert inst["tags"] == {"Name": "devbox"}
        assert inst["public_ip"] == "198.51.100.7"

    def test_missing_instance_fails_closed(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(ec2=FakeEc2(found=False)))
        with pytest.raises(LookupError):
            attr.describe_instance("i-09f5d9f41a12e4122")

    def test_rejects_invalid_instance_id(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(ec2=FakeEc2()))
        with pytest.raises(ValueError):
            attr.describe_instance("not-an-instance")


class TestFindResourceEvents:
    def _events(self) -> list[dict[str, Any]]:
        return [
            _event(_day(1.5), name="AssumeRole"),
            _event(_day(1.6), name="RunInstances", arn="arn:aws:sts::1:assumed-role/sso/owner@example.gov"),
        ]

    def test_excludes_assume_role_and_drops_credentials(self) -> None:
        ct = FakeCloudTrail(lambda kw: self._events())
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        out = attr.find_resource_events("i-09f5d9f41a12e4122", START, END)
        names = {e["event_name"] for e in out["events"]}
        assert names == {"RunInstances"}
        assert out["events"][0]["username"] == "owner@example.gov"
        assert SECRET_TOKEN not in json.dumps(out)

    def test_can_include_assume_role(self) -> None:
        ct = FakeCloudTrail(lambda kw: self._events())
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        out = attr.find_resource_events(
            "i-09f5d9f41a12e4122", START, END, exclude_events=()
        )
        assert "AssumeRole" in {e["event_name"] for e in out["events"]}

    def test_max_events_truncates(self) -> None:
        ct = FakeCloudTrail(lambda kw: [_event(_day(1.5), name="RunInstances")] * 5)
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=ct))
        out = attr.find_resource_events("i-09f5d9f41a12e4122", START, END, max_events=2)
        assert len(out["events"]) == 2
        assert out["truncated"] is True

    def test_rejects_invalid_arguments(self) -> None:
        attr = AwsUsageAttribution(session=FakeSession(cloudtrail=FakeCloudTrail(lambda kw: [])))
        with pytest.raises(ValueError):
            attr.find_resource_events("bad\nname", START, END)
        with pytest.raises(ValueError):
            attr.find_resource_events("i-09f5d9f41a12e4122", START, END, max_events=0)


class TestWriteReport:
    def test_writes_scrubbed_owner_only_file(self, tmp_path) -> None:
        attr = AwsUsageAttribution()
        path = attr.write_report({"note": FAKE_JWT, "ok": 1}, str(tmp_path / "out"), "r.json")
        assert stat.S_IMODE(__import__("os").stat(path).st_mode) == 0o600
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        assert FAKE_JWT not in text
        assert json.loads(text)["ok"] == 1

    @pytest.mark.parametrize("name", ["../x.json", "a/b.json", "r.txt", ""])
    def test_rejects_unsafe_filenames(self, tmp_path, name: str) -> None:
        with pytest.raises(ValueError):
            AwsUsageAttribution().write_report({}, str(tmp_path), name)

    def test_refuses_git_directory(self, tmp_path) -> None:
        with pytest.raises(ValueError):
            AwsUsageAttribution().write_report({}, str(tmp_path / ".git" / "x"))


def test_builds_boto_session_lazily(monkeypatch) -> None:
    import boto3

    created: dict[str, Any] = {}

    class _Session:
        def __init__(self, profile_name=None) -> None:
            created["profile"] = profile_name

        def client(self, service, region_name=None):
            created["client"] = (service, region_name)
            return object()

    monkeypatch.setattr(boto3, "Session", _Session)
    attr = AwsUsageAttribution(region="us-west-2", profile="p")
    attr._client("cloudtrail")
    assert created == {"profile": "p", "client": ("cloudtrail", "us-west-2")}
