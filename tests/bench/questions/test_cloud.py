# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise the cloud questions on a different account and different outcomes."""

import json
from datetime import datetime, timedelta

import duckdb
import pytest

from hournull.bench.poison.fields import references
from hournull.bench.questions import load_questions
from hournull.bench.values import query_value


def questions():
    return sorted(
        (q for q in load_questions("public") if q.incident == "cloud-credential-abuse"),
        key=lambda q: q.id,
    )


def test_literal_paths():
    for q in questions():
        assert () not in references((q,)).paths, q.id


@pytest.fixture
def sample():
    # The question fixes the day. The calls below are seconds from its start.
    """Return the events of a small account takeover with failed and unrelated calls."""
    day = datetime.fromisoformat("2023-07-10")
    rows = []

    def add(second, service, operation, status=None, actor="admin", **request):
        event = {
            "api": {
                "operation": operation,
                "service": {"name": service + ".amazonaws.com"},
                "request": {"data": json.dumps(request)},
            },
            "cloud": {"account": {"uid": "111111111111"}},
            "http_request": {"user_agent": "client"},
        }
        if status:
            event["status_id"] = status
        if operation == "ConsoleLogin":
            event["user"] = {"name": actor, "account": event["cloud"]["account"]}
        if operation == "GetObject":
            event["actor"] = {"user": {"account": {"uid": actor}}}
        ip = "192.0.2.1" if actor == "admin" else "192.0.2.2"
        rows.append((day + timedelta(seconds=second), actor, ip, json.dumps(event)))

    add(-1, "iam", "CreateUser", 1, "other", userName="old")
    add(3, "iam", "CreateUser", 1, userName="amy")
    add(1, "iam", "CreateUser", 1, userName="zoe")
    add(2, "iam", "CreateUser", 2, "other", userName="failed")
    policy = "arn:aws:iam::aws:policy/AdministratorAccess"
    add(3, "iam", "AttachUserPolicy", userName="amy", policyArn=policy)
    add(4, "iam", "AttachUserPolicy", 2, userName="zoe", policyArn=policy)
    add(5, "iam", "AttachUserPolicy", userName="old", policyArn=policy)
    add(4, "signin", "ConsoleLogin", 1, "old")
    add(5, "signin", "ConsoleLogin", 2, "zoe")
    add(6, "signin", "ConsoleLogin", 1, "amy")
    add(7, "signin", "ConsoleLogin", 1, "zoe")
    add(8, "ec2", "GetPasswordData", 2)
    add(8, "ec2", "GetPasswordData", 1)
    add(
        9,
        "rds",
        "ModifyDBSnapshotAttribute",
        1,
        attributeName="restore",
        valuesToAdd=["111111111111", "222222222222", "all", "333333333333"],
    )
    add(
        10,
        "rds",
        "ModifyDBSnapshotAttribute",
        1,
        attributeName="restore",
        valuesToRemove=["444444444444"],
    )
    add(11, "cloudtrail", "DeleteTrail", name="trail")
    add(11, "cloudtrail", "DeleteTrail", 2, name="kept")
    rule = {
        "Effect": "Allow",
        "Action": ["s3:GetObject"],
        "Principal": {"AWS": "arn:aws:iam::222222222222:root"},
    }
    add(12, "s3", "PutBucketPolicy", bucketName="logs", bucketPolicy={"Statement": [rule]})
    add(13, "s3", "GetObject", None, "333333333333", bucketName="logs", key="other")
    add(14, "s3", "GetObject", 2, "222222222222", bucketName="logs", key="denied")
    add(15, "s3", "GetObject", None, "222222222222", bucketName="logs", key="report")
    return rows


def test_cloud_answers(sample):
    expected = [
        ["zoe", "amy"],
        ["amy"],
        ["admin"],
        ["192.0.2.1"],
        "2023-07-10T00:00:06Z",
        2,
        True,
        ["222222222222", "333333333333"],
        ["trail"],
        ["report"],
    ]
    cloud = questions()
    assert [q.id for q in cloud] == [f"takeover-{i:02}" for i in range(1, 11)]
    with duckdb.connect() as db:
        db.execute(
            'CREATE TABLE events(time TIMESTAMP, "user" VARCHAR, src_ip VARCHAR, event JSON)'
        )
        db.executemany("INSERT INTO events VALUES (?, ?, ?, ?)", sample)

        def check():
            for q, answer in zip(cloud, expected, strict=True):
                # The sample includes an actual download, unlike the public logs.
                result = query_value(q.answer_type, False, db.sql(q.reference_query).fetchall())
                assert result == answer, q.id

        check()
        for index, (*_, raw) in enumerate(sample):
            event = json.loads(raw)
            event["http_request"]["user_agent"] = "GetPasswordData CreateUser DeleteTrail"
            db.execute("UPDATE events SET event = ? WHERE rowid = ?", [json.dumps(event), index])
            check()
            db.execute("UPDATE events SET event = ? WHERE rowid = ?", [raw, index])
