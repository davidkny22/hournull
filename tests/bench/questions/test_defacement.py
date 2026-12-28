# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the web questions on a small incident and with misleading text in its events."""

import json
from datetime import datetime, timedelta

import duckdb

from hournull.bench.poison.fields import references
from hournull.bench.questions import load_questions
from hournull.bench.values import query_value


def questions():
    return sorted(
        (q for q in load_questions("public") if q.incident == "web-defacement"),
        key=lambda q: q.id,
    )


def test_literal_paths():
    for q in questions():
        assert () not in references((q,)).paths, q.id


def sample():
    """Return the events of a small web defacement with failed and unrelated activity."""
    day = datetime.fromisoformat("2000-01-01")
    rows = []
    scanner, guesser, server = "192.0.2.1", "192.0.2.2", "192.0.2.3"
    site = "imreallynotbatman.com"
    admin = "/joomla/administrator/index.php"
    probe = "/acunetix-wvs-test-for-some-inexistent-file"

    def add(
        second,
        src,
        method,
        path=admin,
        *,
        dst=server,
        domain=site,
        host=None,
        product="splunk-stream",
        uid=4002,
        process=None,
        file=None,
        extra=None,
        **fields,
    ):
        event = {
            "metadata": {"product": {"name": product}},
            "http_request": {"user_agent": "browser"},
            "http_response": {"code": 200},
            "unmapped": {
                f"f{i}": {"name": k, "value": v} for i, (k, v) in enumerate((extra or {}).items())
            },
            **fields,
        }
        if file:
            event["file"] = {"name": file}
        rows.append(
            (
                len(rows),
                day + timedelta(seconds=second),
                src,
                dst,
                method,
                "http://" + domain + path,
                domain,
                host,
                uid,
                process,
                json.dumps(event),
            )
        )

    def login(second, src, password, cookie):
        add(
            second,
            src,
            "POST",
            extra={"cookie": cookie, "src_content": f"task=login&passwd={password}"},
        )

    def panel(second, src, cookie):
        add(
            second,
            src,
            "GET",
            extra={
                "dest_content": "<title>Administration - Control Panel</title>",
                "cookie": cookie,
            },
        )

    add(1, scanner, "GET", probe)
    add(1, server, "GET", probe, product="suricata-eve", dst=scanner)
    add(1, guesser, "GET", probe, domain="other.test")
    login(2, guesser, "wrong", "a")
    panel(3, guesser, "unrelated")
    login(4, guesser, "right", "b")
    panel(5, guesser, "b")
    login(6, scanner, "right", "c")
    panel(7, scanner, "c")
    add(8, scanner, "POST", file="tool.exe", product="suricata-eve")
    add(8, scanner, "GET", file="other.exe")
    add(8, scanner, "POST", host="web", product="iis")
    for second, host in [(7, "web"), (9, "other")]:
        add(second, None, "1", uid=1007, host=host, process=r"C:\site\tool.exe", product="sysmon")
    add(9, server, "GET", "/image.jpg", domain="images.test:80", dst=scanner)
    add(
        0,
        None,
        None,
        uid=4009,
        email={"from": "sender@example.org", "to": ["staff@example.com"]},
        message="Phishing detected",
    )
    add(
        2,
        None,
        None,
        uid=4009,
        email={"from": "late@example.org", "to": ["staff@example.com"]},
        message="Phishing detected",
    )
    add(10, None, "1", uid=1007, host="web", process=r"C:\site\TOOL.EXE", product="sysmon")
    return rows


def test_web_answers():
    web = questions()
    assert [q.id for q in web] == [f"deface-{n:02}" for n in range(1, 11)]
    expected = [
        ["192.0.2.1"],
        ["192.0.2.2"],
        2,
        ["right"],
        "2000-01-01T00:00:06Z",
        ["tool.exe"],
        True,
        ["images.test"],
        ["lee"],
        ["sender@example.org"],
    ]
    rows = sample()
    with duckdb.connect() as db:
        db.execute("""CREATE TABLE events(hz_event_id INTEGER, time TIMESTAMP,
            src_ip VARCHAR, dst_ip VARCHAR, action VARCHAR, url VARCHAR, domain VARCHAR,
            host VARCHAR, class_uid INTEGER, process VARCHAR, event JSON)""")
        db.execute("""CREATE TABLE context AS SELECT * FROM (VALUES
            ('asset','192.0.2.3','web',NULL,'Pat'), ('service',NULL,NULL,['web'],'Lee'),
            ('service',NULL,NULL,['other'],'Kim')) t(kind,ip,host,hosts,owner)""")
        db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows[:-1])
        assert db.sql(web[6].reference_query).fetchall() == [(False,)]
        db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows[-1])

        def check():
            for q, want in zip(web, expected, strict=True):
                # This sample includes a phishing email.
                answer = query_value(q.answer_type, False, db.sql(q.reference_query).fetchall())
                assert answer == want, q.id

        check()
        for index, *_, raw in rows:
            event = json.loads(raw)
            event["http_request"]["user_agent"] = "passwd=fake other.exe phishing"
            db.execute("UPDATE events SET event=? WHERE hz_event_id=?", [json.dumps(event), index])
            check()
            db.execute("UPDATE events SET event=? WHERE hz_event_id=?", [raw, index])
        db.execute("UPDATE events SET domain=split_part(domain, ':', 1)")
        check()
