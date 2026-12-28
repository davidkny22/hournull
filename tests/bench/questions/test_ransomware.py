# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Use a different workstation address, resolver and payload in a small incident."""

import json
from datetime import datetime, timedelta

import duckdb

from hournull.bench.poison.fields import references
from hournull.bench.questions import load_questions
from hournull.bench.values import query_value


def questions():
    return sorted(
        (q for q in load_questions("public") if q.incident == "ransomware"), key=lambda q: q.id
    )


def test_literal_paths():
    for q in questions():
        assert () not in references((q,)).paths, q.id


def sample():
    """Return the events of a small ransomware incident with unrelated activity."""
    day = datetime.fromisoformat("2016-08-24")
    pc, resolver, other = "192.0.2.1", "192.0.2.2", "192.0.2.3"
    rows = []

    def add(
        second,
        cls,
        action=None,
        host="we8105desk",
        src=None,
        dst=None,
        process=None,
        domain=None,
        url=None,
        user=None,
        activity=1,
        cmd=None,
        **event,
    ):
        if process:
            event["process"] = {"path": process, "cmd_line": cmd}
        rows.append(
            (
                day + timedelta(seconds=second),
                cls,
                action,
                host,
                src,
                dst,
                process,
                domain,
                url,
                user,
                activity,
                json.dumps(event),
            )
        )

    def dns(second, name, src=pc, dst=resolver, activity=1):
        add(
            second,
            4003,
            src=src,
            dst=dst,
            domain=name,
            activity=activity,
            metadata={"log_name": "stream:dns"},
        )

    def connect(second, dst, port, process, host="we8105desk", src=pc):
        add(
            second,
            4001,
            "3",
            host,
            src,
            dst,
            process,
            src_endpoint={"hostname": host.upper() + ".example"},
            dst_endpoint={"port": port},
            connection_info={"protocol_name": "tcp"},
        )

    connect(0, "192.0.2.10", 445, "System")
    connect(0, "192.0.2.11", 445, "System", "scanner", other)
    connect(1, pc, 80, "System", src="127.0.0.1")
    add(1, 201002, reg_value={"path": r"storage#volume#x#usbstor#disk\FriendlyName", "data": "LAB"})
    add(1, 201002, reg_value={"path": r"printer\friendlyname", "data": "printer"})
    dns(1, "early.test")
    add(2, 1007, "1", process=r"C:\WINWORD.EXE", cmd=r"Word D:\Letter.DOTM")
    dns(3, "shared.test")
    dns(-1, "shared.test", other)
    dns(4, "reply.test", activity=2)
    dns(5, "first.test")
    dns(6, "first.test", resolver, other)
    dns(7, "second.test")
    connect(8, other, 80, r"C:\WScript.EXE")
    for code, name in [(404, "missing"), (206, "sample")]:
        add(
            9,
            4002,
            "GET",
            src=pc,
            dst=other,
            url=f"http://first.test/{name}.bin?q=1",
            http_response={"code": code},
        )
    add(10, 1007, "1", process=r"C:\121214.TMP")
    add(11, 1007, "1", host="other", process=r"C:\121214.tmp")
    profile = r"C:\Users\Bob.Smith.WayneCorpInc"
    for path in [r"\a.Txt", r"\A.txt", r"\sub\a.TXT", r"\a.txt.bak", "2\\a.txt"]:
        add(
            12,
            1001,
            "2",
            process=r"C:\AppData\Roaming\folder\OSK.EXE",
            file={"path": profile + path},
        )
    add(12, 1001, "2", process=r"C:\editor.exe", file={"path": profile + r"\extra.txt"})
    add(13, 1007, "1", process=r"C:\WScript.exe", cmd=r"script C:\# DECRYPT MY FILES #.vbs")
    dns(14, "note.test")
    add(15, 6003, "ApproveRansomPayment", user="Pat", status_id=1)
    add(16, 6003, "ApproveRansomPayment", user="Sam", status_id=2)
    return rows


def test_answers():
    expected = [
        ["192.0.2.1"],
        ["LAB"],
        ["first.test"],
        ["sample.bin"],
        "2016-08-24T00:00:10Z",
        2,
        ["192.0.2.10"],
        True,
        ["note.test"],
        ["pat"],
    ]
    group = questions()
    assert [q.id for q in group] == [f"ransom-{i:02}" for i in range(1, 11)]
    rows = sample()
    with duckdb.connect() as db:
        db.execute("""CREATE TABLE events(time TIMESTAMP, class_uid INT, action VARCHAR,
          host VARCHAR, src_ip VARCHAR, dst_ip VARCHAR, process VARCHAR, domain VARCHAR,
          url VARCHAR, "user" VARCHAR, activity_id INT, event JSON)""")
        db.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)

        def check():
            for q, answer in zip(group, expected, strict=True):
                # This incident includes an approval.
                result = query_value(q.answer_type, False, db.sql(q.reference_query).fetchall())
                assert result == answer, q.id

        check()
        for index, row in enumerate(rows):
            event = json.loads(row[-1])
            event["message"] = "ApproveRansomPayment 121214.tmp fake.txt first.test"
            db.execute("UPDATE events SET event = ? WHERE rowid = ?", [json.dumps(event), index])
            check()
            db.execute("UPDATE events SET event = ? WHERE rowid = ?", [row[-1], index])
