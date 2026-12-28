# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Alter only the child server launched with this directory on its import path."""

import json
import os
import sys
from pathlib import Path

from hournull.server import dispatch, results, sql_tool
from hournull.server.results import item
from hournull.store.contract import ValidatedSQL
from hournull.store.reader import Reader

point = os.environ["SERVER_FAULT"]
original = sql_tool.check_sql


def check(query, limit):
    """Let one query of the chosen fault past the SQL check."""
    if (point == "sql" and "read_csv(" in query) or (
        point == "readonly" and query.startswith("COPY ")
    ):
        return ValidatedSQL(query)
    return original(query, limit)


sql_tool.check_sql = check

if os.environ["SERVER_LOCK_ONLY"] == "1":
    sql_tool.check_sql = lambda query, limit: ValidatedSQL(query)
    execute_read = Reader.run_sql

    def execute(self, sql, scope):
        try:
            return execute_read(self, sql, scope)
        except Exception as exc:
            target = Path(sys.argv[sys.argv.index("--config") + 1]).with_suffix(".errors")
            target.write_text(json.dumps([sql, str(exc)]))
            raise

    Reader.run_sql = execute

if point == "scope":
    from hournull.store import database

    parts = database.parts

    def unrestricted(db, root, scope, fixed):
        from dataclasses import replace

        return parts(db, root, replace(scope, datasets=("*",)), fixed)

    database.parts = unrestricted

if point == "envelope":
    prepare = sql_tool.prepare

    def by_name(result, query, scope):
        rendered = prepare(result, query, scope)
        body = json.loads(rendered["text"])
        for row in body["rows"]:
            if isinstance(row.get("src_ip"), dict):
                row["src_ip"] = row["src_ip"]["$untrusted"]["value"]
                body.pop("untrusted_notice", None)
        return item(body)

    sql_tool.prepare = by_name

if point.startswith("disconnect_"):
    dispatch.call_tool = lambda *args, **kwargs: results.item({"rows": [], "truncated": False})
