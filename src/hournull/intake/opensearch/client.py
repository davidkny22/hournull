# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read frozen OpenSearch results from a single point in time."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote

import httpx2

from hournull.cli import CommandError
from hournull.config.schema import Source

from .transport import SourceError, request
from .transport import connect as connect

type Object = dict[str, Any]
# Keep a page of typical two-kilobyte alerts near two MiB before decoding.
PAGE = 1024
# Each search renews the lease. Allow time for conversion and disk staging between pages.
LEASE = "5m"
MINUTE = 60_000


def shards(result: Object) -> int:
    """Return the number of shards. Raise SourceError unless every one of them answered."""
    status = result["_shards"]
    total = status["total"]
    if (
        type(total) is not int
        or total <= 0
        or status["failed"] != 0
        or status["successful"] != total
    ):
        raise SourceError(
            "OpenSearch returned a partial or invalid answer. "
            "Check the health of its shards and run ingest again."
        )
    return total


def pit_id(value: object) -> str:
    """Return the ID of a point in time. Raise SourceError when it is empty or not text."""
    if not isinstance(value, str) or not value:
        raise SourceError(
            "OpenSearch returned a partial or invalid answer. "
            "Check the health of its shards and run ingest again."
        )
    return value


def window(field: str, start: int) -> Object:
    """Return a query for the records of the minute that begins at start, in epoch milliseconds."""
    return {"range": {field: {"gte": start, "lt": start + MINUTE, "format": "epoch_millis"}}}


class Snapshot:
    """Search one OpenSearch point in time."""

    def __init__(self, client: httpx2.Client, field: str, token: str, count: int):
        self.client = client
        self.field = field
        self.token = token
        self.count = count

    def search(self, **options: Any) -> Object:
        """Run a search and return its complete answer. Raise SourceError for a partial one."""
        result = request(
            self.client,
            "POST",
            "_search?allow_partial_search_results=false",
            {"pit": {"id": self.token, "keep_alive": LEASE}, "track_total_hits": True, **options},
        )
        # OpenSearch tells clients to use the latest response's ID, even for cleanup.
        if "pit_id" in result:
            self.token = pit_id(result["pit_id"])
        if (
            result["timed_out"] is not False
            or result.get("terminated_early")
            or shards(result) != self.count
            or result["hits"]["total"]["relation"] != "eq"
        ):
            raise SourceError(
                "OpenSearch returned a partial or invalid answer. "
                "Check the health of its shards and run ingest again."
            )
        return result

    def counts(self, minutes: list[int]) -> tuple[dict[int, int], int]:
        """Return the number of records in each minute and the number without the time field."""
        filters = {str(m): window(self.field, m) for m in minutes}
        filters["missing"] = {"bool": {"must_not": [{"exists": {"field": self.field}}]}}
        # OpenSearch 3 marks a search for counts alone as ended early even when it counted
        # everything. When the search asks for one hit, the mark is correct.
        result = self.search(
            size=1, _source=False, aggs={"minutes": {"filters": {"filters": filters}}}
        )
        buckets = result["aggregations"]["minutes"]["buckets"]
        counts = {k: buckets[k]["doc_count"] for k in filters}
        if any(type(v) is not int or v < 0 for v in counts.values()):
            raise SourceError(
                "OpenSearch returned a partial or invalid answer. "
                "Check the health of its shards and run ingest again."
            )
        return {m: counts[str(m)] for m in minutes}, counts["missing"]

    def pages(self, minute: int, total: int, known: bool) -> Iterator[list[Object]]:
        """Yield the records of a minute in pages. Neighboring pages can repeat a record.

        When known is true, the records come without their content. Raise SourceError when an answer
        does not match the total.
        """
        # Lucene document numbers are unique within each frozen shard. Replay the
        # last number across all shards so a tie at the page boundary cannot skip a hit.
        size = max(PAGE, self.count + 1)
        options: Object = {
            "size": size,
            "sort": [{"_doc": "asc"}],
            "query": window(self.field, minute),
            "_source": not known,
        }
        previous = -1
        while total:
            hits = self.search(**options)["hits"]
            page = hits["hits"]
            if hits["total"]["value"] != total or not page or len(page) > size:
                raise SourceError(
                    "OpenSearch returned a partial or invalid answer. "
                    "Check the health of its shards and run ingest again."
                )
            last = page[-1]["sort"][0]
            if type(last) is not int or last <= previous:
                raise SourceError(
                    "OpenSearch returned a partial or invalid answer. "
                    "Check the health of its shards and run ingest again."
                )
            yield page
            if len(page) < size:
                break
            previous = last
            options["search_after"] = [last - 1]

    def fetch(self, minute: int, index: str, ids: list[str]) -> list[Object]:
        """Return the records with these IDs. Raise SourceError unless every one is found."""
        filters = [
            window(self.field, minute),
            {"term": {"_index": index}},
            {"ids": {"values": ids}},
        ]
        hits = self.search(size=len(ids), query={"bool": {"filter": filters}})["hits"]
        page = hits["hits"]
        if (
            hits["total"]["value"] != len(ids)
            or len(page) != len(ids)
            or {(h["_index"], h["_id"]) for h in page} != {(index, i) for i in ids}
        ):
            raise SourceError(
                "OpenSearch returned a partial or invalid answer. "
                "Check the health of its shards and run ingest again."
            )
        return list(page)


@contextmanager
def snapshot(client: httpx2.Client, source: Source) -> Iterator[Snapshot]:
    """Open a point in time for a source and close it at the end.

    Raise SourceError when either step fails.
    """
    if not source.index or source.index in (".", "..") or "/" in source.index:
        raise SourceError("Set index in hournull.toml to an index name or pattern without a slash.")
    index = quote(source.index, safe="*,_-")
    path = "_search/point_in_time"
    result = request(
        client, "POST", f"{index}/{path}?keep_alive={LEASE}&allow_partial_pit_creation=false"
    )
    token = pit_id(result.get("pit_id"))
    pit = None
    try:
        pit = Snapshot(client, source.time_field, token, shards(result))
        yield pit
    finally:
        if pit is not None:
            token = pit.token
        closed = request(client, "DELETE", path, {"pit_id": [token]})
        if not any(p["pit_id"] == token and p["successful"] is True for p in closed["pits"]):
            raise SourceError(
                "OpenSearch returned a partial or invalid answer. "
                "Check the health of its shards and run ingest again."
            )


def payload(name: str, hit: Object) -> dict[str, object]:
    """Return the content of a record. Raise CommandError when the index does not return it."""
    value = hit.get("_source")
    if not isinstance(value, dict):
        raise CommandError(
            f"Source {name!a} could not read index {hit['_index']!a}, "
            f"document {hit['_id']!a}. The index must store and return _source."
        )
    return value
