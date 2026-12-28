# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Serve the OpenSearch read operations on a loopback TLS socket.

https://docs.opensearch.org/latest/api-reference/search-apis/point-in-time-api/
https://docs.opensearch.org/latest/api-reference/search-apis/search/
https://docs.opensearch.org/latest/aggregations/bucket/filters/
https://docs.opensearch.org/latest/search-plugins/searching-data/sort/
https://docs.opensearch.org/latest/search-plugins/searching-data/paginate/
https://docs.opensearch.org/latest/security/access-control/default-action-groups/
"""

import base64
import json
import ssl
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def tls():
    """Create a certificate for 127.0.0.1, write it to ca.pem and return a server context for it."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    Path("ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    path = Path("server.pem")
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("ca.pem", str(path))
    path.unlink()
    return ctx


class Server(ThreadingHTTPServer):
    """Simulate an OpenSearch cluster that holds docs. A name in fault selects a wrong answer."""

    def __init__(self, secure=True):
        super().__init__(("127.0.0.1", 0), Handler)
        if secure:
            self.socket = tls().wrap_socket(self.socket, server_side=True)
        scheme = "https" if secure else "http"
        self.url = f"{scheme}://127.0.0.1:{self.server_port}"
        self.anonymous = False
        self.batches = []
        self.pages = []
        self.mapping = "date"
        self.docs = []
        self.calls = []
        self.pits = {}
        self.fault = ""

    def answer(self, method, path, body):
        """Return the JSON answer to a request, or None when the operation is not allowed."""
        url = urlsplit(path)
        self.calls.append((method, url.path))
        status = {"total": 3, "successful": 3, "failed": 0, "skipped": 0}
        if method == "POST" and url.path == "/logs-*/_search/point_in_time":
            assert parse_qs(url.query)["allow_partial_pit_creation"] == ["false"]
            token = str(uuid4())
            self.pits[token] = self.docs.copy()
            return {"pit_id": token, "_shards": status}
        if method == "DELETE" and url.path == "/_search/point_in_time":
            (token,) = body["pit_id"]
            if token not in self.pits:
                return {"status": 404}
            del self.pits[token]
            return {"pits": [{"pit_id": token, "successful": True}]}
        if method != "POST" or url.path != "/_search":
            return None
        token = body["pit"]["id"]
        if token not in self.pits:
            return {"status": 404}
        docs = self.pits[token]
        assert body["track_total_hits"] is True
        result = {
            "timed_out": False,
            "_shards": status,
            "hits": {"hits": [], "total": {"value": len(docs), "relation": "eq"}},
        }
        if "aggs" not in body and self.fault in ("empty_id", "null_id", "numeric_id"):
            result["pit_id"] = {"empty_id": "", "null_id": None, "numeric_id": 1}[self.fault]
        elif self.fault != "omit_id" and not (self.fault == "omit_page_id" and "aggs" not in body):
            latest = str(uuid4())
            self.pits[latest] = self.pits.pop(token)
            result["pit_id"] = latest
        if self.fault in ("timed_out", "terminated_early"):
            result[self.fault] = True
        if self.fault == "partial":
            status.update(successful=2, failed=1)
        if self.fault == "capped":
            result["hits"]["total"]["relation"] = "gte"

        def matches(d, query):
            bounds = query["range"]["@timestamp"]
            if self.mapping in ("date_time", "date_nanos"):
                assert bounds.get("format") == "epoch_millis"
            stamp = d[0]
            if isinstance(stamp, str):
                # Compare nanoseconds as integers, including the final digit before a minute.
                seconds, _, fraction = stamp.rstrip("Z").partition(".")
                epoch = datetime.fromisoformat(seconds).replace(tzinfo=UTC).timestamp()
                nanos = int(epoch) * 10**9 + int(fraction.ljust(9, "0"))
                return bounds["gte"] * 10**6 <= nanos < bounds["lt"] * 10**6
            return stamp is not None and bounds["gte"] <= stamp < bounds["lt"]

        if "aggs" in body:
            if body["size"] == 0:
                # OpenSearch 3 sets this for counts alone, although the counts are complete.
                result["terminated_early"] = True
            filters = body["aggs"]["minutes"]["filters"]["filters"].copy()
            assert filters.pop("missing") == {
                "bool": {"must_not": [{"exists": {"field": "@timestamp"}}]}
            }
            self.batches.append((int(next(iter(filters), 0)), len(filters)))
            if len(filters) + 1 > 65535:
                return {"error": {"type": "too_many_buckets_exception"}, "status": 400}
            buckets = {"missing": {"doc_count": sum(d[0] is None for d in docs)}}
            for k, q in filters.items():
                buckets[k] = {"doc_count": sum(matches(d, q) for d in docs)}
            result["aggregations"] = {"minutes": {"buckets": buckets}}
            return result
        self.pages.append(body["query"])
        q = body["query"]
        if "bool" in q:
            q, term, ids = q["bool"]["filter"]
            docs = [
                d for d in docs if d[1] == term["term"]["_index"] and d[2] in ids["ids"]["values"]
            ]
        else:
            assert body["sort"] == [{"_doc": "asc"}]
        rows = [d for d in docs if matches(d, q)]
        result["hits"]["total"]["value"] = len(rows)
        after = body.get("search_after", [-1])[0]
        for position, (_, index, uid, source) in enumerate(rows):
            # Each shard has its own document numbers and sequence numbers.
            number = position // 3
            if number <= after or (self.fault == "page" and after >= 0):
                continue
            hit = {"_index": index, "_id": uid, "sort": [number], "_seq_no": number}
            if body.get("_source", True) and source is not None:
                hit["_source"] = source
            result["hits"]["hits"].append(hit)
            if len(result["hits"]["hits"]) == body["size"]:
                break
        if self.fault == "short":
            result["hits"]["hits"].pop()
        return result


class Handler(BaseHTTPRequestHandler):
    """Check the login of each request and send the answer of the server."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        expected = "Basic " + base64.b64encode(b"reader:private-test-login").decode()
        reply = None
        if self.server.fault == "offline":
            self.close_connection = True
            return
        if self.server.fault == "missing-index":
            self.send_error(404, "private-token")
            return
        if self.headers.get("Authorization") == (None if self.server.anonymous else expected):
            reply = self.server.answer(self.command, self.path, json.loads(data or b"{}"))
        self.send_response(403 if reply is None else reply.get("status", 200))
        encoded = json.dumps(
            reply or {"error": "private-test-login private-record private-token"}
        ).encode()
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    do_DELETE = do_POST
    do_PUT = do_POST
