# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep credentials on trusted connections and report only safe failure details."""

import os
import ssl
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

import httpx2

from hournull.config.schema import Source

from ..decoding import decode_json

# Detect an unreachable host promptly without limiting time spent counting large indexes.
CONNECT_SECONDS = 5
# Allow a count up to two minutes of silence, within the snapshot's five-minute lease.
READ_SECONDS = 120


class SourceError(Exception):
    """A source could not be read. The message holds no response text or connection details."""


def connect(source: Source) -> httpx2.Client:
    """Return an HTTP client for a source.

    Raise SourceError when its address, login or certificate authority cannot be used.
    """
    try:
        url = urlsplit(source.url)
        address = httpx2.URL(source.url)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
            or "\\" in source.url
            or address.host != url.hostname
        ):
            raise ValueError
    except (ValueError, httpx2.InvalidURL):
        raise SourceError(
            "Set url in hournull.toml to an HTTP or HTTPS address without credentials, "
            "a query or a fragment."
        ) from None
    user = os.environ.get(source.username_env)
    password = os.environ.get(source.password_env)
    if bool(user) != bool(password):
        empty = source.password_env if user else source.username_env
        raise SourceError(
            f"Environment variable {empty!a} is empty. Supply both login values or neither."
        )
    if user and url.scheme == "http":
        # Pin localhost to loopback so a resolver cannot send the login elsewhere.
        if address.host == "localhost":
            address = address.copy_with(host="127.0.0.1")
        try:
            local = ip_address(address.host).is_loopback
        except ValueError:
            local = False
        if not local:
            raise SourceError(
                "A login requires HTTPS or a loopback address. Change url in hournull.toml."
            )
    try:
        context = ssl.create_default_context(
            cafile=source.ca_cert if url.scheme == "https" else None
        )
    except OSError:
        raise SourceError(
            "The certificate authority file could not be loaded. "
            "Set ca_cert in hournull.toml to a readable PEM file."
        ) from None
    return httpx2.Client(
        base_url=address,
        auth=(user, password) if user and password else None,
        verify=context,
        trust_env=False,
        timeout=httpx2.Timeout(READ_SECONDS, connect=CONNECT_SECONDS),
    )


def request(
    client: httpx2.Client, method: str, path: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Send a request and return the JSON object in the answer.

    Raise SourceError when the server does not answer or reports an error, and ValueError for
    invalid JSON.
    """
    try:
        response = client.request(method, path, json=body)
    except httpx2.ReadTimeout:
        raise SourceError(
            "OpenSearch did not answer in time. Check its load and run ingest again."
        ) from None
    except httpx2.RequestError as exc:
        cause: BaseException | None = exc
        while cause:
            if isinstance(
                cause, ssl.SSLCertVerificationError
            ) or "CERTIFICATE_VERIFY_FAILED" in str(cause):
                raise SourceError(
                    "The server certificate is not trusted or does not match the address. "
                    "Check ca_cert and url in hournull.toml."
                ) from None
            cause = cause.__cause__
        raise SourceError(
            "The OpenSearch address did not answer. Check url in hournull.toml and that the "
            "server is running."
        ) from None
    if response.status_code in (401, 403):
        raise SourceError(
            "OpenSearch refused the login or denied read access. "
            "Check the variables that username_env and password_env name, and the account's "
            "rights on the index."
        )
    if response.status_code == 404:
        if method == "POST" and "/_search/point_in_time" in path:
            raise SourceError(
                "OpenSearch could not find the configured index. Check index in hournull.toml."
            )
        raise SourceError("The OpenSearch point in time is unavailable. Run ingest again.")
    if not response.is_success:
        raise SourceError(
            f"OpenSearch returned HTTP {response.status_code}. Check its log for the cause."
        )
    result = decode_json(response.content.decode("utf-8"))
    if not isinstance(result, dict) or "error" in result:
        raise SourceError(
            "OpenSearch returned an invalid answer. Check that url in hournull.toml is the "
            "address of OpenSearch."
        )
    return result
