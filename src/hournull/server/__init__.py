# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Open the configured read handle before accepting requests."""

import os
from ipaddress import ip_address
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from hournull.config import Config, ConfigError, load_config
from hournull.plugins import Registry
from hournull.store import DuckDBBackend
from hournull.store.contract import Backend, ReadHandle

from .annotation import matches


def is_loopback(host: str) -> bool:
    """Return whether the host is localhost or a loopback IP address."""
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _check(config: Config) -> None:
    """Raise ConfigError if a server setting is missing or unsafe."""
    server = config.server
    for key in ("audit_dir", "spill_dir"):
        if getattr(server, key).resolve().is_relative_to(config.store.path.resolve()):
            raise ConfigError(f"Move server.{key} outside the store.")
    if getattr(os, "getuid", lambda: None)() == 0:
        raise ConfigError("Run the server as a user other than root.")
    try:
        parsed = urlsplit("//" + server.http_bind)
        host = parsed.hostname
        if (
            not host
            or parsed.port is None
            or parsed.path
            or parsed.query
            or parsed.fragment
            or parsed.username
            or any(c.isspace() for c in server.http_bind)
        ):
            raise ValueError
    except ValueError:
        raise ConfigError("Set server.http_bind to a host and port.") from None
    if bool(server.tls_cert) != bool(server.tls_key):
        raise ConfigError("Set both server.tls_cert and server.tls_key.")
    for key in ("tls_cert", "tls_key"):
        path = getattr(server, key)
        if path is not None and not path.is_file():
            raise ConfigError(f"Check server.{key}. The file does not exist.")
    if not is_loopback(host or "") and not (server.tls_cert and server.tls_key):
        raise ConfigError("Set server.tls_cert and server.tls_key or bind to a loopback address.")


def open_server(
    path: Path | None = None, *, variant: str = "clean", snapshot: Path | None = None
) -> tuple[Config, ReadHandle]:
    """Load the settings, open the store and return both.

    Calls on the read handle must use the scope objects of the returned settings. Raise ConfigError
    if a setting is missing or unsafe.
    """
    config = load_config(path)
    reader, _ = open_backend(config, path, variant, snapshot)
    return config, reader


def open_backend(
    config: Config, path: Path | None, variant: str, snapshot: Path | None
) -> tuple[ReadHandle, frozenset[str]]:
    """Check the server settings and return the store's read handle and its capabilities.

    Raise ConfigError if a setting is missing or unsafe, and PermissionError if a served file
    of the built-in store has write permissions.
    """
    _check(config)
    for scope in config.scopes.values():
        if scope.annotate:
            matches("", scope.annotate_rules, False)
    if config.store.backend == "duckdb":
        reader = DuckDBBackend(config.store.path).open_readonly(variant, snapshot)
        reader.start(
            config.scopes, config.server.spill_dir, (path or Path("hournull.toml")).resolve()
        )
        return reader, DuckDBBackend.capabilities
    if variant != "clean" or snapshot is not None:
        raise ConfigError(
            "Use a configuration with the built-in store for --variant or --snapshot."
        )
    backend = cast(Backend, Registry().build("backends", config.store.backend, config.components))
    return backend.open_readonly(variant, snapshot), backend.capabilities
