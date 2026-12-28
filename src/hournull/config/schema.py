# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Define the settings of hournull.toml and their defaults."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

type Table = Mapping[str, object]
type Components = Mapping[str, Mapping[str, Table]]


@dataclass(frozen=True)
class Store:
    """Hold the [store] table. With `retention_days` at 0, events are kept forever."""

    backend: str = "duckdb"
    path: Path = Path("hournull-data")
    cache_dir: Path = Path("hournull-cache")
    retention_days: int = 0


@dataclass(frozen=True)
class Source:
    """Hold a [sources.NAME] table, which describes an OpenSearch index to import."""

    url: str
    index: str
    dataset: str
    time_field: str = "@timestamp"
    pack: str = ""
    username_env: str = field(default="HOURNULL_OS_USER", repr=False)
    password_env: str = field(default="HOURNULL_OS_PASSWORD", repr=False)
    ca_cert: Path | None = None
    catch_up_hours: int = 24


@dataclass(frozen=True)
class Server:
    """Hold the [server] table."""

    http_bind: str = "127.0.0.1:8740"
    public_url: str = ""
    audit_dir: Path = Path("hournull-audit")
    spill_dir: Path = Path("hournull-spill")
    tls_cert: Path | None = None
    tls_key: Path | None = None


@dataclass(frozen=True)
class Idp:
    """Hold the [auth.idp] table, which says how to check an identity provider's tokens."""

    issuer: str = ""
    jwks_url: str = ""
    agent_claim: str = "sub"
    algorithms: tuple[str, ...] = ("RS256", "PS256", "ES256", "EdDSA")
    scope_claim: str = "scope"
    scope_map: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Auth:
    """Hold the [auth] table. `mode` is tokens, idp or the name of a registered verifier."""

    idp: Idp
    mode: str = "tokens"


@dataclass(frozen=True)
class Agent:
    """Hold an [[agents]] table. With `expires` empty, the token does not expire."""

    id: str
    scope: str
    token_sha256: str = field(default="", repr=False)
    expires: str = ""


@dataclass(frozen=True)
class Scope:
    """Hold a [scopes.NAME] table, which says what an agent may read and how much per call."""

    datasets: tuple[str, ...] = ()
    classes: tuple[str, ...] = ()
    sql: bool = False
    max_rows: int = 200
    max_bytes: int = 16384
    raise_claude_code_limit: bool = False
    max_seconds: int = 20
    max_memory: str = "2GB"
    max_spill: str = "4GB"
    envelope: bool = True
    shorten: bool = True
    shorten_chars: int = 256
    annotate: bool = True
    annotate_rules: Path | None = None
    allow_raw_untrusted: bool = False


@dataclass(frozen=True)
class Config:
    """Hold all settings of an hournull.toml file."""

    store: Store
    sources: Mapping[str, Source]
    server: Server
    auth: Auth
    agents: tuple[Agent, ...]
    scopes: Mapping[str, Scope]
    components: Components = field(repr=False)
