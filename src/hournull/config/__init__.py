# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Load settings from hournull.toml."""

import re
import tomllib
from dataclasses import fields, replace
from datetime import UTC
from pathlib import Path
from typing import cast

from hournull.plugins import Registry
from hournull.shared_files import exists

from .datasets import validate_dataset_name
from .memory import check_sizes
from .parse import Parser, freeze
from .schema import Agent, Auth, Components, Scope, Server, Source, Store
from .schema import Config as Config


class ConfigError(ValueError):
    """The configuration cannot be used."""


def _read(path: Path, required: bool) -> dict[str, object]:
    try:
        text = path.read_text(encoding="utf-8-sig")
        return tomllib.loads(text)
    except FileNotFoundError:
        # Windows also says this of a file on a server that it cannot reach. `exists` raises then.
        try:
            exists(path)
        except OSError:
            raise ConfigError(
                f"The configuration file {path} cannot be read. Check that its drive answers."
            ) from None
        if not required:
            return {}
        raise ConfigError(
            f"The configuration file {path} does not exist. Create it or change --config."
        ) from None
    except tomllib.TOMLDecodeError as exc:
        # Older Python releases include the location only in the error suffix.
        match = re.search(r"\(at (line [0-9]+, column [0-9]+)\)$", str(exc))
        if match:
            location = match[1]
        else:
            line = getattr(exc, "lineno", text.count("\n") + 1)
            column = getattr(exc, "colno", len(text.rpartition("\n")[2]) + 1)
            location = f"line {line}, column {column}"
        raise ConfigError(
            f"The configuration file {path} has invalid TOML. Correct it at {location}."
        ) from None
    except (OSError, ValueError, RecursionError) as exc:
        # TOML exceptions can include the input text.
        reason = (
            "cannot be read. Check its permissions"
            if isinstance(exc, OSError)
            else "is not valid UTF-8 TOML. Save it as UTF-8 and correct its syntax"
        )
        raise ConfigError(f"The configuration file {path} {reason}.") from None


def _limits(p: Parser, name: str, scope: Scope) -> None:
    prefix = f"scopes.{name}."
    for key in ("max_rows", "max_seconds", "shorten_chars"):
        if getattr(scope, key) <= 0:
            p.errors.append(f"{prefix}{key} must be above zero.")
    if named := [c for c in scope.classes if c != "*"]:
        from hournull.ocsf import class_names

        p.errors.extend(
            f"{prefix}classes: OCSF has no class {c!a}. Use its name in OCSF, such as dns_activity."
            for c in named
            if c not in class_names
        )
    upper = 500000 if scope.raise_claude_code_limit else 32768
    if not 1024 <= scope.max_bytes <= upper:
        hint = (
            " Set raise_claude_code_limit to true for larger results."
            if 32768 < scope.max_bytes <= 500000
            else ""
        )
        p.errors.append(f"{prefix}max_bytes must be between 1024 and {upper}.{hint}")
    if not scope.envelope:
        for key in ("shorten", "annotate"):
            if getattr(scope, key):
                p.errors.append(f"{prefix}{key} must be false when envelope is false.")
        if not scope.allow_raw_untrusted:
            p.errors.append(f"{prefix}allow_raw_untrusted must be true when envelope is false.")


def _expiry(p: Parser, name: str, agent: Agent) -> Agent:
    from hournull.packs.times import iso8601

    if not agent.expires:
        return agent
    # Python also accepts a date alone or any character between date and time.
    if any(separator in agent.expires for separator in ("T", "t", " ")):
        try:
            instant = iso8601(agent.expires)
        except ValueError:
            pass
        else:
            if instant.tzinfo is None:
                return replace(agent, expires=instant.replace(tzinfo=UTC).isoformat())
            return agent
    p.errors.append(f"{name}.expires must be an ISO 8601 time.")
    return agent


def _components(p: Parser, raw: object, registry: Registry) -> Components:
    groups = p.table("components", raw)
    p.keys("components.", groups, set(registry.groups))
    for group, entries in groups.items():
        if group not in registry.groups:
            continue
        prefix = f"components.{group}"
        for name, value in p.table(prefix, entries).items():
            if name not in registry.names(group):
                p.errors.append(
                    f"{prefix}.{name} is not a registered component. "
                    "Install its package or remove the table."
                )
            p.table(f"{prefix}.{name}", value)
    return cast(Components, freeze(groups))


def load_config(path: Path | str | None = None) -> Config:
    """Read a settings file, check it and return its settings.

    Without a path, read hournull.toml in the current folder, or use the defaults if there is none.
    Raise ConfigError with a line for each problem.
    """
    file = Path("hournull.toml") if path is None else Path(path)
    data = _read(file, path is not None)
    p = Parser(file.absolute().parent)
    p.keys("", data, {f.name for f in fields(Config)})
    store = p.record(Store, "store", data.get("store", {}))
    if store.retention_days < 0:
        p.errors.append("store.retention_days cannot be negative.")
    sources = p.named(Source, "sources", data.get("sources", {}))
    for source_name, source in sources.items():
        try:
            validate_dataset_name(source.dataset)
        except ValueError as exc:
            p.errors.append(f"sources.{source_name}.dataset is invalid. {exc}")
        if source.catch_up_hours <= 0:
            p.errors.append(f"sources.{source_name}.catch_up_hours must be above zero.")
    server = p.record(Server, "server", data.get("server", {}))
    auth = p.record(Auth, "auth", data.get("auth", {}))
    scopes = p.named(Scope, "scopes", data.get("scopes", {}))
    for name, scope in scopes.items():
        _limits(p, name, scope)
    check_sizes(scopes, p.errors)
    entries = data.get("agents", [])
    if not isinstance(entries, list):
        p.errors.append("agents must be an array of tables.")
        entries = []
    agents = []
    seen = set()
    for index, entry in enumerate(entries):
        name = f"agents[{index}]"
        agent = p.record(Agent, name, entry)
        if agent.id and agent.id in seen:
            p.errors.append(f"{name}.id repeats an agent name. Give each agent its own ID.")
        seen.add(agent.id)
        if agent.scope and agent.scope not in scopes:
            p.errors.append(f"{name}.scope must name a scope defined under [scopes].")
        agents.append(_expiry(p, name, agent))
    for claim, target in auth.idp.scope_map.items():
        if isinstance(target, str) and target and target not in scopes:
            p.errors.append(f"auth.idp.scope_map.{claim} must name a scope defined under [scopes].")
    registry = Registry()
    p.errors.extend(registry.errors)
    if store.backend not in registry.names("backends"):
        p.errors.append("store.backend must name a registered backend.")
    if auth.mode not in registry.names("verifiers"):
        p.errors.append("auth.mode must name a registered verifier.")
    components = _components(p, data.get("components", {}), registry)
    if p.errors:
        raise ConfigError("\n".join(p.errors))
    return Config(store, sources, server, auth, tuple(agents), scopes, components)
