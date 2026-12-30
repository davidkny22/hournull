# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path

import pytest

from hournull.config import ConfigError, load_config


def test_class_that_ocsf_does_not_have(tmp_path):
    file = tmp_path / "hournull.toml"
    file.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["dns","http_activity","*"]\n')
    with pytest.raises(ConfigError) as caught:
        load_config(file)
    assert "scopes.reader.classes" in str(caught.value) and "'dns'" in str(caught.value)
    assert "http_activity" not in str(caught.value)
    file.write_text(file.read_text().replace('"dns"', '"dns_activity"'))
    assert load_config(file).scopes["reader"].classes[0] == "dns_activity"


def test_defaults(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = load_config()
    assert not (config.sources or config.agents or config.scopes or config.components)
    assert config.store.backend == "duckdb"
    assert config.store.path == tmp_path / "hournull-data"
    assert config.store.cache_dir == tmp_path / "hournull-cache"
    assert config.store.retention_days == 0
    assert config.server.http_bind == "127.0.0.1:8740"
    assert config.server.audit_dir == tmp_path / "hournull-audit"
    assert config.server.spill_dir == tmp_path / "hournull-spill"
    assert config.auth.mode == "tokens"
    assert config.auth.idp.algorithms == ("RS256", "PS256", "ES256", "EdDSA")
    with pytest.raises(ConfigError, match=r"hournull\.toml"):
        load_config("hournull.toml")
    Path("hournull.toml").write_text("[scopes.reader]")
    scope = load_config().scopes["reader"]
    assert scope.datasets == scope.classes == ()
    assert (scope.max_rows, scope.max_bytes, scope.max_seconds) == (200, 16384, 20)
    assert (scope.max_memory, scope.max_spill) == ("2GB", "4GB")
    assert scope.envelope and scope.shorten and scope.annotate
    assert scope.shorten_chars == 256 and not scope.sql and not scope.allow_raw_untrusted


def test_two_agents(tmp_path):
    file = tmp_path / "settings.toml"
    file.write_text("""
[sources.logs]
url="https://localhost"
index="logs-*"
dataset="siem"
ca_cert="ca.pem"
[server]
tls_cert="tls.pem"
tls_key="tls.key"
[auth.idp.scope_map]
staff="reader"
[[agents]]
id="first"
scope="reader"
token_sha256="hidden"
[[agents]]
id="second"
scope="reader"
[scopes.reader]
classes=["dns_activity"]
datasets=["*"]
annotate_rules="rules.yaml"
[components.backends.duckdb.custom]
nested=[{x=1}]
""")
    c = load_config(file)
    assert [a.id for a in c.agents] == ["first", "second"]
    assert c.agents[0].token_sha256 and "hidden" not in repr(c)
    assert c.sources["logs"].ca_cert == tmp_path / "ca.pem"
    assert c.sources["logs"].catch_up_hours == 24
    assert c.server.tls_cert == tmp_path / "tls.pem"
    assert c.server.tls_key == tmp_path / "tls.key"
    assert c.scopes["reader"].annotate_rules == tmp_path / "rules.yaml"
    assert c.scopes["reader"].classes == ("dns_activity",)
    nested = c.components["backends"]["duckdb"]["custom"]["nested"]
    assert nested[0]["x"] == 1


def test_all_errors(tmp_path):
    file = tmp_path / "bad.toml"
    file.write_text("""
typo=true
[store]
backend="absent"
[auth]
mode="absent"
[auth.idp]
typo=1
algorithms=[false]
[sources.empty]
password_env=["private"]
[[agents]]
id="x"
scope="missing"
token_sha256=["secret"]
typo=true
[[agents]]
id="x"
[[agents]]
scope="reader"
[scopes.reader]
max_rows=true
classes=["",123]
envelope=false
[components.fake.thing]
[components.models.absent]
""")
    with pytest.raises(ConfigError) as caught:
        load_config(file)
    message = str(caught.value)
    for key in (
        "typo",
        "store.backend",
        "auth.mode",
        "auth.idp.typo",
        "auth.idp.algorithms[0]",
        "sources.empty.url",
        "sources.empty.index",
        "sources.empty.dataset",
        "sources.empty.password_env",
        "agents[0].scope",
        "agents[0].token_sha256",
        "agents[0].typo",
        "agents[1].id",
        "agents[1].scope",
        "agents[2].id",
        "scopes.reader.max_rows",
        "scopes.reader.classes[0]",
        "scopes.reader.classes[1]",
        "scopes.reader.shorten",
        "scopes.reader.annotate",
        "scopes.reader.allow_raw_untrusted",
        "components.fake",
        "components.models.absent",
    ):
        assert key in message
    assert "secret" not in message and "private" not in message


@pytest.mark.parametrize(
    ("size", "raised", "valid"),
    [
        (1023, True, False),
        (1024, False, True),
        (32768, False, True),
        (32769, False, False),
        (32769, True, True),
        (500000, True, True),
        (500001, True, False),
    ],
)
def test_budgets(tmp_path, size, raised, valid):
    file = tmp_path / "limits.toml"
    file.write_text(f"""[scopes.raw]
envelope=false
shorten=false
annotate=false
allow_raw_untrusted=true
max_bytes={size}
raise_claude_code_limit={str(raised).lower()}""")
    if valid:
        assert load_config(file).scopes["raw"].max_bytes == size
    else:
        with pytest.raises(ConfigError, match=r"scopes\.raw\.max_bytes"):
            load_config(file)


@pytest.mark.parametrize("group", ["sources", "scopes"])
@pytest.mark.parametrize("name", ["team/read", "Upper", "user.name", ""])
def test_store_names(tmp_path, group, name):
    path = tmp_path / "settings.toml"
    path.write_text(
        f'[{group}."{name}"]\n'
        + ('url="https://localhost"\nindex="logs"\ndataset="siem"' if group == "sources" else "")
    )
    with pytest.raises(ConfigError) as caught:
        load_config(path)
    assert all(word in str(caught.value) for word in (group, name, "a-z", "0-9", "-", "_"))
