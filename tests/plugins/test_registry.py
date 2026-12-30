# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import os

import pytest

from hournull import plugins
from hournull.config import ConfigError, load_config
from hournull.plugins import Registry, UnreadableFolder, files


def register(root, name, entries):
    folder = root / f"{name}-1.dist-info"
    folder.mkdir()
    (folder / "METADATA").write_text(f"Name: {name}\nVersion: 1\n")
    (folder / "entry_points.txt").write_text(entries)


def test_outside(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))
    (tmp_path / "team_plugin.py").write_text("""
def make(table):
    return table['option']['label']

def adapter(table, *, provider, model, params):
    if 'region' not in params:
        raise ValueError('region is required.')
    return table['option'],provider,model,params
""")
    groups = ("backends", "readers", "verifiers", "models", "agents")
    register(
        tmp_path,
        "team",
        "".join(
            f"[hournull.{group}]\nteam = team_plugin:{'adapter' if group == 'models' else 'make'}\n"
            for group in groups
        ),
    )
    file = tmp_path / "team.toml"
    file.write_text(
        '[store]\nbackend="team"\n[auth]\nmode="team"\n'
        + "".join(f'[components.{group}.team.option]\nlabel="ok"\n' for group in groups)
    )
    config = load_config(file)
    registry = Registry()
    for group in groups:
        assert "team" in registry.names(group)
        if group != "models":
            assert registry.build(group, "team", config.components) == "ok"
    assert registry.names("readers").index("team") < registry.names("readers").index("jsonl")
    params = {"region": "local"}
    assert registry.build(
        "models", "team", config.components, provider="p", model="m", params=params
    ) == ({"label": "ok"}, "p", "m", params)
    with pytest.raises(ValueError, match="region"):
        registry.build("models", "team", config.components, provider="p", model="m")


def test_collisions(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))
    register(tmp_path, "first", "[hournull.agents]\ncustom = a:f\ncodex = a:g\n")
    register(tmp_path, "second", "[hournull.agents]\ncustom = b:f\n")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigError) as caught:
        load_config()
    assert "hournull.agents.custom" in str(caught.value)
    assert "hournull.agents.codex" in str(caught.value)


@pytest.mark.parametrize("kind", ["packs", "questions", "datasets"])
def test_search_order(tmp_path, monkeypatch, kind):
    first, second, package = [tmp_path / name for name in ("first", "second", "package")]
    monkeypatch.setattr(plugins, "_PACKAGE", package)
    monkeypatch.setenv("HOURNULL_PATH", os.pathsep.join(map(str, (first, second))))
    shipped = package / "data" / kind
    for folder in (first / kind, second / kind, shipped):
        folder.mkdir(parents=True)
        (folder / "same.yaml").touch()
    (first / kind / "z.yaml").touch()
    (second / kind / "a.yaml").touch()
    (shipped / "b.yaml").touch()
    assert files(kind) == (
        first / kind / "same.yaml",
        first / kind / "z.yaml",
        second / kind / "a.yaml",
        shipped / "b.yaml",
    )


@pytest.mark.parametrize("state", ["missing", "empty", "file"])
def test_folder_that_holds_nothing(tmp_path, monkeypatch, state):
    team = tmp_path / "team"
    if state == "empty":
        team.mkdir()
    elif state == "file":
        team.touch()
    other = tmp_path / "other"
    (other / "packs").mkdir(parents=True)
    monkeypatch.setenv("HOURNULL_PATH", os.pathsep.join(map(str, (other, team))))
    for kind in ("packs", "questions", "datasets"):
        with pytest.raises(UnreadableFolder) as caught:
            files(kind)
        assert ascii(str(team)) in str(caught.value)
        assert ascii(str(other)) not in str(caught.value)


@pytest.mark.parametrize("held", ["packs", "questions", "datasets"])
def test_folder_with_one_kind(tmp_path, monkeypatch, held):
    (tmp_path / held).mkdir()
    (tmp_path / held / "ours.yaml").touch()
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    for kind in ("packs", "questions", "datasets"):
        assert (tmp_path / held / "ours.yaml" in files(kind)) == (kind == held)


def test_link_to_folder_above(tmp_path, monkeypatch):
    folder = tmp_path / "packs"
    folder.mkdir()
    (folder / "ours.yaml").touch()
    try:
        (folder / "again").symlink_to(folder, target_is_directory=True)
    except OSError:
        pytest.skip("This account may not create links.")
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    assert [path for path in files("packs") if path.name == "ours.yaml"] == [folder / "ours.yaml"]
