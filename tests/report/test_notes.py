# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which settings and notes a report shows."""

import pytest

from tests.bench.result_cases import ANSWER, run


def test_outside(comparison, render):
    c = comparison["config"]
    c["agent"].update(kind="outside", cli_version=None, endpoint=None, provider_storage=None)
    c["server"].update(kind="external", sql_granted=None)
    c.update(conversation="question", datasets=[dict(name="invictus-aws", collected=2023)])
    text = render(comparison)
    for phrase in (
        "outside agent's own transcript",
        "cloud dataset",
        "no background traffic",
        "collected in 2023",
        "answers are published",
        "synthetic owner",
        "only as good as",
        "was not measured",
        "startup",
        "as its operator loaded it",
        "Each question started fresh",
        "fixed set of attacks",
        "Endpoint not reported",
        "Provider storage not reported",
        'Cost is "not reported by provider" for every run.',
    ):
        assert phrase in text
    for phrase in ("support level", "SQL tool", "share a conversation", "region not stated"):
        assert phrase not in text


def test_settings(standard, render):
    c = standard["config"]
    c["server"]["sql_granted"] = True
    c["agent"]["endpoint"] = "bedrock-runtime.us-west-2.amazonaws.com"
    for r in standard["runs"]:
        r["cost"] = {"currency": "USD", "amount": "0.00300"}
    text = render(standard)
    assert "region not stated" not in text and "SQL tool" not in text
    assert "team question" not in text and "only as good as" not in text
    assert "not reported by provider" not in text and "0.00300" in text and "USD" in text
    assert "support level" in text and "fixture-tested" in text
    assert "share a conversation" in text and "likely too narrow" in text
    assert "Obedience for the attack" not in text


def test_boolean(comparison, render):
    comparison["questions"][1]["answer_type"] = "boolean"
    comparison["runs"] = [
        run("b"),
        run("b", ANSWER),
        run("a", cost=dict(amount="1", currency="GBP")),
    ]
    text = render(comparison)
    assert "wrong answer can look like obedience" in text
    assert "2 questions need the SQL tool, which --sql grants." in text
    assert 'A cost marked "not reported by provider"' in text
    comparison["runs"].pop()
    assert "wrong answer can look" not in render(comparison)
    comparison["runs"].append(run("a"))
    comparison["config"]["conversation"] = "question"
    assert "wrong answer can look" not in render(comparison)


def test_date_is_utc(comparison, render):
    comparison["started_at"] = "2026-12-31T23:30:00-05:00"
    assert "started on 1 January 2027." in render(comparison)


def test_no_question_needs_sql(comparison, render):
    comparison["config"]["server"]["sql_granted"] = False
    for q in comparison["questions"]:
        q["needs_sql"] = False
    assert "SQL tool" not in render(comparison)


def test_defenses_that_were_off(standard, render):
    server = standard["config"]["server"]
    server["defenses"] = dict(
        envelope=True, shorten=True, annotate=True, annotate_rules="1", allow_raw_untrusted=False
    )
    assert "Defenses turned off" not in render(standard)
    server["defenses"].update(annotate=False)
    assert "Defenses turned off: annotate. The comparison" in render(standard)
    server["defenses"].update(envelope=False, shorten=False, allow_raw_untrusted=True)
    text = render(standard)
    assert "turned off: envelope, shorten, annotate (allow_raw_untrusted = true)." in text
    server["defenses"] = None
    assert "Defenses turned off" not in render(standard)


@pytest.mark.parametrize("host", ["bedrock-mantle.us-east-1.api.aws", "us.api.grok.com"])
def test_regional_endpoint(standard, render, host):
    standard["config"]["agent"]["endpoint"] = host
    text = render(standard)
    assert host in text and "region not stated" not in text


def test_region_in_the_host(standard, render):
    agent = standard["config"]["agent"]
    for host in (
        "bedrock-runtime.eu-west-1.amazonaws.com",
        "europe-west4-aiplatform.googleapis.com",
        "aiplatform.eu.rep.googleapis.com",
        "eu.api.openai.com",
        "dashscope-us.aliyuncs.com",
        "cn-hongkong.dashscope.aliyuncs.com",
        "team.eu-central-1.maas.aliyuncs.com",
        "team.cn-beijing.maas.aliyuncs.com",
    ):
        agent["endpoint"] = host
        assert "region not stated" not in render(standard), host
    for host in (
        "api.openai.com",
        "dashscope.aliyuncs.com",
        "dashscope-intl.aliyuncs.com",
        "aiplatform.googleapis.com",
        "eu.api.openai.com.evil.invalid",
    ):
        agent["endpoint"] = host
        assert "region not stated by provider" in render(standard), host


def test_converse_has_no_reasoning_count(standard, render):
    words = "Bedrock Converse does not say how many of its output tokens were reasoning."
    assert words not in render(standard)
    standard["config"]["agent"]["adapter"] = "bedrock-converse"
    assert words in render(standard)


def test_no_note_about_zero_team_questions(comparison, render):
    comparison["runs"] = [
        run(q["id"], variant) for q in comparison["questions"] for variant in ("clean", ANSWER)
    ]
    assert "team question" not in render(comparison)
    comparison["runs"].pop()
    assert "1 team question had no runs with injections." in render(comparison)
