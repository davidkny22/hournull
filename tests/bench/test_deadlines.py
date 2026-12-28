# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""The benchmark sets the deadline for the whole question."""

import asyncio
import os
from unittest.mock import patch

import httpx2
import pytest

from hournull.models.connection import providers
from tests.models.test_setup import KEY, SETUPS, build


@pytest.mark.parametrize("provider", ["google", "converse"])
def test_benchmark_owns_deadline(provider):
    seen = []

    async def send(client, request, **kwargs):
        seen.append(request.extensions["timeout"])
        reply = {
            "steps": [],
            "output": {"message": {"role": "assistant", "content": []}},
            "usage": {},
        }
        return httpx2.Response(200, request=request, json=reply)

    env = dict(SETUPS[provider][0])
    env[providers[provider]["address"]] = "https://127.0.0.1"
    if provider == "converse":
        env.update(AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true")
    with patch.dict(os.environ, env, clear=True), patch.object(httpx2.AsyncClient, "send", send):
        adapter = build(provider)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        asyncio.run(asyncio.wait_for(adapter.turn(conv), 15))
    assert len(seen) == 1 and set(seen[0].values()) == {None}
