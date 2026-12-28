# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Send a single request through a provider SDK."""

import os
import re
import tomllib
from collections.abc import Callable, Coroutine
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anthropic
import httpx2
import openai

from . import Object, ProviderError, RetryableError, Turn
from .status import embedded_error, embedded_failure, failure
from .usage import decode_reply

with Path(__file__).with_name("providers.toml").open("rb") as stream:
    providers = tomllib.load(stream)


def report_errors[**P](
    fn: Callable[P, Coroutine[Any, Any, Turn]],
) -> Callable[P, Coroutine[Any, Any, Turn]]:
    """Return the function with every unexpected exception turned into a ProviderError.

    The error names only the class of the exception, because its text can hold request data.
    """

    @wraps(fn)
    async def turn(*args: P.args, **kwargs: P.kwargs) -> Turn:
        try:
            return await fn(*args, **kwargs)
        except ProviderError:
            raise
        except Exception as exc:
            error = ProviderError(
                f"The request failed with {type(exc).__name__}. "
                "Check --model-params and the address of the provider."
            )
            error.sdk_error = exc
            raise error from None

    return turn


def settings(family: str, provider: str, params: Object) -> Object:
    """Return the entry of providers.toml for a provider and an API family.

    Raise ValueError if the family has no such provider, or if params holds a field that hournull
    sets itself.
    """
    choices = {
        route.get("provider", name): route
        for name, route in providers.items()
        if route["family"] == family
    }
    if provider not in choices:
        raise ValueError(
            f"Unknown provider {provider!a}. Set --provider to one of {', '.join(choices)}."
        )
    reserved = {
        "model",
        "models",
        "fallbacks",
        "moderation",
        "storage_routing",
        "environment",
        "continuation_token",
        "deferred_tools",
        "thread",
        "compaction",
        "resumption",
        "cached_content",
        "route",
        "enable_search",
        "search_options",
        "store",
        "storage",
        "conversation",
        "previous_response_id",
        "include",
        "input",
        "messages",
        "system",
        "instructions",
        "prompt",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "max_tool_calls",
        "plugins",
        "functions",
        "function_call",
        "stream",
        "background",
        "context_management",
        "truncation",
        "api_key",
        "auth_token",
        "authorization",
        "headers",
        "extra_headers",
        "extra_body",
        "mcp_servers",
        "container",
        "reasoning_content",
        "reasoning_details",
        "replay",
        "web_search_options",
        "previous_interaction_id",
        "system_instruction",
        "steps",
        "agent",
        "agent_config",
        "modelid",
        "toolconfig",
        "promptvariables",
        "stream_options",
        "chat_template",
        "chat_template_kwargs",
    }
    if family == "openai-chat":
        reserved.add("n")
    controls = {key.replace("_", "") for key in reserved}
    for name in params:
        if name.lower().replace("_", "") in controls or name.lower().startswith(
            ("tool_", "plugin_", "message_")
        ):
            raise ValueError(f"hournull controls {name}. Remove it from --model-params.")
    for field in ("generation_config", "additionalModelRequestFields"):
        nested = params.get(field)
        if isinstance(nested, dict):
            settings(family, provider, nested)
    return dict(choices[provider])


def required(name: str) -> str:
    """Return an environment variable. Raise ValueError if it is unset or empty."""
    value = os.environ.get(name)
    if not value:
        raise ValueError(
            f"The environment variable {name} is unset or empty. Set it and try again."
        )
    return value


def address(route: Object, **values: str) -> str:
    """Return the provider's base URL from its environment variable, or else its default.

    values fills the placeholders of the default, such as region. Raise ValueError if there is no
    address.
    """
    url = os.getenv(route["address"])
    if not url:
        template = route.get("regions", {}).get(values.get("region"), route.get("default"))
        if not template:
            raise ValueError(
                f"The environment variable {route['address']} is unset or empty. "
                "Set it to the address of the provider."
            )
        url = str(template).format(**values)
    base = url.rstrip("/")
    if route["family"] in ("openai-chat", "openai-responses"):
        return base
    return base.removesuffix("/v1")


def _reason(message: object, response: httpx2.Response, client: Any) -> str:
    """Remove credentials from a provider's explanation, including signed AWS requests."""
    headers = response.request.headers
    secrets = {headers.get(k, "") for k in ("x-api-key", "api-key", "x-amz-security-token")}
    for value in (
        getattr(client, "api_key", None),
        getattr(client, "auth_token", None),
        getattr(getattr(client, "credentials", None), "token", None),
    ):
        if isinstance(value, str):
            secrets.add(value)
    auth = headers.get("authorization", "")
    secrets.add(auth)
    if auth.startswith("Bearer "):
        secrets.add(auth.removeprefix("Bearer "))
    secrets.update(re.findall(r"(?:Credential|Signature)=([^/, ]+)", auth))
    reason = str(message)
    for secret in sorted(filter(None, secrets), key=len, reverse=True):
        reason = reason.replace(secret, "[redacted]")
    return reason


def hostname(route: Object, url: str) -> str:
    """Return the host of a provider's URL.

    Raise ValueError unless it is a plain http or https URL without a user name, query or fragment.
    """
    parts = urlsplit(url)
    if (
        parts.scheme not in ("https", "http")
        or not parts.hostname
        or parts.username
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            "The address of the provider is not a plain http or https URL. "
            f"Take any user name, query or fragment out of {route['address']}."
        )
    return parts.hostname


def _escaped(value: Any) -> Any:
    """Escape lone surrogates on the outbound copy only."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode()
    if isinstance(value, list):
        return [_escaped(item) for item in value]
    if isinstance(value, dict):
        return {_escaped(key): _escaped(item) for key, item in value.items()}
    return value


class Connection:
    """Sends requests to one provider with its login. It sets no time limit and never retries."""

    def __init__(self, route: Object, client_type: Any, **options: Any) -> None:
        self._client_type = client_type
        self.endpoint = hostname(route, options["base_url"])
        if "key" in route:
            if "local_placeholder" in route and self.endpoint in {"localhost", "127.0.0.1", "::1"}:
                options["api_key"] = os.getenv(route["key"]) or route["local_placeholder"]
            else:
                options["api_key"] = required(route["key"])
        self._options = options

    async def send(self, path: str, body: Object) -> Object:
        """Send one request and return the decoded reply.

        Raise RetryableError for a rate limit, an outage or a failed connection, ProviderRefusal if
        the login, the model or the account is refused, and ProviderError for any other rejection.
        """
        try:
            async with self._client_type(**self._options, max_retries=0, timeout=None) as client:
                response = await client.post(path, body=_escaped(body), cast_to=httpx2.Response)
                result = decode_reply(response.content)
        except (anthropic.APIConnectionError, openai.APIConnectionError):
            raise RetryableError(
                f"The connection to {self.endpoint} failed. "
                "Check the network and the address of the provider."
            ) from None
        except (anthropic.APIStatusError, openai.APIStatusError) as exc:
            status = exc.status_code
            raise failure(
                status, _reason(exc.message, exc.response, client), exc.response.headers, exc.body
            ) from None
        if not isinstance(result, dict):
            raise ProviderError("The provider returned an invalid response.")
        if result.get("error"):
            status, message = embedded_error(result)
            raise embedded_failure(
                status,
                _reason(message, response, client),
                response.headers,
                result,
            )
        return result
