# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the SDK credential chain before starting a conversation."""

import os
from typing import Any

import boto3  # type: ignore[import-untyped]
import google.auth


def google_login() -> tuple[Any, str | None]:
    """Return the Google credentials and their project, which can be None.

    Raise ValueError if there are no Application Default Credentials.
    """
    try:
        credentials, project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
    except Exception as exc:
        raise ValueError(
            "Could not load Google Application Default Credentials "
            f"({type(exc).__name__}). Run gcloud auth application-default login."
        ) from None
    if credentials is None:
        raise ValueError(
            "Found no Google Application Default Credentials. "
            "Run gcloud auth application-default login."
        )
    return credentials, project


def aws_login() -> Any:
    """Return an AWS session.

    Raise ValueError if it has no credentials and AWS_BEARER_TOKEN_BEDROCK is unset.
    """
    try:
        session = boto3.Session()
        available = os.getenv("AWS_BEARER_TOKEN_BEDROCK") or session.get_credentials()
    except Exception as exc:
        raise ValueError(
            f"Could not load AWS credentials ({type(exc).__name__}). "
            "Run aws configure or set AWS_BEARER_TOKEN_BEDROCK."
        ) from None
    if not available:
        raise ValueError(
            "Found no AWS credentials. Run aws configure or set AWS_BEARER_TOKEN_BEDROCK."
        )
    return session
