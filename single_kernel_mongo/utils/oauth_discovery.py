#!/usr/bin/env python3
# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Shared OIDC issuer discovery helpers.

Used by both the config-server-side ``OAuthManager`` (to fully validate a
provider before storing it) and mongos-side status checks (to verify the
issuer forwarded through the ``cluster`` relation is still reachable),
without either depending on the other's manager.
"""

from __future__ import annotations

from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

import requests

from single_kernel_mongo.exceptions import (
    OauthInvalidDiscoveryError,
    OauthIssuerTLSError,
    OauthIssuerUnreachableError,
)


def fetch_issuer_discovery(issuer: str, ca: str | None, timeout: float = 5) -> bytes:
    """Fetch an OIDC issuer's discovery metadata using a temporary CA bundle when supplied.

    The temporary CA file is cleaned up on success and failure.
    The timeout is passed to Requests in seconds for connection and read operations.

    Raises:
        OauthIssuerTLSError: HTTPS is required, or certificate verification failed.
        OauthIssuerUnreachableError: A network failure or retryable HTTP error occurred.
        OauthInvalidDiscoveryError: The URL or HTTP response is invalid.
    """
    try:
        scheme = urlsplit(issuer).scheme
    except ValueError as err:
        raise OauthInvalidDiscoveryError("Discovery URL is invalid.") from err
    if scheme != "https":
        raise OauthIssuerTLSError("The OAuth issuer must use HTTPS.")

    discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    try:
        if ca:
            with NamedTemporaryFile(mode="w", encoding="utf-8") as bundle:
                bundle.write(ca)
                bundle.flush()
                response = requests.get(discovery_url, verify=bundle.name, timeout=timeout)
        else:
            response = requests.get(discovery_url, timeout=timeout)
        response.raise_for_status()
        return response.content
    except requests.HTTPError as err:
        if err.response is not None and 500 <= err.response.status_code < 600:
            raise OauthIssuerUnreachableError("OAuth issuer is temporarily unavailable.") from err
        raise OauthInvalidDiscoveryError("Discovery request failed.") from err
    except requests.exceptions.SSLError as err:
        raise OauthIssuerTLSError("OAuth issuer certificate verification failed.") from err
    except (requests.exceptions.InvalidURL, ValueError) as err:
        raise OauthInvalidDiscoveryError("Discovery URL or response is invalid.") from err
    except (requests.RequestException, OSError) as err:
        raise OauthIssuerUnreachableError("OAuth issuer is unreachable.") from err
