# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""HTTP client for the XSIAM Public API: authentication headers, retries and one clear error type.

``config check`` uses it to test the connection, ``correlations pull`` to read rules one page at a time and
``correlations push`` to insert and delete rules in batches, ``correlations verify`` to check rules without saving
them, and ``correlations test`` to run a rule's XQL. One client can be shared by several threads: each thread gets its
own HTTP session.
"""

import hashlib
import json
import logging
import secrets
import string
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Any

import requests

from cortex_sync.common.exceptions import ApiError
from cortex_sync.core.config import DEFAULT_REQUEST_TIMEOUT, Credentials, InstanceConfig
from cortex_sync.core.cortex_api import endpoints

logger = logging.getLogger(__name__)

_NONCE_ALPHABET = string.ascii_letters + string.digits
_NONCE_LENGTH = 64
_RETRY_STATUS = frozenset({502, 503, 504})
_RATE_LIMITED_STATUS = 429
_MAX_ATTEMPTS = 3
_BACKOFF_SECONDS = 1.0
_MAX_RETRY_AFTER_SECONDS = 30.0
_FALLBACK_STATUS = frozenset({404, 405})
# Read-only query that matches no rule; any 2xx answer proves the key works.
_EMPTY_CORRELATIONS_QUERY: dict[str, Any] = {
    "filters": [{"field": "id", "operator": "EQ", "value": 0}],
    "search_from": 0,
    "search_to": 1,
}
_GLOBAL_RULE_ID = "global_rule_id"
_STREAM_CHUNK_BYTES = 64 * 1024
VERIFY_MAX_RULES = 10  # the server's limit per correlations/verify call
VALID, INVALID = "VALID", "INVALID"
REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class VerifyResult:
    """The server's answer for one rule: ``VALID`` (insert would accept it) or ``INVALID``, and why.

    A valid rule can still carry warnings in ``details`` (they start with ``Warning: ``).
    """

    status: str
    details: str


def build_auth_headers(credentials: Credentials) -> dict[str, str]:
    """Return the auth headers for one request.

    Standard keys send the key as-is. Advanced keys send a SHA-256 of key + nonce + timestamp,
    so a new nonce and timestamp are created on every call.
    """
    headers = {"x-xdr-auth-id": credentials.api_key_id, "Content-Type": "application/json"}
    if credentials.auth_mode == "advanced":
        nonce = "".join(secrets.choice(_NONCE_ALPHABET) for _ in range(_NONCE_LENGTH))
        timestamp = str(int(time.time() * 1000))
        headers["x-xdr-nonce"] = nonce
        headers["x-xdr-timestamp"] = timestamp
        headers["Authorization"] = hashlib.sha256(f"{credentials.api_key}{nonce}{timestamp}".encode()).hexdigest()
    else:
        headers["Authorization"] = credentials.api_key
    return headers


def _retry_after_seconds(response: requests.Response) -> float | None:
    """Return the ``Retry-After`` delay in seconds, capped, or None when it is missing or not a number.

    The HTTP-date form is not supported; the caller then falls back to its own backoff.
    """
    try:
        seconds = float(response.headers.get("Retry-After", ""))
    except ValueError:
        return None
    if seconds != seconds or seconds <= 0:  # NaN or non-positive
        return None
    return min(seconds, _MAX_RETRY_AFTER_SECONDS)


def _insert_errors(ids: list[str], reply: dict[str, Any]) -> dict[str, str]:
    """Return the error of each rule the insert did not save, by ``global_rule_id``.

    ``errors`` name rules by their index in the request; ``added_objects`` / ``updated_objects`` by
    ``global_rule_id``. A rule the reply does not mention counts as failed, so nothing is assumed saved.
    """
    errors = {
        ids[item["index"]]: str(item.get("status") or "rejected")
        for item in reply.get("errors") or []
        if isinstance(item, dict) and isinstance(item.get("index"), int) and 0 <= item["index"] < len(ids)
    }
    saved = {
        str(item.get(_GLOBAL_RULE_ID))
        for key in ("added_objects", "updated_objects")
        for item in reply.get(key) or []
        if isinstance(item, dict)
    }
    for rule_id in ids:
        if rule_id not in saved and rule_id not in errors:
            errors[rule_id] = "the server did not report a result"
    return errors


def _xql_error(exc: ApiError) -> str:
    """The server's own words for an XQL failure: the parse error (line, column, message) or ``err_msg``.

    Falls back to the original message. Only these fields are used, never the whole body.
    """
    reply = exc.body.get("reply") if isinstance(exc.body, dict) else None
    extra = reply.get("err_extra") if isinstance(reply, dict) else None
    if isinstance(extra, dict):
        parse = extra.get("parse_err")
        if isinstance(parse, dict) and parse.get("message"):
            where = f" at line {parse['line']}, column {parse['column']}" if parse.get("line") is not None else ""
            return f"XQL syntax error{where}: {parse['message']}"
        if isinstance(extra.get("err_msg"), str) and extra["err_msg"]:
            return str(extra["err_msg"])
    if isinstance(reply, dict) and isinstance(reply.get("err_msg"), str) and reply["err_msg"]:
        return str(reply["err_msg"])
    return str(exc.args[0]) if exc.args else "request failed"


class CortexClient:
    """Talks to one tenant's Public API. ``timeout`` is how many seconds to wait for the server to answer each call."""

    def __init__(
        self, instance: InstanceConfig, credentials: Credentials, *, timeout: float = DEFAULT_REQUEST_TIMEOUT
    ) -> None:
        self._instance = instance
        self._credentials = credentials
        self._timeout = timeout
        # requests.Session is not guaranteed to be thread-safe, so each thread gets its own (created on first use).
        self._session_factory = requests.Session
        self._local = threading.local()

    @property
    def _session(self) -> requests.Session:
        if not hasattr(self._local, "session"):
            self._local.session = self._session_factory()
        session: requests.Session = self._local.session
        return session

    def post(self, endpoint: str, request_data: Any, *, mutating: bool = False) -> Any:  # noqa: ANN401
        """POST ``{"request_data": request_data}`` and return the parsed JSON body.

        Connection errors, 502/503/504 and 429 (rate limited) are retried with a delay. A 429 waits for the
        server's ``Retry-After`` when it sends one (capped). A mutating call is never retried once the server has
        answered, because the change may already be applied. Calls that are safe to send twice (insert and delete by
        ``global_rule_id``) are not marked mutating.
        """
        url = f"{self._instance.xsiam_url}{endpoint}"
        body = {"request_data": request_data}
        last_error = "no attempt made"
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            delay = _BACKOFF_SECONDS * attempt
            logger.debug("POST %s (attempt %d/%d)", endpoint, attempt, _MAX_ATTEMPTS)  # never the URL
            headers = build_auth_headers(self._credentials)
            try:
                response = self._session.post(url, json=body, headers=headers, timeout=self._timeout)
            except requests.ConnectionError as exc:
                last_error = f"connection error: {type(exc).__name__}"
            except requests.Timeout:
                if mutating:
                    raise ApiError(
                        "request timed out; the change may or may not have been applied", endpoint=endpoint
                    ) from None
                last_error = "request timed out"
            except requests.RequestException as exc:
                raise ApiError(f"request failed: {type(exc).__name__}", endpoint=endpoint) from exc
            else:
                if response.status_code == _RATE_LIMITED_STATUS and not mutating:
                    last_error = "HTTP 429 (rate limited)"
                    delay = _retry_after_seconds(response) or delay
                elif response.status_code in _RETRY_STATUS and not mutating:
                    last_error = f"HTTP {response.status_code}"
                else:
                    return self._parse(endpoint, response, self._secrets(headers))
            if attempt < _MAX_ATTEMPTS:
                logger.debug("Retrying %s in %.1fs (%s)", endpoint, delay, last_error)
                time.sleep(delay)
        raise ApiError(f"failed after {_MAX_ATTEMPTS} attempts ({last_error})", endpoint=endpoint)

    def get_correlations_page(self, search_from: int, search_to: int) -> list[dict[str, Any]]:
        """Return the custom correlation rules in ``[search_from, search_to)``, in the server's default order.

        No filters and no sort are sent: the server only allows its default order (modify_time, newest first).
        """
        reply = self.post(endpoints.CORRELATIONS_GET, {"search_from": search_from, "search_to": search_to})
        objects = reply.get("objects") if isinstance(reply, dict) else None
        if not isinstance(objects, list) or not all(isinstance(item, dict) for item in objects):
            raise ApiError("unexpected response: 'objects' is not a list of rules", endpoint=endpoints.CORRELATIONS_GET)
        return objects

    def insert_correlations(self, rules: Sequence[Mapping[str, Any]]) -> dict[str, str]:
        """Create or update ``rules`` in one call. Return the error of each rule not saved, by ``global_rule_id``.

        The server matches each rule by its ``global_rule_id``: an existing custom rule with that ID is updated,
        otherwise a new rule is created with it. Sending it twice gives the same result, so it is retried like a
        read. The server answers 200 (all saved), 207 (some failed) or 400 (all failed), each with per-rule results.
        """
        endpoint = endpoints.CORRELATIONS_INSERT
        try:
            reply = self.post(endpoint, [dict(rule) for rule in rules])
        except ApiError as exc:
            if exc.status_code != 400 or not isinstance(exc.body, dict) or "errors" not in exc.body:
                raise
            reply = exc.body
        if not isinstance(reply, dict):
            raise ApiError("unexpected response: not an object", endpoint=endpoint)
        return _insert_errors([str(rule[_GLOBAL_RULE_ID]) for rule in rules], reply)

    def delete_correlations(self, global_rule_ids: Sequence[str]) -> None:
        """Delete the custom rules with these ``global_rule_id`` values in one call (rules already gone are fine).

        Sending it twice gives the same result, so it is retried like a read. The server never deletes content-pack
        rules.
        """
        request = {"filters": [{"field": _GLOBAL_RULE_ID, "operator": "IN", "value": list(global_rule_ids)}]}
        self.post(endpoints.CORRELATIONS_DELETE, request)

    def verify_correlations(self, rules: Sequence[Mapping[str, Any]]) -> list[VerifyResult]:
        """Check up to ``VERIFY_MAX_RULES`` rules the way insert would, without creating or changing anything.

        Return one result per rule, in order. Read-only, so it is retried like a read. The server checks the fields,
        the ``global_rule_id``, the XQL and that the name is not used by a different rule.
        """
        endpoint = endpoints.CORRELATIONS_VERIFY
        if not 0 < len(rules) <= VERIFY_MAX_RULES:
            raise ValueError(f"verify takes 1 to {VERIFY_MAX_RULES} rules per call, got {len(rules)}")
        try:
            body = self.post(endpoint, [dict(rule) for rule in rules])
        except ApiError as exc:
            if exc.status_code != 404:
                raise
            raise ApiError(
                "not available on this tenant: verify needs XSIAM 6.1.0 or later with the correlations Public API "
                "enabled",
                endpoint=endpoint,
                status_code=404,
            ) from None
        reply = body.get("reply", body) if isinstance(body, dict) else None
        results = reply.get("results") if isinstance(reply, dict) else None
        if (
            not isinstance(results, list)
            or len(results) != len(rules)
            or not all(isinstance(item, dict) for item in results)
        ):
            raise ApiError("unexpected response: 'results' does not hold one result per rule", endpoint=endpoint)
        answers = []
        for rule, item in zip(rules, results, strict=True):
            status = item.get("status")
            if status not in (VALID, INVALID):
                raise ApiError(f"unexpected response: status {status!r}", endpoint=endpoint)
            sent, answered = rule.get(_GLOBAL_RULE_ID), item.get(_GLOBAL_RULE_ID)
            if answered is not None and isinstance(sent, str) and answered != sent:
                raise ApiError("unexpected response: results are not in request order", endpoint=endpoint)
            answers.append(VerifyResult(status=status, details=str(item.get("details") or "")))
        return answers

    def start_xql_query(self, query: str, timeframe: Mapping[str, int]) -> str:
        """Start an XQL query and return its query ID. ``timeframe`` is ``{"from": ms, "to": ms}`` (epoch
        milliseconds) or ``{"relativeTime": ms}`` (the last ``ms`` before the query runs).

        ``read_only_mode`` makes the tenant reject a query that would save results (a ``target`` stage). Each start
        uses compute units, so it is never retried once the server has answered.
        """
        endpoint = endpoints.XQL_START_QUERY
        request = {"query": query, "timeframe": dict(timeframe), "read_only_mode": True}
        try:
            body = self.post(endpoint, request, mutating=True)
        except ApiError as exc:
            raise ApiError(_xql_error(exc), endpoint=endpoint, status_code=exc.status_code) from None
        query_id = body.get("reply") if isinstance(body, dict) else None
        if not isinstance(query_id, str) or not query_id:
            raise ApiError("unexpected response: no query ID", endpoint=endpoint)
        return query_id

    def get_xql_results(self, query_id: str, limit: int | None) -> dict[str, Any]:
        """Return the current state of a query: ``status``, and when done ``number_of_results``, ``results``
        (``data`` rows, or a ``stream_id`` for large results). ``limit`` None means all.

        Returns at once (``PENDING`` while the query or the export of large results runs). Read-only, so retried.
        """
        endpoint = endpoints.XQL_GET_RESULTS
        request: dict[str, Any] = {"query_id": query_id, "pending_flag": True, "format": "json"}
        if limit is not None:
            request["limit"] = limit
        try:
            body = self.post(endpoint, request)
        except ApiError as exc:
            raise ApiError(_xql_error(exc), endpoint=endpoint, status_code=exc.status_code) from None
        reply = body.get("reply") if isinstance(body, dict) else None
        if not isinstance(reply, dict) or not isinstance(reply.get("status"), str):
            raise ApiError("unexpected response: no query status", endpoint=endpoint)
        return reply

    def download_xql_stream(self, stream_id: str, destination: IO[bytes]) -> int:
        """Write the rows behind ``stream_id`` (JSON lines, uncompressed) to ``destination``; return the row count.

        Streamed in chunks, so large results never sit in memory. Not retried: the caller restarts on failure.
        """
        endpoint = endpoints.XQL_GET_RESULTS_STREAM
        body = {"request_data": {"stream_id": stream_id, "is_gzip_compressed": False}}
        headers = build_auth_headers(self._credentials)
        try:
            response = self._session.post(
                f"{self._instance.xsiam_url}{endpoint}",
                json=body,
                headers=headers,
                timeout=self._timeout,
                stream=True,
            )
        except requests.RequestException as exc:
            raise ApiError(f"request failed: {type(exc).__name__}", endpoint=endpoint) from exc
        with response:
            if response.status_code >= 400:
                self._parse(endpoint, response, self._secrets(headers))  # raises ApiError with a clear message
            rows = 0
            ends_with_newline = True
            try:
                for chunk in response.iter_content(chunk_size=_STREAM_CHUNK_BYTES):
                    if chunk:
                        destination.write(chunk)
                        rows += chunk.count(b"\n")
                        ends_with_newline = chunk.endswith(b"\n")
            except requests.RequestException as exc:
                raise ApiError(f"download interrupted: {type(exc).__name__}", endpoint=endpoint) from exc
            if not ends_with_newline:
                destination.write(b"\n")
                rows += 1
        return rows

    def check_connection(self) -> str:
        """Make one cheap read-only call. Return the endpoint that answered. Raise ApiError otherwise."""
        try:
            self.post(endpoints.API_KEYS_VALIDATE, {})
        except ApiError as exc:
            if exc.status_code not in _FALLBACK_STATUS:
                raise
            logger.debug(
                "%s not served (HTTP %s); trying %s", exc.endpoint, exc.status_code, endpoints.CORRELATIONS_GET
            )
            self.post(endpoints.CORRELATIONS_GET, _EMPTY_CORRELATIONS_QUERY)
            return endpoints.CORRELATIONS_GET
        return endpoints.API_KEYS_VALIDATE

    def _secrets(self, headers: Mapping[str, str]) -> tuple[str, ...]:
        """Never shown: the key, and the ``Authorization`` value sent (the key itself, or its per-request hash)."""
        return tuple({self._credentials.api_key, headers["Authorization"]})

    @staticmethod
    def _parse(endpoint: str, response: requests.Response, hidden: Sequence[str]) -> Any:  # noqa: ANN401
        """Return the JSON body, or raise ApiError. Partial-success bodies (HTTP 207) are returned.

        Every reply is read through here, so ``hidden`` values (see ``_secrets``) are replaced in the raw text before
        anything else sees it: a proxy or server that echoes the request headers cannot put the key in a message,
        a verify result or an output file. 401 and 403 get a fixed message without the response body.
        """
        if response.status_code == 401:
            raise ApiError(
                "authentication failed: check the API key ID, the key and the auth mode (standard/advanced)",
                endpoint=endpoint,
                status_code=401,
            )
        if response.status_code == 403:
            raise ApiError(
                "forbidden: check the API key and its role, or the tenant IP allow-list",
                endpoint=endpoint,
                status_code=403,
            )
        text = response.text
        for value in hidden:
            text = text.replace(value, REDACTED)
        if response.status_code >= 400:
            try:
                body = json.loads(text)
            except ValueError:
                body = None
            raise ApiError(
                text.strip()[:500] or response.reason,
                endpoint=endpoint,
                status_code=response.status_code,
                body=body,
            )
        try:
            return json.loads(text)
        except ValueError:
            # A web page (the console host, a login or proxy page) answers 200 with HTML. Never show the body.
            content_type = response.headers.get("Content-Type", "").split(";")[0].strip() or "no Content-Type"
            raise ApiError(
                f"the reply is not JSON ({content_type}): xsiam_url must be the Public API URL "
                "(Settings > Configurations > API Keys > Copy API URL), not the web console URL",
                endpoint=endpoint,
                status_code=response.status_code,
            ) from None
