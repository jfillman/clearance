"""The client's exceptions. A deny is never one of them: it is an EvaluationResult with decision False."""

from __future__ import annotations

# Why the core is unavailable (CoreUnavailable.reason).
BREAKER_OPEN = "breaker_open"  # the breaker is open: nothing was sent
CONNECTION = "connection"  # connect or transport failure
TIMEOUT = "timeout"  # the attempt passed the client's timeout
SERVER_ERROR = "server_error"  # a 5xx answer


class ClearanceClientError(Exception):
    """The base of every exception this package raises."""


class CoreUnavailable(ClearanceClientError):
    """The core is unreachable: the breaker is open, the connection failed, an attempt timed out, or the core
    answered 5xx (after the retry, where the call is retried). The caller's outage policy acts on it: fail closed.
    retry_after is set on a 503 that carried a Retry-After (the core was busy and did not act): a sender keeps the
    request and sends it again after that many seconds (None otherwise)."""

    def __init__(self, op: str, reason: str, *, status: int | None = None, attempts: int = 0, detail: str = "",
                 retry_after: float | None = None):
        self.op, self.reason, self.status, self.attempts, self.detail = op, reason, status, attempts, detail
        self.retry_after = retry_after
        msg = f"clearance core unavailable: {op}: {reason}"
        if status is not None:
            msg += f" (HTTP {status})"
        if detail:
            msg += f": {detail}"
        super().__init__(msg)


class CoreRequestError(ClearanceClientError):
    """A 4xx answer: the core refused the request (a bad body, a caller that is not a registered provider, a
    conflict). Retrying it unchanged gets the same answer. rule and hint are set by the gate's refusals. The exception
    is 429 (the sender is over a rate; the core did not act): retry_after is its Retry-After in seconds, and the same
    request is sent again after that wait (None on every other status)."""

    def __init__(self, op: str, status: int, message: str, *, rule: str = "", hint: str = "",
                 docs: str = "", retry_after: float | None = None):
        self.op, self.status, self.message, self.rule, self.hint = op, status, message, rule, hint
        self.docs = docs  # the URL of the page that explains rule, when the core sent one
        self.retry_after = retry_after
        msg = f"clearance core refused {op}: HTTP {status}: {message}"
        if rule:
            msg += f" [{rule}]"
        super().__init__(msg)


class BadResponse(ClearanceClientError):
    """An answer the client could not read (a body that does not fit the contract, an unexpected status, an
    oversized body). The core answered, so the breaker does not count it; it is still no decision."""

    def __init__(self, op: str, status: int, detail: str):
        self.op, self.status, self.detail = op, status, detail
        super().__init__(f"clearance core: unreadable response to {op} (HTTP {status}): {detail}")


class TokenUnavailable(ClearanceClientError):
    """The bearer token could not be read; nothing was sent."""


class VerifyUnavailable(ClearanceClientError, ImportError):
    """Token verification needs the optional `cryptography` package, which is not installed. Install the extra:
    pip install "clearance-core-client[verify]" (or pip install cryptography)."""

    def __init__(self, what: str):
        super().__init__(
            f"{what} needs the cryptography package: install the extra with "
            '`pip install "clearance-core-client[verify]"` (or `pip install cryptography`)')


class TokenVerificationError(ClearanceClientError):
    """A clearance token must not be acted on. reason tells why, in the words the shared vectors
    (schemas/vectors/token-v1.json) use: missing (no token, with require_token), malformed, unknown_key (no key of the
    core's holds the token's key id), unpinned_key (a pin is set and the token's key is not pinned), signature,
    expired, not_yet_valid, issuer, replay (the nonce is not the one the core served), mismatch (the token is bound to
    another change, root, commit or target than expected), keys (the core's keys could not be fetched)."""

    def __init__(self, reason: str, detail: str = ""):
        self.reason, self.detail = reason, detail
        super().__init__(f"clearance token refused: {reason}" + (f": {detail}" if detail else ""))
