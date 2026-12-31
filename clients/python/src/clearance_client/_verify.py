"""Verification of a clearance token (sdk/gate's VerifyToken, in Python). The only module that needs `cryptography`,
an optional extra (`clearance-core-client[verify]`): the base install stays dependency-free and imports this lazily.

A token is a DSSE envelope (payloadType application/vnd.clearance.token.v1+json) signed ES256 (ECDSA P-256, SHA-256,
ASN.1 DER) over DSSE's PAE. The shared vectors (schemas/vectors/token-v1.json) are checked in Go and in Python alike.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import warnings
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .errors import TokenVerificationError

PAYLOAD_TYPE = "application/vnd.clearance.token.v1+json"
TOKEN_TYPE = "clearance.token/v1"
MAX_ENVELOPE_BYTES = 8 << 20
MAX_KEY_FILE_BYTES = 64 << 10
MAX_SIGNATURES = 4
MAX_LIFETIME = 24 * 3600
LEEWAY = 30
KIND_MANIFEST_TREE, KIND_TERRAFORM_PLAN = "manifest-tree", "terraform-plan"

_PEM = re.compile(rb"-----BEGIN ([A-Z ]+)-----.*?-----END \1-----", re.S)
_EXPECT_KEYS = {"issuer", "kind", "root", "commit", "scope", "environment", "app"}

Keys = dict[str, "ec.EllipticCurvePublicKey"]


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def thumbprint(pub: ec.EllipticCurvePublicKey) -> str:
    """The RFC 7638 thumbprint of a P-256 key: the key id the core gives its signing key."""
    if not isinstance(pub.curve, ec.SECP256R1):
        raise ValueError("not a P-256 public key")
    n = pub.public_numbers()
    canon = '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (_b64url(n.x.to_bytes(32, "big")),
                                                            _b64url(n.y.to_bytes(32, "big")))
    return _b64url(hashlib.sha256(canon.encode()).digest())


def _jwk_key(k: Mapping[str, Any]) -> ec.EllipticCurvePublicKey:
    try:
        x, y = _unb64url(k["x"]), _unb64url(k["y"])
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise ValueError("a key with bad coordinates") from exc
    if len(x) != 32 or len(y) != 32:
        raise ValueError("a key with bad coordinates")
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except ValueError as exc:
        raise ValueError("a key that is not on P-256") from exc


_JWK_FIELDS = {"kty", "crv", "alg", "use", "kid", "x", "y"}


def _ours(k: Mapping[str, Any]) -> bool:
    return (k["kty"] == "EC" and k.get("crv") == "P-256" and k.get("alg", "ES256") == "ES256"
            and k.get("use", "sig") == "sig")


def read_jwks(jwks: Any, *, strict: bool = False) -> tuple[Keys, list[Mapping[str, Any]]]:
    """A key set (GET /v1/keys, or a file that holds one) as the keys that can be used, by id, and the entries that were
    skipped because they are of a kind this release does not know (RFC 7517, section 5).

    The rule is the Go verifier's (internal/token/jwks.go), and schemas/vectors/jwks-v1.json holds both to it. An entry
    that is no object, or whose kty is missing, empty or no text, refuses the set. An entry is ours when kty is EC, crv
    is P-256, alg is absent or ES256, and use is absent or sig: it is checked, its kid must be its recomputed thumbprint
    (a key set cannot alias one key under another's id), and one bad key of ours refuses the set. Any other entry is
    skipped: only those four members decide it, and its kid counts for nothing. strict also refuses a member that a key
    of ours, or the set, does not have."""
    if not isinstance(jwks, Mapping) or not isinstance(jwks.get("keys", []), list):
        raise ValueError("the key set is not an object with a list of keys")
    if strict and set(jwks) - {"keys"}:
        raise ValueError(f"the key set has an unknown field {sorted(set(jwks) - {'keys'})[0]!r}")
    out: Keys = {}
    skipped: list[Mapping[str, Any]] = []
    for k in jwks.get("keys", []):
        if not isinstance(k, Mapping) or not isinstance(k.get("kty"), str) or not k["kty"]:
            raise ValueError("a key that is not an object with a kty")
        if not _ours(k):
            skipped.append(k)
            continue
        if strict and set(k) - _JWK_FIELDS:
            raise ValueError(f"a key has an unknown field {sorted(set(k) - _JWK_FIELDS)[0]!r}")
        if not isinstance(k.get("kid"), str):
            raise ValueError("a key without a string kid")
        pub = _jwk_key(k)
        if thumbprint(pub) != k["kid"]:
            raise ValueError(f"key {k['kid']!r}: kid is not the key's thumbprint")
        out[k["kid"]] = pub
    return out, skipped


def keys_from_jwks(jwks: Any) -> Keys:
    """read_jwks for a caller that has nobody to tell about a skipped key."""
    return read_jwks(jwks)[0]


def _kind(k: Mapping[str, Any]) -> str:
    """The kty of a skipped entry, and for EC also what is not ours. For messages: quoted and cut."""
    out = repr(k["kty"][:64])
    if k["kty"] == "EC":
        out += "".join(f" {f} {str(k[f])[:64]!r}" for f in ("crv", "alg", "use") if f in k)
    return out


def only_unknown_kinds(keys: Keys, skipped: list[Mapping[str, Any]]) -> str:
    """What to say when a key set held keys and none that can be used, with their kinds; "" when that is not so."""
    if keys or not skipped:
        return ""
    kinds = sorted({_kind(k) for k in skipped})
    more = ", ..." if len(kinds) > 5 else ""
    return f"the key set holds only keys of a kind this release does not know (kty {', '.join(kinds[:5])}{more})"


def parse_public_keys(raw: bytes) -> Keys:
    """Public keys from a file: PKIX "PUBLIC KEY" PEM blocks (as `openssl ec -pubout` writes them), or a JWKS.
    An entry of a JWKS that is of a kind this release does not know is skipped with a warning (on stderr by default)."""
    if len(raw) > MAX_KEY_FILE_BYTES:
        raise ValueError(f"public keys over {MAX_KEY_FILE_BYTES} bytes")
    out: Keys = {}
    for m in _PEM.finditer(raw):
        if m.group(1) != b"PUBLIC KEY":
            raise ValueError(f"a {m.group(1).decode()!r} PEM block is not a public key")
        pub = serialization.load_pem_public_key(m.group(0))
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
            raise ValueError("the public key is not ECDSA P-256")
        out[thumbprint(pub)] = pub
    if out:
        return out
    try:
        out, skipped = read_jwks(json.loads(raw))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"the public keys are neither PEM nor a JWKS ({exc})") from exc
    if not out:
        why = only_unknown_kinds(out, skipped)
        raise ValueError("no public key in the input" + (f": {why}" if why else ""))
    for k in skipped:
        warnings.warn(f"the key {str(k.get('kid'))[:64]!r} of the key file is skipped and does not count: this release does "
                      f"not know its kind (kty {_kind(k)})", stacklevel=2)
    return out


def load_key_file(path: str) -> Keys:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_KEY_FILE_BYTES + 1)
    return parse_public_keys(raw)


def _pae(payload_type: str, payload: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _b64(s: Any) -> bytes:
    if not isinstance(s, str):
        raise ValueError("not a string")
    return base64.b64decode(s, validate=True)


def _envelope(token: Any) -> dict[str, Any]:
    """The DSSE envelope of a GateTokenView, a TokenEnvelope, or either as a dict."""
    if hasattr(token, "to_dict"):
        token = token.to_dict()
    if isinstance(token, Mapping) and "dsse" in token:
        token = token["dsse"]
    if not isinstance(token, Mapping):
        raise TokenVerificationError("malformed", "the token is not a token view or a DSSE envelope")
    return dict(token)


def verify_signature(env: Mapping[str, Any], keys: Callable[[str], "ec.EllipticCurvePublicKey | None"]) -> bytes:
    """Check the envelope's signature against keys (a lookup by key id) and return the signed payload."""
    try:
        if len(json.dumps(env)) > MAX_ENVELOPE_BYTES:
            raise TokenVerificationError("malformed", f"over {MAX_ENVELOPE_BYTES} bytes")
        if set(env) - {"payloadType", "payload", "signatures"} or env.get("payloadType") != PAYLOAD_TYPE:
            raise TokenVerificationError("malformed", "not a clearance token envelope")
        sigs = env.get("signatures")
        if not isinstance(sigs, list) or not 1 <= len(sigs) <= MAX_SIGNATURES:
            raise TokenVerificationError("malformed", f"one to {MAX_SIGNATURES} signatures")
        payload = _b64(env.get("payload"))
        digest_input = _pae(PAYLOAD_TYPE, payload)
        known = False
        for s in sigs:
            if not isinstance(s, Mapping) or set(s) - {"keyid", "sig"}:
                raise TokenVerificationError("malformed", "a signature entry")
            kid = s.get("keyid", "")
            if not isinstance(kid, str):
                raise TokenVerificationError("malformed", "a signature's keyid is not a string")
            pub = keys(kid)
            if pub is None:
                continue
            known = True
            try:
                pub.verify(_b64(s.get("sig")), digest_input, ec.ECDSA(hashes.SHA256()))
                return payload
            except (InvalidSignature, ValueError):
                continue
        raise TokenVerificationError("signature" if known else "unknown_key")
    except (ValueError, binascii.Error) as exc:
        raise TokenVerificationError("malformed", str(exc)) from exc


# The claim fields Go's token.Claims has, at each level: its strictJSON refuses any other (DisallowUnknownFields).
_OBJECT = {"apiVersion", "kind", "namespace", "name", "rendered", "changed", "op"}
_APPROVAL = {"sub", "iss", "person", "via", "role", "at", "kind"}
_CLAIM_FIELDS = {
    "": {"_type", "iss", "sub", "iat", "exp", "nonce", "clearance", "subjects", "objects", "target", "tier", "policy",
         "provenance", "approvals"},
    "clearance": {"id", "cleared_by", "decided_at"},
    "subjects": {"kind", "repo", "pr", "commit", "base", "tree_root", "plan_digest", "images"},
    "target": {"cluster", "env", "app"},
    "policy": {"ref", "version", "engine", "verdict", "bundle"},
    "provenance": {"level", "check", "proposer", "proposer_kind", "agent", "task_id"},
}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    d: dict[str, Any] = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r}")
        d[k] = v
    return d


def _no_unknown_fields(c: dict[str, Any]) -> None:
    for path, fields in _CLAIM_FIELDS.items():
        obj = c if path == "" else c.get(path)
        if isinstance(obj, dict) and set(obj) - fields:
            raise ValueError(f"unknown claim field {sorted(set(obj) - fields)[0]!r}")
    for path, fields in (("objects", _OBJECT), ("approvals", _APPROVAL)):
        for item in c.get(path) or []:
            if isinstance(item, dict) and set(item) - fields:
                raise ValueError(f"unknown claim field {sorted(set(item) - fields)[0]!r} in {path}")


def check_claims(payload: bytes, *, change_id: str, expect: Mapping[str, Any], nonce: str,
                 now: float) -> dict[str, Any]:
    """The claims of a signed payload, checked as sdk/gate's VerifyToken does: the claims' own shape, issuer, expiry
    (30 s of clock leeway), change id, the served nonce, the subject kind and root, and the commit and target when
    expect names them."""
    try:
        c = json.loads(payload, object_pairs_hook=_no_duplicates)  # trailing data is a ValueError too
        _no_unknown_fields(c)
        iat, exp = c["iat"], c["exp"]
        subjects, target, clearance = c["subjects"], c["target"], c["clearance"]
        if not all(isinstance(v, dict) for v in (subjects, target, clearance)):
            raise TypeError
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (iat, exp)):
            raise TypeError
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise TokenVerificationError("malformed", f"the claims: {exc}") from exc
    sub = c.get("sub")
    if (c.get("_type") != TOKEN_TYPE or not c.get("iss") or not sub or not c.get("nonce") or iat <= 0 or exp <= iat
            or exp - iat > MAX_LIFETIME or not (subjects.get("tree_root") or subjects.get("plan_digest"))
            or clearance.get("id") != sub):
        raise TokenVerificationError("malformed", "the claims do not hold a token's required fields")
    if c["iss"] != expect["issuer"]:
        raise TokenVerificationError("issuer", repr(c["iss"]))
    if now >= exp + LEEWAY:
        raise TokenVerificationError("expired")
    if now + LEEWAY < iat:
        raise TokenVerificationError("not_yet_valid")
    if sub != change_id:
        raise TokenVerificationError("mismatch", f"the token is for {sub!r}, not {change_id!r}")
    if not nonce or c["nonce"] != nonce:
        raise TokenVerificationError("replay", "the nonce is not the one the core served")
    kind, want_root = expect["kind"], str(expect["root"])
    if kind == KIND_TERRAFORM_PLAN:
        have = subjects.get("plan_digest", "")
    elif kind == KIND_MANIFEST_TREE:
        have = str(subjects.get("tree_root", "")).removeprefix("sha256:")
        want_root = want_root.removeprefix("sha256:")  # both forms name one digest, as in the Go gate
    else:
        raise TokenVerificationError("malformed", f"{kind!r} is not a subject kind a token covers")
    if subjects.get("kind") != kind or have != want_root:
        raise TokenVerificationError("mismatch", f"the token's subject is not the {kind} {expect['root']!r}")
    for what, want, got in (("commit", expect.get("commit"), subjects.get("commit")),
                            ("cluster", expect.get("scope"), target.get("cluster")),
                            ("environment", expect.get("environment"), target.get("env")),
                            ("app", expect.get("app"), target.get("app"))):
        if want and want != got:
            raise TokenVerificationError("mismatch", f"the {what} is {got!r}, not {want!r}")
    return c


def check_expect(expect: Mapping[str, Any]) -> None:
    unknown = set(expect) - _EXPECT_KEYS
    if unknown:
        raise ValueError(f"unknown expect keys {sorted(unknown)}; known: {sorted(_EXPECT_KEYS)}")
    missing = [k for k in ("issuer", "kind", "root") if not expect.get(k)]
    if missing:
        raise ValueError(f"expect needs {', '.join(missing)}")


def verify(change_id: str, token: Any, *, expect: Mapping[str, Any], keys: Callable[[str], Any], now: float) -> dict:
    check_expect(expect)
    env = _envelope(token)
    nonce = ""
    if hasattr(token, "nonce"):
        nonce = token.nonce
    elif isinstance(token, Mapping):
        nonce = token.get("nonce", "")
    payload = verify_signature(env, keys)
    return check_claims(payload, change_id=change_id, expect=expect, nonce=nonce, now=now)


def normalize_thumbprints(values: Iterable[str]) -> frozenset[str]:
    return frozenset(v.strip() for v in values if v and v.strip())
