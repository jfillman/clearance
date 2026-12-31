"""CoreClient.verify_token against the shared vectors (schemas/vectors/token-v1.json, also checked by
sdk/gate's TestTokenVectors), and the pin options. Needs the `verify` extra (cryptography); the tests that do not
are at the end. The key set is a stub serving the vector's JWKS: no core runs. The key set vectors
(schemas/vectors/jwks-v1.json, also checked by internal/token's TestJWKSVectors) are served over HTTP."""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import REPO

pytest.importorskip("cryptography")

from clearance_client import (  # noqa: E402
    BadResponse,
    CoreClient,
    CoreRequestError,
    CoreUnavailable,
    TokenUnavailable,
    TokenVerificationError,
    VerifyUnavailable,
)
from clearance_client import _models as m  # noqa: E402
from clearance_client import _verify  # noqa: E402

V = json.loads((REPO / "schemas" / "vectors" / "token-v1.json").read_text())
CASES = V["cases"]
KEY_SETS = json.loads((REPO / "schemas" / "vectors" / "jwks-v1.json").read_text())["cases"]
ISSUER = V["tokens"]["manifest-tree"]["expect"]["issuer"]


def client(served: str = "key", **kw) -> CoreClient:
    """A client whose core serves the vector key `served` (what a core would)."""
    c = CoreClient("http://127.0.0.1:1", **kw)
    c._key_set = lambda: V["keys"][served]["jwks"]  # type: ignore[method-assign]
    return c


def expect(e: dict) -> dict:
    return {k: v for k, v in e.items() if k != "change_id" and v}


def verify(c: CoreClient, case: dict):
    tk = V["tokens"][case["token"]]
    view = {"dsse": case.get("envelope") or tk["envelope"], "nonce": tk["nonce"] if case.get("nonce") is None else case["nonce"]}
    return c.verify_token(case["expect"]["change_id"], view, expect=expect(case["expect"]), now=case["now"])


def ids(cases):
    return [c["name"] for c in cases]


def test_vectors_are_what_the_go_side_wrote():
    assert V["suite"] == "clearance.token/v1"
    assert sum(c["ok"] for c in CASES) >= 3 and sum(not c["ok"] for c in CASES) >= 15


@pytest.mark.parametrize("case", [c for c in CASES if c["ok"]], ids=ids([c for c in CASES if c["ok"]]))
def test_valid_vectors_verify(case):
    claims = verify(client(), case)
    assert claims == V["tokens"][case["token"]]["claims"]


@pytest.mark.parametrize("case", [c for c in CASES if not c["ok"]], ids=ids([c for c in CASES if not c["ok"]]))
def test_each_tampered_vector_is_refused(case):
    with pytest.raises(TokenVerificationError) as e:
        verify(client(), case)
    assert e.value.reason == case["reason"], e.value


@pytest.mark.parametrize("keyname", ["key", "other"])
def test_both_key_encodings_agree(keyname):
    k = V["keys"][keyname]
    from_pem = _verify.parse_public_keys(k["pem"].encode())
    from_jwks = _verify.parse_public_keys(json.dumps(k["jwks"]).encode())
    assert list(from_pem) == list(from_jwks) == [k["thumbprint"]]
    assert _verify.thumbprint(from_pem[k["thumbprint"]]) == k["thumbprint"]


def test_an_expected_tree_root_may_carry_its_prefix():
    case = copy.deepcopy(next(c for c in CASES if c["name"] == "valid manifest-tree token"))
    root = case["expect"]["root"].removeprefix("sha256:")
    for form in (root, "sha256:" + root):
        case["expect"]["root"] = form
        assert verify(client(), case)["sub"] == case["expect"]["change_id"]
    case["expect"]["root"] = "sha256:" + "0" * 64
    with pytest.raises(TokenVerificationError) as e:
        verify(client(), case)
    assert e.value.reason == "mismatch"


@pytest.mark.parametrize("failure", [
    CoreUnavailable("getKeys", "timeout"), CoreRequestError("getKeys", 404, "no"), BadResponse("getKeys", 200, "no"),
    TokenUnavailable("no token file")], ids=lambda f: type(f).__name__)
def test_keys_that_cannot_be_fetched_are_a_refusal(failure):
    c = client()

    def fail():
        raise failure

    c._key_set = fail  # type: ignore[method-assign]
    with pytest.raises(TokenVerificationError) as e:
        verify(c, next(c for c in CASES if c["ok"]))
    assert e.value.reason == "keys" and e.value.__cause__ is failure


# ---- the pin ----------------------------------------------------------------------------------------------------

VALID = next(c for c in CASES if c["name"] == "valid manifest-tree token")
FOREIGN = next(c for c in CASES if c["name"] == "signed by a key the verifier does not hold")


def pin_file(tmp_path, keyname="key", form="pem"):
    p = tmp_path / f"pin.{form}"
    k = V["keys"][keyname]
    p.write_text(k["pem"] if form == "pem" else json.dumps(k["jwks"]))
    return p


@pytest.mark.parametrize("form", ["pem", "json"])
def test_a_pinned_key_file_verifies_without_asking_the_core(tmp_path, form):
    c = CoreClient("http://127.0.0.1:1", trusted_key_file=pin_file(tmp_path, form=form))
    c.keys = lambda: pytest.fail("a pinned file key needs no fetch")  # type: ignore[method-assign]
    assert verify(c, VALID)["sub"] == VALID["expect"]["change_id"]


def test_a_pinned_thumbprint_uses_the_key_the_core_serves():
    c = client(trusted_thumbprints=[V["keys"]["key"]["thumbprint"]])
    assert verify(c, VALID)["sub"] == VALID["expect"]["change_id"]


def test_a_thumbprint_may_be_one_string():
    assert verify(client(trusted_thumbprints=V["keys"]["key"]["thumbprint"]), VALID)


def test_a_token_from_an_unpinned_key_is_refused_even_when_the_core_serves_that_key(tmp_path):
    # A substituted core serves its own key at /v1/keys and a token signed by it: the pin refuses.
    other_case = {**VALID, "token": "other-signer"}
    for kw in ({"trusted_key_file": pin_file(tmp_path)}, {"trusted_thumbprints": [V["keys"]["key"]["thumbprint"]]}):
        with pytest.raises(TokenVerificationError) as e:
            verify(client("other", **kw), other_case)
        assert e.value.reason == "unpinned_key"
    # The same token and core with no pin verify: the pin is what refuses.
    assert verify(client("other"), other_case)


def test_a_core_serving_a_pinned_thumbprint_under_another_key_is_not_trusted():
    # The JWKS claims the pinned kid for the other key: its recomputed thumbprint is not the kid, so it is refused.
    forged = copy.deepcopy(V["keys"]["other"]["jwks"])
    forged["keys"][0]["kid"] = V["keys"]["key"]["thumbprint"]
    c = CoreClient("http://127.0.0.1:1", trusted_thumbprints=[V["keys"]["key"]["thumbprint"]])
    c._key_set = lambda: forged  # type: ignore[method-assign]
    with pytest.raises(TokenVerificationError) as e:
        verify(c, VALID)
    assert e.value.reason == "keys"


def test_a_pinned_thumbprint_the_core_does_not_serve_is_refused():
    c = client("other", trusted_thumbprints=[V["keys"]["key"]["thumbprint"]])
    with pytest.raises(TokenVerificationError) as e:
        verify(c, VALID)
    assert e.value.reason == "unknown_key"


def test_a_pin_still_refuses_a_tampered_token(tmp_path):
    case = next(c for c in CASES if c["name"] == "the signature bit flipped")
    with pytest.raises(TokenVerificationError) as e:
        verify(client(trusted_key_file=pin_file(tmp_path)), case)
    assert e.value.reason == "signature"


def test_a_missing_token_is_refused_with_require_token():
    with pytest.raises(TokenVerificationError) as e:
        client(require_token=True).verify_token("chg-1", None, expect={"issuer": ISSUER, "kind": "manifest-tree", "root": "x"})
    assert e.value.reason == "missing"


def test_a_missing_token_proceeds_without_require_token(tmp_path):
    for c in (client(), client(trusted_key_file=pin_file(tmp_path))):
        assert c.verify_token("chg-1", None, expect={"issuer": ISSUER, "kind": "manifest-tree", "root": "x"}) is None


def test_require_token_still_verifies_a_present_token():
    assert verify(client(require_token=True), VALID)
    with pytest.raises(TokenVerificationError):
        verify(client(require_token=True), next(c for c in CASES if c["name"] == "expired"))


def test_a_token_view_model_verifies():
    tk = V["tokens"]["manifest-tree"]
    view = m.GateTokenView.from_dict({"dsse": tk["envelope"], "nonce": tk["nonce"], "key_id": "k", "jwt": "j",
                                      "issued_at": "2025-12-17T19:33:20Z", "expires_at": "2025-12-17T20:33:20Z"})
    assert client().verify_token(tk["expect"]["change_id"], view, expect=expect(tk["expect"]), now=VALID["now"])


def test_a_bad_pin_file_or_expect_raises_at_once(tmp_path):
    with pytest.raises(ValueError, match="trusted_key_file"):
        CoreClient("http://127.0.0.1:1", trusted_key_file=tmp_path / "missing.pem")
    bad = tmp_path / "bad.pem"
    bad.write_text("not a key")
    with pytest.raises(ValueError, match="neither PEM nor a JWKS"):
        CoreClient("http://127.0.0.1:1", trusted_key_file=bad)
    with pytest.raises(ValueError, match="needs"):
        client().verify_token("chg", {"dsse": {}}, expect={"issuer": ISSUER})
    with pytest.raises(ValueError, match="unknown expect"):
        client().verify_token("chg", {"dsse": {}}, expect={"issuer": ISSUER, "kind": "x", "root": "y", "colour": 1})


def test_a_malformed_token_is_a_refusal_not_a_crash():
    for bad in ({"dsse": {"payloadType": "x"}}, {"dsse": "nope"}, 5, {"dsse": {**V["tokens"]["manifest-tree"]["envelope"],
                                                                                  "payload": "!!!"}}):
        with pytest.raises(TokenVerificationError) as e:
            client().verify_token("chg", bad, expect=expect(VALID["expect"]))
        assert e.value.reason == "malformed"


def test_the_payload_is_what_was_signed():
    # Re-encoding the payload (here: whitespace) changes the signed bytes, so it is refused.
    env = copy.deepcopy(V["tokens"]["manifest-tree"]["envelope"])
    env["payload"] = base64.b64encode(json.dumps(json.loads(base64.b64decode(env["payload"])), indent=1).encode()).decode()
    with pytest.raises(TokenVerificationError) as e:
        verify(client(), {**VALID, "envelope": env})
    assert e.value.reason == "signature"


# ---- without the extra ------------------------------------------------------------------------------------------

def test_without_cryptography_the_base_install_imports_and_verification_names_the_install_line():
    code = """
import sys
sys.path.insert(0, %r)
sys.modules['cryptography'] = None  # an import of it fails, as with no extra installed
from clearance_client import CoreClient, VerifyUnavailable
c = CoreClient('http://127.0.0.1:1')  # the base client works
for call in (lambda: c.verify_token('chg', {}, expect={}),
             lambda: CoreClient('http://127.0.0.1:1', trusted_thumbprints=['x']),
             lambda: CoreClient('http://127.0.0.1:1', trusted_key_file='/nonexistent')):
    try:
        call()
    except VerifyUnavailable as e:
        assert 'clearance-core-client[verify]' in str(e), e
        assert isinstance(e, ImportError)
    else:
        raise SystemExit('no VerifyUnavailable')
print('ok')
""" % str(REPO / "clients" / "python" / "src")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr
    assert VerifyUnavailable  # exported


@pytest.mark.parametrize("bad", V["bad_jwks"], ids=[b["name"] for b in V["bad_jwks"]])
def test_a_malformed_key_set_is_a_keys_refusal_not_a_crash(bad):
    assert len(V["bad_jwks"]) >= 4
    with pytest.raises(ValueError):
        _verify.keys_from_jwks(bad["jwks"])
    c = CoreClient("http://127.0.0.1:1")
    c.keys = lambda: type("K", (), {"to_dict": lambda self: bad["jwks"]})()  # type: ignore[method-assign]
    for kw in ({}, {"trusted_thumbprints": [V["keys"]["key"]["thumbprint"]]}):
        c2 = CoreClient("http://127.0.0.1:1", **kw)
        c2.keys = c.keys  # type: ignore[method-assign]
        with pytest.raises(TokenVerificationError) as e:
            verify(c2, VALID)
        assert e.value.reason == "keys"


def test_a_non_string_keyid_is_malformed_with_and_without_a_pin():
    case = next(c for c in CASES if c["name"] == "a signature keyid that is not a string")
    thumb = [V["keys"]["key"]["thumbprint"]]
    for kw in ({}, {"trusted_thumbprints": thumb}):
        for bad in ([], {}, 5, None):
            env = copy.deepcopy(case["envelope"])
            env["signatures"][0]["keyid"] = bad
            with pytest.raises(TokenVerificationError) as e:
                verify(client(**kw), {**case, "envelope": env})
            assert e.value.reason == "malformed"


@pytest.mark.parametrize("case", V["python_stricter"], ids=ids(V["python_stricter"]))
def test_python_refuses_what_go_accepts(case):
    # Go's encoding/json keeps the last of a duplicate key; the Python client refuses the token (fail closed).
    assert not case["ok"] and case["reason"] == "malformed"
    with pytest.raises(TokenVerificationError) as e:
        verify(client(), case)
    assert e.value.reason == "malformed"


def test_claims_refusals_cover_unknown_trailing_and_duplicate():
    names = {c["name"] for c in CASES}
    assert {"an unknown claim field", "an unknown field in a nested claim", "trailing data after the claims"} <= names


def test_a_render_statement_is_no_clearance_token():
    """Signed by the pinned key for the very change; only the Argo CD plugin takes one."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    keys = _verify.parse_public_keys(pem)
    e, now = VALID["expect"], VALID["now"]
    payload = json.dumps({"iss": ISSUER, "change_id": e["change_id"], "tree_root": "c" * 64, "app": "a", "env": "e", "cluster": "c",
                          "repo": "o/r", "tier": 1, "iat": int(now), "exp": int(now) + 900}).encode()
    kind = "application/vnd.clearance.render.v1+json"
    sig = key.sign(_verify._pae(kind, payload), ec.ECDSA(hashes.SHA256()))
    env = {"payloadType": kind, "payload": base64.b64encode(payload).decode(),
           "signatures": [{"keyid": next(iter(keys)), "sig": base64.b64encode(sig).decode()}]}
    c = client()
    c._key_set = lambda: {"keys": []}  # type: ignore[method-assign]
    with pytest.raises(TokenVerificationError):
        c.verify_token(e["change_id"], {"dsse": env, "nonce": "n"}, expect=expect(e), now=now)
    with pytest.raises(TokenVerificationError) as err:
        _verify.verify_signature(env, keys.get)
    assert err.value.reason == "malformed", err.value


@pytest.fixture
def serve():
    """serve(document) is the URL of a server that answers every GET with it."""
    servers = []

    def start(doc) -> str:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(doc).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_port}"

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("case", KEY_SETS, ids=ids(KEY_SETS))
def test_key_set_vectors(case):
    if case["usable"] is None:
        for strict in (False, True):
            with pytest.raises(ValueError):
                _verify.read_jwks(case["jwks"], strict=strict)
        with pytest.raises(ValueError):
            _verify.parse_public_keys(json.dumps(case["jwks"]).encode())
        return
    for strict in (False, True):
        keys, skipped = _verify.read_jwks(case["jwks"], strict=strict)
        assert sorted(keys) == case["usable"] and [k["kty"] for k in skipped] == case["skipped"]
    assert sum(c["usable"] is None for c in KEY_SETS) > 50


@pytest.mark.parametrize("case", KEY_SETS, ids=ids(KEY_SETS))
def test_verify_token_with_the_key_set_vectors(case, serve, tmp_path):
    """Through the real client: a good token verifies when the served set's usable keys hold its key, pinned by
    thumbprint or not. A client that holds the key in a file does not read the set."""
    kid = V["keys"]["key"]["thumbprint"]
    url = serve(case["jwks"])
    want = None if case["usable"] and kid in case["usable"] else "keys" if case["usable"] is None else "unknown_key"
    for kw in ({}, {"trusted_thumbprints": [kid]}, {"strict_responses": True}):
        with CoreClient(url, **kw) as c:
            if want is None:
                assert verify(c, VALID) == V["tokens"][VALID["token"]]["claims"]
                continue
            with pytest.raises(TokenVerificationError) as e:
                verify(c, VALID)
            assert e.value.reason == want, e.value
            only = case["usable"] == [] and case["skipped"] != []
            assert ("only keys of a kind this release does not know (kty 'AKP'" in str(e.value)) == only, e.value
    with CoreClient(url, trusted_key_file=pin_file(tmp_path)) as c:
        assert verify(c, VALID)


def test_strict_responses_refuse_an_unknown_field_of_our_key():
    doc = copy.deepcopy(V["keys"]["key"]["jwks"])
    doc["keys"][0]["extra"] = 1
    for kw, ok in (({}, True), ({"strict_responses": True}, False)):
        c = client(**kw)
        c._key_set = lambda: doc  # type: ignore[method-assign]
        if ok:
            assert verify(c, VALID)
            continue
        with pytest.raises(TokenVerificationError) as e:
            verify(c, VALID)
        assert e.value.reason == "keys"


def test_a_key_file_says_what_it_skips(tmp_path):
    ours = V["keys"]["key"]["jwks"]["keys"][0]
    f = tmp_path / "keys.json"
    f.write_text(json.dumps({"keys": [{"kty": "AKP", "kid": "second"}, ours]}))
    with pytest.warns(UserWarning, match="'second' of the key file is skipped .*kty 'AKP'"):
        c = CoreClient("http://127.0.0.1:1", trusted_key_file=f)
    assert verify(c, VALID)
    f.write_text(json.dumps({"keys": [{"kty": "AKP", "kid": "second"}]}))
    with pytest.raises(ValueError, match="kty 'AKP'"):
        CoreClient("http://127.0.0.1:1", trusted_key_file=f)
