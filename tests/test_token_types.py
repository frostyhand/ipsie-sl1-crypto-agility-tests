"""The token types T1 and T5 run on: the reference RP accepts each one the
mock OP issues, and refuses a token of one type presented as another, so a
check on logout tokens or access tokens cannot pass on an ID Token."""

import pytest

from harness.clock import FakeClock
from harness.keys import generate
from harness.mock_op import MockOP
from harness.reference_rp import ReferenceRP
from harness.token_types import ACCESS_TOKEN, ID_TOKEN, LOGOUT_TOKEN, TOKEN_TYPES


@pytest.fixture
def op():
    op = MockOP(FakeClock()).start()
    op.add_key(generate("ES256", "es256"))
    op.register("client", "ES256")
    yield op
    op.stop()


def rp_for(op, token_type):
    return ReferenceRP(op.issuer, "client", op.clock, accepted_algs=["ES256"], token_type=token_type)


@pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())
def test_reference_rp_accepts_each_token_type(op, token_type):
    result = rp_for(op, token_type).validate(op.issue_token("client", token_type))
    assert result.accepted, result.reason


@pytest.mark.parametrize("presented,expected", [
    (ID_TOKEN, LOGOUT_TOKEN),       # no logout event
    (ID_TOKEN, ACCESS_TOKEN),       # no typ at+jwt, wrong audience
    (LOGOUT_TOKEN, ID_TOKEN),       # typ logout+jwt
    (LOGOUT_TOKEN, ACCESS_TOKEN),   # typ logout+jwt
    (ACCESS_TOKEN, ID_TOKEN),       # typ at+jwt
    (ACCESS_TOKEN, LOGOUT_TOKEN),   # typ at+jwt
], ids=lambda t: t.key)
def test_reference_rp_refuses_one_type_as_another(op, presented, expected):
    result = rp_for(op, expected).validate(op.issue_token("client", presented))
    assert not result.accepted, f"{presented} accepted as {expected}"


def test_logout_token_claims(op):
    import jwt
    claims = jwt.decode(op.issue_token("client", LOGOUT_TOKEN), options={"verify_signature": False})
    assert jwt.get_unverified_header(op.issue_token("client", LOGOUT_TOKEN))["typ"] == "logout+jwt"
    assert "http://schemas.openid.net/event/backchannel-logout" in claims["events"]
    assert {"iss", "aud", "iat", "exp", "jti"} <= claims.keys() and "nonce" not in claims


def test_access_token_claims(op):
    import jwt
    token = op.issue_token("client", ACCESS_TOKEN)
    claims = jwt.decode(token, options={"verify_signature": False})
    assert jwt.get_unverified_header(token)["typ"] == "at+jwt"
    assert {"iss", "exp", "aud", "sub", "client_id", "iat", "jti"} <= claims.keys()
    assert claims["aud"] != "client"  # the resource server, not the client


def test_access_token_typ_accepts_media_type_form(op):
    """RFC 9068 Section 4: typ application/at+jwt is also valid."""
    key = op.all_keys["es256"]
    token = key.sign(op.token_claims("client", ACCESS_TOKEN), typ="application/at+jwt")
    assert rp_for(op, ACCESS_TOKEN).validate(token).accepted
