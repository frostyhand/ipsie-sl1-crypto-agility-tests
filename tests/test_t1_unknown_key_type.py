"""T1: a key type the RP does not support does not stop it from using the
other keys in the JWK Set (SL1 requirement 1, openid/ipsie-openid-sl1#16)."""

import base64
import json

import pytest

from harness.checks import check_t1_unknown_key_type
from harness.controls import NoSignatureCheckRP, RejectsWholeSetRP
from harness.keys import VECTORS
from harness.reference_rp import ReferenceRP
from harness.token_types import TOKEN_TYPES

token_types = pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())


@token_types
def test_reference_rp_passes(token_type):
    result = check_t1_unknown_key_type(ReferenceRP, token_type=token_type)
    assert result.passed, result.report()


@token_types
def test_detects_rp_that_rejects_the_whole_set(token_type):
    result = check_t1_unknown_key_type(RejectsWholeSetRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL  1.3") for s in result.steps), result.report()
    assert any(s.startswith("PASS  1.1") for s in result.steps), result.report()


@token_types
def test_detects_rp_that_does_not_check_signatures(token_type):
    result = check_t1_unknown_key_type(NoSignatureCheckRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL  1.4") for s in result.steps), result.report()


def test_adapter_without_token_type_still_runs_on_id_tokens():
    """An RP factory written before token types existed takes no token_type
    argument; the ID Token checks must not pass one."""
    def legacy_factory(issuer, client_id, clock, accepted_algs):
        return ReferenceRP(issuer, client_id, clock, accepted_algs=accepted_algs)
    assert check_t1_unknown_key_type(legacy_factory).passed


def test_ml_dsa_44_vector_is_an_rfc_9964_public_key():
    jwk = json.loads((VECTORS / "ml-dsa-44-public.jwk.json").read_text())
    assert jwk["kty"] == "AKP" and jwk["alg"] == "ML-DSA-44"
    pub = base64.urlsafe_b64decode(jwk["pub"] + "=" * (-len(jwk["pub"]) % 4))
    assert len(pub) == 1312  # ML-DSA-44 public key size (FIPS 204)
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    mldsa.MLDSA44PublicKey.from_public_bytes(pub)
