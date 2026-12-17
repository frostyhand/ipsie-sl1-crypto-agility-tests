"""T5: once the RP's configuration moves to a new algorithm, it rejects
ID Tokens signed with the old one, even while the old key is still
published (SL1 requirement 5, openid/ipsie-openid-sl1#16)."""

import pytest

from harness.checks import check_t5_downgrade
from harness.controls import AcceptsAnyVerifiableAlgRP, HardcodedAlgRP, NoSignatureCheckRP
from harness.reference_rp import ReferenceRP
from harness.token_types import TOKEN_TYPES

token_types = pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())


@token_types
def test_reference_rp_passes(token_type):
    result = check_t5_downgrade(ReferenceRP, token_type=token_type)
    assert result.passed, result.report()


@token_types
def test_detects_rp_that_accepts_any_verifiable_alg(token_type):
    result = check_t5_downgrade(AcceptsAnyVerifiableAlgRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL  5.3") for s in result.steps), result.report()


@token_types
def test_detects_rp_with_alg_fixed_in_code(token_type):
    result = check_t5_downgrade(HardcodedAlgRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL  5.2") for s in result.steps), result.report()


@token_types
def test_detects_rp_that_does_not_check_signatures(token_type):
    result = check_t5_downgrade(NoSignatureCheckRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL  5.4") for s in result.steps), result.report()
    assert any(s.startswith("PASS  5.3") for s in result.steps), result.report()


@token_types
def test_other_algorithm_pairs(token_type):
    for from_alg, to_alg in [("ES256", "EdDSA"), ("PS256", "ES256")]:
        result = check_t5_downgrade(ReferenceRP, from_alg=from_alg, to_alg=to_alg, token_type=token_type)
        assert result.passed, result.report()
        assert not check_t5_downgrade(AcceptsAnyVerifiableAlgRP, from_alg=from_alg, to_alg=to_alg,
                                      token_type=token_type).passed
