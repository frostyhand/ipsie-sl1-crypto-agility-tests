"""T3: the RP fetches the JWK Set again for an unfamiliar kid, and limits
how often it does so (SL1 requirement 3, openid/ipsie-openid-sl1#16), on ID
Tokens, back-channel logout tokens and RFC 9068 JWT access tokens."""

import pytest

from harness.checks import check_t3_refetch
from harness.controls import NoRefetchRP, NoSignatureCheckRP, UnlimitedRefetchRP
from harness.reference_rp import ReferenceRP
from harness.token_types import TOKEN_TYPES

token_types = pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())


@token_types
def test_reference_rp_passes(token_type):
    result = check_t3_refetch(ReferenceRP, token_type=token_type)
    assert result.passed, result.report()


@token_types
def test_detects_rp_that_never_refetches(token_type):
    result = check_t3_refetch(NoRefetchRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "signed with a newly published key" in s for s in result.steps), result.report()


@token_types
def test_detects_rp_without_a_rate_limit(token_type):
    result = check_t3_refetch(UnlimitedRefetchRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "JWK Set fetches in" in s for s in result.steps), result.report()


@token_types
def test_detects_rp_that_does_not_check_signatures(token_type):
    result = check_t3_refetch(NoSignatureCheckRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "naming kids that are not in the JWK Set" in s for s in result.steps), result.report()


def test_adapter_without_token_type_still_runs_on_id_tokens():
    def legacy_factory(issuer, client_id, clock, accepted_algs):
        return ReferenceRP(issuer, client_id, clock, accepted_algs=accepted_algs)
    assert check_t3_refetch(legacy_factory).passed
