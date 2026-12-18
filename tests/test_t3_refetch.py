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
    """An RP that does not check signatures would accept the new key's token
    without a fetch and pass the rate limit by never fetching; the guard
    step names the real reason and the later steps are not run."""
    result = check_t3_refetch(NoSignatureCheckRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "does not check" in s for s in result.steps), result.report()
    assert not any("without a fetch" in s for s in result.steps), result.report()
    assert not any("JWK Set fetch" in s for s in result.steps), result.report()


@token_types
def test_guard_step_passes_for_controls_that_check_signatures(token_type):
    """The re-fetch controls do check signatures, so they pass the guard and
    fail at the re-fetch or rate limit step, as before."""
    for control in (NoRefetchRP, UnlimitedRefetchRP):
        result = check_t3_refetch(control, token_type=token_type)
        assert any(s.startswith("PASS") and "unpublished key" in s for s in result.steps), result.report()


def test_adapter_without_token_type_still_runs_on_id_tokens():
    def legacy_factory(issuer, client_id, clock, accepted_algs):
        return ReferenceRP(issuer, client_id, clock, accepted_algs=accepted_algs)
    assert check_t3_refetch(legacy_factory).passed
