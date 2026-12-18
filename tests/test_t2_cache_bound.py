"""T2: a withdrawn key stops being accepted once the maximum cache period
has passed (SL1 requirement 2, openid/ipsie-openid-sl1#16), on ID Tokens,
back-channel logout tokens and RFC 9068 JWT access tokens."""

import pytest

from harness.checks import check_t2_cache_bound
from harness.controls import NoSignatureCheckRP, TrustsCacheHeadersRP
from harness.reference_rp import ReferenceRP
from harness.token_types import TOKEN_TYPES

token_types = pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())


@token_types
def test_reference_rp_passes(token_type):
    result = check_t2_cache_bound(ReferenceRP, token_type=token_type)
    assert result.passed, result.report()


@token_types
def test_detects_rp_that_trusts_cache_headers_without_a_bound(token_type):
    result = check_t2_cache_bound(TrustsCacheHeadersRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "still accepted the withdrawn key" in s for s in result.steps), result.report()
    # The control does check signatures, so the guard step passes and the
    # failure is about the cache, not about signatures.
    assert any(s.startswith("PASS") and "unpublished key" in s for s in result.steps), result.report()


@token_types
def test_detects_rp_that_does_not_check_signatures(token_type):
    """An RP that does not check signatures would also 'fail' the cache
    step, for the wrong reason; the guard step names the real one."""
    result = check_t2_cache_bound(NoSignatureCheckRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "does not check" in s for s in result.steps), result.report()
    assert not any("still accepted the withdrawn key" in s for s in result.steps), result.report()


def test_adapter_without_token_type_still_runs_on_id_tokens():
    """An RP factory written before token types existed takes no token_type
    argument; the ID Token checks must not pass one."""
    def legacy_factory(issuer, client_id, clock, accepted_algs):
        return ReferenceRP(issuer, client_id, clock, accepted_algs=accepted_algs)
    assert check_t2_cache_bound(legacy_factory).passed
