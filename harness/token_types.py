"""The JWT types the T1 and T5 checks can run on.

Requirements 1 and 5 are about how an RP treats a JWK Set and the
algorithms it accepts, not about ID Tokens as such. OpenID Connect Core,
Section 3.1.3.7, step 6 lets a code flow RP skip the ID Token signature
check, and such an RP never uses the JWK Set for ID Tokens. Two other
tokens signed with the OP's keys have no such exception:

- Back-channel logout tokens (OpenID Connect Back-Channel Logout 1.0):
  Section 2.4 says they are signed with the same keys as ID Tokens, and
  Section 2.6 requires the RP to validate the signature the same way it
  validates an ID Token signature.
- JWT access tokens (RFC 9068): Section 4 requires the resource server to
  validate the signature of every JWT access token with the keys the
  authorization server publishes.

So the same checks can observe an RP's key handling through either token,
whatever it does with ID Tokens.

The mock OP signs every token type for a client with the algorithm the
client registered for ID Tokens, from the same JWK Set. A token type
supplies the claims the OP puts in the token, the typ header, the audience
the RP expects, and the claim checks specific to that token. Signature,
issuer, audience and expiry checks stay in the RP.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any, Callable

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

TOKEN_LIFETIME = 300


def _same(a: str, b: str) -> bool:
    return a.lower() == b.lower()


@dataclass(frozen=True)
class TokenType:
    key: str
    label: str
    typ: str | None
    """typ header the OP sets, or None to leave it out."""
    required_typ: str | None
    """typ the RP requires (compared case-insensitively, with or without
    the application/ prefix), or None if the RP does not require one."""
    rejected_typs: tuple[str, ...]
    """typ values the RP must refuse, so one token type cannot pass as
    another."""
    extra_claims: Callable[[str], dict[str, Any]]
    claim_errors: Callable[[dict[str, Any]], str | None]
    audience_for: Callable[[str], str]

    def claims(self, issuer: str, client_id: str, now: int) -> dict[str, Any]:
        return {
            "iss": issuer,
            "aud": self.audience_for(client_id),
            "iat": now,
            "exp": now + TOKEN_LIFETIME,
            **self.extra_claims(client_id),
        }

    def header_error(self, header: dict[str, Any]) -> str | None:
        typ = header.get("typ")
        normalized = typ[len("application/"):] if isinstance(typ, str) and typ.lower().startswith("application/") else typ
        if self.required_typ and not (isinstance(normalized, str) and _same(normalized, self.required_typ)):
            return f"typ {typ!r} is not {self.required_typ}"
        if isinstance(normalized, str) and any(_same(normalized, t) for t in self.rejected_typs):
            return f"typ {typ} is not allowed for {self.label}s"
        return None

    def __str__(self) -> str:
        return self.label


# ID Token (OpenID Connect Core, Section 2)

def _id_token_extra(client_id: str) -> dict[str, Any]:
    return {"sub": "user-1"}


def _id_token_errors(claims: dict[str, Any]) -> str | None:
    if "events" in claims:
        return "an ID Token has no events claim (is this a logout token?)"
    return None


ID_TOKEN = TokenType(
    key="id_token", label="ID Token", typ=None, required_typ=None,
    rejected_typs=("logout+jwt", "at+jwt"),
    extra_claims=_id_token_extra, claim_errors=_id_token_errors,
    audience_for=lambda client_id: client_id,
)


# Back-channel logout token (Back-Channel Logout 1.0, Sections 2.4 and 2.6)

def _logout_extra(client_id: str) -> dict[str, Any]:
    return {
        "sub": "user-1",
        "sid": "session-1",
        "jti": secrets.token_urlsafe(16),
        "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
    }


def _logout_errors(claims: dict[str, Any]) -> str | None:
    events = claims.get("events")
    if not isinstance(events, dict) or BACKCHANNEL_LOGOUT_EVENT not in events:
        return "logout token has no back-channel logout event"
    if "nonce" in claims:
        return "logout token must not contain a nonce"
    if "sub" not in claims and "sid" not in claims:
        return "logout token has neither sub nor sid"
    if "jti" not in claims:
        return "logout token has no jti"
    return None


LOGOUT_TOKEN = TokenType(
    key="logout_token", label="logout token", typ="logout+jwt", required_typ=None,
    rejected_typs=("at+jwt",),
    extra_claims=_logout_extra, claim_errors=_logout_errors,
    audience_for=lambda client_id: client_id,
)


# JWT access token (RFC 9068, Sections 2 and 4)

def resource_indicator(client_id: str) -> str:
    """The resource server's identifier, used as the access token audience."""
    return f"https://rs.example/{client_id}"


def _access_extra(client_id: str) -> dict[str, Any]:
    return {
        "sub": "user-1",
        "client_id": client_id,
        "jti": secrets.token_urlsafe(16),
        "scope": "openid",
    }


def _access_errors(claims: dict[str, Any]) -> str | None:
    missing = [c for c in ("sub", "client_id", "jti") if c not in claims]
    if missing:
        return f"access token is missing {', '.join(missing)}"
    return None


ACCESS_TOKEN = TokenType(
    key="access_token", label="JWT access token", typ="at+jwt", required_typ="at+jwt",
    rejected_typs=(),
    extra_claims=_access_extra, claim_errors=_access_errors,
    audience_for=resource_indicator,
)


TOKEN_TYPES = {t.key: t for t in (ID_TOKEN, LOGOUT_TOKEN, ACCESS_TOKEN)}
