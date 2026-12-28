//! Session-token checks shared by every server build.
//!
//! The hyper server (`crate::server`) and the Cloudflare Worker both answer
//! `getSession`, `refreshSession` and the bearer-authenticated XRPC methods.
//! The rules for which token is accepted, and which XRPC error a refused one
//! gets, live here once so the two builds cannot drift apart. Each caller only
//! turns a [`SessionError`] into its own response type.
//!
//! Sessions are stateless: a refresh JWT carries everything needed to reissue,
//! and nothing records that it was used. A refresh token therefore stays valid
//! until its own `exp` (90 days), even after it has been exchanged for a new
//! pair.

use crate::auth::jwt::decode_jwt;
use crate::error::CoreError;

/// `scope` claim of an access JWT.
pub const ACCESS_SCOPE: &str = "com.atproto.access";
/// `scope` claim of a refresh JWT.
pub const REFRESH_SCOPE: &str = "com.atproto.refresh";

/// A refused session request, as the XRPC error it is answered with.
///
/// Status codes follow the atproto reference PDS: a missing credential is 401,
/// a credential that is present but unusable (expired, forged, wrong kind) is
/// 400 with a named error. Clients rely on these being 4xx: a refresh that
/// fails with 4xx means "sign in again", anything else "try again later".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionError {
    pub status: u16,
    pub error: &'static str,
    pub message: &'static str,
}

impl SessionError {
    pub const SESSIONS_DISABLED: Self = Self {
        status: 401,
        error: "AuthenticationRequired",
        message: "sessions are not enabled on this server",
    };
    pub const MISSING_TOKEN: Self = Self {
        status: 401,
        error: "AuthenticationRequired",
        message: "missing bearer token",
    };
    pub const EXPIRED_TOKEN: Self = Self {
        status: 400,
        error: "ExpiredToken",
        message: "token has expired",
    };
    pub const INVALID_TOKEN: Self = Self {
        status: 400,
        error: "InvalidToken",
        message: "invalid token",
    };
    pub const WRONG_SCOPE: Self = Self {
        status: 400,
        error: "InvalidToken",
        message: "token has the wrong scope",
    };
    /// The token is genuine but its account is gone, deactivated or taken down.
    pub const ACCOUNT_UNAVAILABLE: Self = Self {
        status: 400,
        error: "AccountTakedown",
        message: "account is deactivated or taken down",
    };
    /// Minting the new pair failed: a server fault, not the caller's.
    pub const TOKEN_ISSUE_FAILED: Self = Self {
        status: 500,
        error: "InternalError",
        message: "could not issue tokens",
    };
}

/// Validate a bearer token for `want_scope` and return its subject DID.
///
/// `token` is the value after `Bearer `; `None` means the header was absent or
/// not a bearer credential. Checks the HS256 signature, `exp`, and that the
/// token is the kind the endpoint needs, so an access token cannot refresh a
/// session and a refresh token cannot write to a repo.
pub fn session_did(
    token: Option<&str>,
    secret: &[u8],
    want_scope: &str,
) -> Result<String, SessionError> {
    if secret.is_empty() {
        return Err(SessionError::SESSIONS_DISABLED);
    }
    let token = token.ok_or(SessionError::MISSING_TOKEN)?;
    let claims = decode_jwt(token, secret).map_err(|e| match e {
        CoreError::ExpiredToken => SessionError::EXPIRED_TOKEN,
        _ => SessionError::INVALID_TOKEN,
    })?;
    if claims.scope != want_scope {
        return Err(SessionError::WRONG_SCOPE);
    }
    Ok(claims.sub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt::{encode_access_jwt, encode_refresh_jwt, encode_refresh_jwt_at};

    const SECRET: &[u8] = b"test-jwt-secret-for-unit-tests";
    const DID: &str = "did:plc:testdid1234";

    #[test]
    fn refresh_token_yields_its_did() {
        let refresh = encode_refresh_jwt(DID, SECRET).unwrap();
        assert_eq!(
            session_did(Some(&refresh), SECRET, REFRESH_SCOPE).as_deref(),
            Ok(DID)
        );
    }

    #[test]
    fn access_token_is_not_a_refresh_token_and_vice_versa() {
        let access = encode_access_jwt(DID, SECRET).unwrap();
        let refresh = encode_refresh_jwt(DID, SECRET).unwrap();
        assert_eq!(
            session_did(Some(&access), SECRET, REFRESH_SCOPE),
            Err(SessionError::WRONG_SCOPE)
        );
        assert_eq!(
            session_did(Some(&refresh), SECRET, ACCESS_SCOPE),
            Err(SessionError::WRONG_SCOPE)
        );
    }

    #[test]
    fn expired_refresh_token_is_expired_not_invalid() {
        // Issued at 1_000_000 → expired 90 days later, long ago.
        let old = encode_refresh_jwt_at(DID, SECRET, 1_000_000).unwrap();
        assert_eq!(
            session_did(Some(&old), SECRET, REFRESH_SCOPE),
            Err(SessionError::EXPIRED_TOKEN)
        );
    }

    #[test]
    fn missing_forged_and_disabled() {
        assert_eq!(
            session_did(None, SECRET, REFRESH_SCOPE),
            Err(SessionError::MISSING_TOKEN)
        );
        let forged = encode_refresh_jwt(DID, b"some-other-secret").unwrap();
        assert_eq!(
            session_did(Some(&forged), SECRET, REFRESH_SCOPE),
            Err(SessionError::INVALID_TOKEN)
        );
        assert_eq!(
            session_did(Some("not-a-jwt"), SECRET, REFRESH_SCOPE),
            Err(SessionError::INVALID_TOKEN)
        );
        let refresh = encode_refresh_jwt(DID, SECRET).unwrap();
        assert_eq!(
            session_did(Some(&refresh), b"", REFRESH_SCOPE),
            Err(SessionError::SESSIONS_DISABLED)
        );
    }

    /// Every refusal a client can cause is 4xx: Phantom and the Bluesky app
    /// read a 5xx from refreshSession as "server down" and keep a dead session.
    #[test]
    fn client_caused_refusals_are_all_4xx() {
        for e in [
            SessionError::SESSIONS_DISABLED,
            SessionError::MISSING_TOKEN,
            SessionError::EXPIRED_TOKEN,
            SessionError::INVALID_TOKEN,
            SessionError::WRONG_SCOPE,
            SessionError::ACCOUNT_UNAVAILABLE,
        ] {
            assert!((400..500).contains(&e.status), "{e:?}");
        }
    }
}
