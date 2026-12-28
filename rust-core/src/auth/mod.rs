//! Auth primitives that are device-portable: password hashing and JWT
//! mint/verify. The axum request extractors live in the server crate.

pub mod jwt;
pub mod service_auth;
pub mod session;
