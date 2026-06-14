use std::sync::Arc;

use axum::{extract::FromRequestParts, http::request::Parts};

use crate::{dto::auth::jwt_claim::Claims, errors::app_error::AppError};

pub struct AuthClaims(pub Arc<Claims>);

impl<S> FromRequestParts<S> for AuthClaims
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Arc<Claims>>()
            .cloned()
            .map(AuthClaims)
            .ok_or_else(|| AppError::Unauthorized("Missing claims".into()))
    }
}
