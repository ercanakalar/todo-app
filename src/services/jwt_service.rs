use chrono::Utc;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};

use crate::dto::auth::jwt_claim::Claims;

pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

pub struct JwtService;

impl JwtService {
    fn jwt_secret() -> Result<String, String> {
        std::env::var("JWT_SECRET").map_err(|_| "JWT_SECRET not set".to_string())
    }

    fn access_token_expiry() -> i64 {
        std::env::var("ACCESS_TOKEN_EXPIRATION")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(3600)
    }

    fn refresh_token_expiry() -> i64 {
        std::env::var("REFRESH_TOKEN_EXPIRATION")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(604800)
    }

    pub fn generate_tokens(user_id: &str) -> Result<TokenPair, String> {
        let access_token = Self::generate_token(user_id, Self::access_token_expiry())?;
        let refresh_token = Self::generate_token(user_id, Self::refresh_token_expiry())?;

        Ok(TokenPair {
            access_token,
            refresh_token,
        })
    }

    fn generate_token(user_id: &str, expiry_seconds: i64) -> Result<String, String> {
        let jwt_secret = Self::jwt_secret()?;

        let exp = (Utc::now() + chrono::Duration::seconds(expiry_seconds)).timestamp() as usize;

        let claims = Claims {
            sub: user_id.to_string(),
            exp,
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(jwt_secret.as_bytes()),
        )
        .map_err(|e| e.to_string())
    }

    pub fn verify(token: &str) -> Result<Claims, String> {
        let secret = Self::jwt_secret()?;

        let token_data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(secret.as_bytes()),
            &Validation::default(),
        )
        .map_err(|e| e.to_string())?;

        Ok(token_data.claims)
    }
}
