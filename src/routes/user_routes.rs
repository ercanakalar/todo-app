use axum::routing::{get, put};
use axum::{Router, middleware};

use crate::{
    handlers::user_handler::{get_all_users, get_user_by_id, update_user},
    middleware::auth_middleware::auth_middleware,
    state::AppState,
};

pub fn user_routes(state: AppState) -> Router<AppState> {
    let public = Router::new()
        .with_state(state.clone())
        .route("/{id}", get(get_user_by_id));

    let protected = Router::new()
        .with_state(state.clone())
        .route("/all", get(get_all_users))
        .route("/{id}", put(update_user))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new().merge(public).merge(protected)
}
