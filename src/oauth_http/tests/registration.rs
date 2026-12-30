use super::*;
use serde_json::{json, Value};

const CALLBACK: &str = "https://oauth-redirect.googleusercontent.com/r/test-app";
const ISSUER: &str = "https://webcodex.example";
const REGISTER: &str = "http://localhost/oauth/register";
const TOKEN: &str = "http://localhost/oauth/token";
const REVOKE: &str = "http://localhost/oauth/revoke";

fn dcr_config_with_policy(
    owner: &UserRecord,
    refresh_token_policy: crate::models::RefreshTokenPolicy,
) -> Arc<crate::Config> {
    test_config(OAuth2Config {
        dcr_owner_user_id: Some(owner.id.clone()),
        dcr_refresh_token_policy: refresh_token_policy,
        ..oauth2_enabled_with_issuer(ISSUER)
    })
}

fn dcr_config(owner: &UserRecord) -> Arc<crate::Config> {
    dcr_config_with_policy(owner, crate::models::RefreshTokenPolicy::Rotating)
}
async fn register(service: &Service, metadata: Value) -> Value {
    let mut response = TestClient::post(REGISTER)
        .json(&metadata)
        .send(service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::CREATED));
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.take_json().await.unwrap()
}

#[tokio::test]
async fn registration_discovery_and_validation_are_scoped_to_managed_https_issuer() {
    let (_tmp, db) = test_db();
    let owner = seed_user(&db, "owner");
    let enabled = dcr_config(&owner);
    for (oauth, available) in [
        (enabled.oauth2.clone(), true),
        (oauth2_enabled_with_issuer(ISSUER), false),
        (
            OAuth2Config {
                enabled: false,
                ..enabled.oauth2.clone()
            },
            false,
        ),
        (
            OAuth2Config {
                issuer: Some("http://localhost".into()),
                ..enabled.oauth2.clone()
            },
            false,
        ),
        (
            OAuth2Config {
                project_share_grant_id: Some(TEST_PROJECT_GRANT_ID.into()),
                ..enabled.oauth2.clone()
            },
            false,
        ),
    ] {
        let service = Service::new(build_router(test_config(oauth.clone()), db.clone()));
        let mut resp = TestClient::get("http://localhost/.well-known/oauth-authorization-server")
            .send(&service)
            .await;
        let metadata: Value = resp.take_json().await.unwrap();
        if available {
            assert_eq!(
                metadata["registration_endpoint"],
                format!("{ISSUER}/oauth/register")
            );
            for method in ["none", "client_secret_basic", "client_secret_post"] {
                assert!(metadata["token_endpoint_auth_methods_supported"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == method));
            }
        } else {
            assert!(metadata.get("registration_endpoint").is_none());
            let resp = TestClient::post(REGISTER)
                .json(&json!({"redirect_uris":[CALLBACK]}))
                .send(&service)
                .await;
            assert_eq!(resp.status_code, Some(StatusCode::NOT_FOUND));
        }
    }
    let service = Service::new(build_router(enabled, db.clone()));
    for (fields, error) in [
        (json!({"redirect_uris":[]}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris":["http://remote.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://example.com/cb#bad"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"scope":"runtime:read account:manage"}),
            "invalid_client_metadata",
        ),
        (json!({"scope":"admin"}), "invalid_client_metadata"),
        (json!({"scope":"account:manage"}), "invalid_client_metadata"),
        (
            json!({"grant_types":["client_credentials"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"response_types":["token"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"token_endpoint_auth_method":"unknown"}),
            "invalid_client_metadata",
        ),
    ] {
        let mut body = json!({"redirect_uris":[CALLBACK]});
        body.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let mut resp = TestClient::post(REGISTER).json(&body).send(&service).await;
        assert_eq!(resp.status_code, Some(StatusCode::BAD_REQUEST));
        assert_eq!(resp.take_json::<Value>().await.unwrap()["error"], error);
    }
    let resp = TestClient::post(REGISTER)
        .json(&json!({"redirect_uris":[CALLBACK]}))
        .add_header("origin", "https://another.example", true)
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::FORBIDDEN));
    let resp = TestClient::post(REGISTER)
        .json(&json!({"client_name":"x".repeat(17*1024)}))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::PAYLOAD_TOO_LARGE));
    db.set_user_disabled(&owner.id, true, chrono::Utc::now().timestamp())
        .unwrap();
    let resp = TestClient::post(REGISTER)
        .json(&json!({"redirect_uris":[CALLBACK]}))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
    assert!(db.list_oauth_clients().unwrap().is_empty());
}

#[tokio::test]
async fn registered_confidential_client_browser_consent_basic_exchange_refresh_and_revoke() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (tmp, db) = test_db();
    let owner = seed_user(&db, "owner");
    let config = dcr_config(&owner);
    let service = Service::new(build_router(config.clone(), db.clone()));
    let reg = register(
        &service,
        json!({"redirect_uris":[CALLBACK], "client_name":"Gemini fixture",
        "grant_types":["authorization_code","refresh_token"]}),
    )
    .await;
    assert_eq!(reg["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(reg["client_secret_expires_at"], 0);
    let id = reg["client_id"].as_str().unwrap();
    let secret = reg["client_secret"].as_str().unwrap();
    assert!(!reg.as_object().unwrap().contains_key("access_token"));
    let stored = db.get_oauth_client_by_client_id(id).unwrap().unwrap();
    assert_eq!(stored.client_secret_hash, hash_token(secret));
    assert_eq!(stored.owner_user_id, Some(owner.id.clone()));
    assert_eq!(
        stored
            .dynamic_registration
            .as_ref()
            .unwrap()
            .refresh_token_policy,
        crate::models::RefreshTokenPolicy::Rotating
    );
    let verifier = "p".repeat(43);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let requested_scopes = oauth_discovery_scopes_supported().join(" ");
    let params = [
        ("client_id", id),
        ("response_type", "code"),
        ("redirect_uri", CALLBACK),
        ("scope", &requested_scopes),
        ("resource", "https://webcodex.example/mcp"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", "opaque-state"),
    ];
    let query = form_body(&params);
    let return_to = format!("/oauth/authorize?{query}");
    let other = seed_user(&db, "other");
    let foreign = seed_user_token_with_scopes(&db, &other, "admin");
    let resp = TestClient::get(&authorize_url(&params))
        .bearer_auth(&foreign)
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::FORBIDDEN));
    let pat = seed_user_token_with_scopes(&db, &owner, "admin");
    let login = post_form(
        "http://localhost/oauth/authorize/login",
        form_body(&[("token", &pat), ("return_to", &return_to)]),
    )
    .send(&service)
    .await;
    assert_eq!(login.status_code, Some(StatusCode::FOUND));
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let mut consent = TestClient::get(&authorize_url(&params))
        .add_header("cookie", cookie, true)
        .send(&service)
        .await;
    let page = consent.take_string().await.unwrap();
    assert!(
        page.contains("Self-registered client")
            && page.contains(CALLBACK)
            && page.contains("runtime:read")
    );
    assert_eq!(auth_code_count(&db), 0);
    let approve = post_form(
        "http://localhost/oauth/authorize/consent",
        format!("{query}&decision=allow"),
    )
    .add_header("cookie", cookie, true)
    .send(&service)
    .await;
    assert_eq!(approve.status_code, Some(StatusCode::FOUND));
    let redirect = url::Url::parse(&location_header(&approve).unwrap()).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let issued = auth_code_by_plaintext(&db, &code);
    assert!(!issued.admin_authority);
    let expected_scope = format!(
        "{} offline_access",
        webcodex_core::authority::profiles::LOCAL_USER.join(" ")
    );
    assert_eq!(issued.scopes, expected_scope);
    // All durable state needed for exchange survives a fresh database connection.
    drop(service);
    drop(db);
    let db = Arc::new(crate::Database::open(&tmp.path().join("oauth.db")).unwrap());
    let service = Service::new(
        build_router(config.clone(), db.clone())
            .hoop(affix_state::inject(Arc::new(
                crate::tool_runtime::ToolRuntime::new_for_tests(),
            )))
            .push(
                Router::with_path("mcp")
                    .hoop(crate::AuthMiddleware)
                    .post(crate::mcp::mcp_post),
            ),
    );
    let exchange = form_body(&[
        ("code", &code),
        ("redirect_uri", CALLBACK),
        ("code_verifier", &verifier),
        ("grant_type", "authorization_code"),
    ]);
    let wrong_secret = post_form(TOKEN, exchange.clone())
        .basic_auth(id, Some("wrong"))
        .send(&service)
        .await;
    assert_eq!(wrong_secret.status_code, Some(StatusCode::UNAUTHORIZED));
    assert!(wrong_secret.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .starts_with("Basic "));
    let wrong_method = post_form(
        TOKEN,
        format!(
            "{exchange}&{}",
            form_body(&[("client_id", id), ("client_secret", secret)])
        ),
    )
    .send(&service)
    .await;
    assert_eq!(wrong_method.status_code, Some(StatusCode::UNAUTHORIZED));
    let mut resp = post_form(TOKEN, exchange.clone())
        .basic_auth(id, Some(secret))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));
    let tokens: Value = resp.take_json().await.unwrap();
    assert_eq!(tokens["scope"], expected_scope);
    let replay = post_form(TOKEN, exchange)
        .basic_auth(id, Some(secret))
        .send(&service)
        .await;
    assert_eq!(replay.status_code, Some(StatusCode::BAD_REQUEST));
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let mut rotated = post_form(
        TOKEN,
        form_body(&[("refresh_token", refresh), ("grant_type", "refresh_token")]),
    )
    .basic_auth(id, Some(secret))
    .send(&service)
    .await;
    assert_eq!(rotated.status_code, Some(StatusCode::OK));
    let new_tokens: Value = rotated.take_json().await.unwrap();
    assert!(new_tokens["refresh_token"]
        .as_str()
        .is_some_and(|r| r != refresh));
    let access = new_tokens["access_token"].as_str().unwrap();
    let auth = OAuth2Verifier
        .verify(&config, Some(&db), access)
        .await
        .unwrap()
        .unwrap();
    assert!(auth.has_scope("runtime:read"));
    assert!(!auth.is_admin());
    assert!(!auth.has_scope("account:manage"));
    assert!(!auth.has_scope("computer:control"));
    let mut discovery = TestClient::post("http://localhost/mcp")
        .bearer_auth(access)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send(&service)
        .await;
    assert_eq!(discovery.status_code, Some(StatusCode::OK));
    let listing: Value = discovery.take_json().await.unwrap();
    assert!(listing["result"]["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty()));
    let mut changed = (*config).clone();
    changed.oauth2.issuer = Some("https://other.example".into());
    assert!(OAuth2Verifier
        .verify(&changed, Some(&db), access)
        .await
        .is_err());
    let resp = post_form(REVOKE, form_body(&[("token", access)]))
        .basic_auth(id, Some(secret))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));
    assert!(OAuth2Verifier
        .verify(&config, Some(&db), access)
        .await
        .is_err());
}

#[tokio::test]
async fn reusable_dcr_refresh_token_is_stable_across_sequential_and_concurrent_refreshes() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (tmp, db) = test_db();
    let owner = seed_user(&db, "gemini-owner");
    let config = dcr_config_with_policy(&owner, crate::models::RefreshTokenPolicy::Reusable);
    let service = Service::new(build_router(config.clone(), db.clone()));
    let registration = register(
        &service,
        json!({
            "redirect_uris":[CALLBACK],
            "client_name":"Gemini Persistent Linking fixture",
            "grant_types":["authorization_code","refresh_token"]
        }),
    )
    .await;
    let client_id = registration["client_id"].as_str().unwrap();
    let client_secret = registration["client_secret"].as_str().unwrap();
    let client = db
        .get_oauth_client_by_client_id(client_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        client
            .dynamic_registration
            .as_ref()
            .unwrap()
            .refresh_token_policy,
        crate::models::RefreshTokenPolicy::Reusable
    );

    let now = chrono::Utc::now().timestamp();
    let refresh_token = crate::auth::generate_oauth_refresh_token();
    let created_at = now - (crate::DCR_REFRESH_TOKEN_ABSOLUTE_TTL_SECS - 10 * 86_400);
    let original = crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh_token),
        client_id: client_id.to_owned(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: Some("https://webcodex.example/mcp".to_string()),
        shared_key_hash: None,
        created_at,
        expires_at: now + 60,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    };
    db.insert_oauth_refresh_token(&original).unwrap();
    let counts_before = oauth_token_counts(&db);

    let request_body = || {
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ])
    };
    let mismatched_resource = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
            ("resource", "https://other.example/mcp"),
        ]),
    )
    .basic_auth(client_id, Some(client_secret))
    .send(&service)
    .await;
    assert_eq!(
        mismatched_resource.status_code,
        Some(StatusCode::BAD_REQUEST)
    );
    assert_eq!(oauth_token_counts(&db), counts_before);

    let denied = post_form(TOKEN, request_body())
        .basic_auth(client_id, Some("wrong-secret"))
        .send(&service)
        .await;
    assert_eq!(denied.status_code, Some(StatusCode::UNAUTHORIZED));
    assert_eq!(oauth_token_counts(&db), counts_before);
    let unchanged = db
        .get_oauth_refresh_token_by_hash(&hash_token(&refresh_token))
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.expires_at, original.expires_at);
    assert_eq!(unchanged.last_used_at, None);

    let mut first = post_form(TOKEN, request_body())
        .basic_auth(client_id, Some(client_secret))
        .send(&service)
        .await;
    assert_eq!(first.status_code, Some(StatusCode::OK));
    let first_tokens: Value = first.take_json().await.unwrap();
    assert_eq!(first_tokens["refresh_token"], refresh_token);

    let mut second = post_form(TOKEN, request_body())
        .basic_auth(client_id, Some(client_secret))
        .send(&service)
        .await;
    assert_eq!(second.status_code, Some(StatusCode::OK));
    let second_tokens: Value = second.take_json().await.unwrap();
    assert_eq!(second_tokens["refresh_token"], refresh_token);

    // Exercise the same persisted client through two independent SQLite connections.
    let independent_db = Arc::new(crate::Database::open(&tmp.path().join("oauth.db")).unwrap());
    let independent_service = Service::new(build_router(config.clone(), independent_db.clone()));
    let request_one = post_form(TOKEN, request_body()).basic_auth(client_id, Some(client_secret));
    let request_two = post_form(TOKEN, request_body()).basic_auth(client_id, Some(client_secret));
    let (mut concurrent_one, mut concurrent_two) = tokio::join!(
        request_one.send(&service),
        request_two.send(&independent_service)
    );
    assert_eq!(concurrent_one.status_code, Some(StatusCode::OK));
    assert_eq!(concurrent_two.status_code, Some(StatusCode::OK));
    let concurrent_one_tokens: Value = concurrent_one.take_json().await.unwrap();
    let concurrent_two_tokens: Value = concurrent_two.take_json().await.unwrap();
    assert_eq!(concurrent_one_tokens["refresh_token"], refresh_token);
    assert_eq!(concurrent_two_tokens["refresh_token"], refresh_token);

    let updated = db
        .get_oauth_refresh_token_by_hash(&hash_token(&refresh_token))
        .unwrap()
        .unwrap();
    assert_eq!(updated.id, original.id);
    assert_eq!(updated.token_hash, original.token_hash);
    assert!(updated.last_used_at.is_some());
    assert_eq!(
        updated.expires_at,
        created_at + crate::DCR_REFRESH_TOKEN_ABSOLUTE_TTL_SECS
    );
    let (access_after, refresh_after) = oauth_token_counts(&db);
    assert_eq!(access_after, counts_before.0 + 4);
    assert_eq!(refresh_after, counts_before.1);

    let idle_now = chrono::Utc::now().timestamp();
    let idle_plaintext = crate::auth::generate_oauth_refresh_token();
    let idle_record = crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&idle_plaintext),
        client_id: client_id.to_owned(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: Some("https://webcodex.example/mcp".to_string()),
        shared_key_hash: None,
        created_at: idle_now - 10 * 86_400,
        expires_at: idle_now + 60,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    };
    db.insert_oauth_refresh_token(&idle_record).unwrap();
    let mut idle_response = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &idle_plaintext),
        ]),
    )
    .basic_auth(client_id, Some(client_secret))
    .send(&service)
    .await;
    assert_eq!(idle_response.status_code, Some(StatusCode::OK));
    let idle_tokens: Value = idle_response.take_json().await.unwrap();
    assert_eq!(idle_tokens["refresh_token"], idle_plaintext);
    let idle_updated = db
        .get_oauth_refresh_token_by_hash(&hash_token(&idle_plaintext))
        .unwrap()
        .unwrap();
    assert_eq!(
        idle_updated.expires_at,
        idle_updated.last_used_at.unwrap() + 2_592_000
    );

    let expired_now = chrono::Utc::now().timestamp();
    let expired_plaintext = crate::auth::generate_oauth_refresh_token();
    let expired_created_at = expired_now - crate::DCR_REFRESH_TOKEN_ABSOLUTE_TTL_SECS - 1;
    let expired_record = crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&expired_plaintext),
        client_id: client_id.to_owned(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: None,
        shared_key_hash: None,
        created_at: expired_created_at,
        expires_at: expired_now + 60,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    };
    db.insert_oauth_refresh_token(&expired_record).unwrap();
    let counts_before_expired = oauth_token_counts(&db);
    let mut expired = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &expired_plaintext),
        ]),
    )
    .basic_auth(client_id, Some(client_secret))
    .send(&service)
    .await;
    assert_eq!(expired.status_code, Some(StatusCode::BAD_REQUEST));
    let expired_body: Value = expired.take_json().await.unwrap();
    assert_eq!(expired_body["error"], "invalid_grant");
    assert_eq!(oauth_token_counts(&db), counts_before_expired);

    db.revoke_oauth_refresh_token(&updated.id, chrono::Utc::now().timestamp())
        .unwrap();
    let counts_before_revoked = oauth_token_counts(&db);
    let mut revoked = post_form(TOKEN, request_body())
        .basic_auth(client_id, Some(client_secret))
        .send(&service)
        .await;
    assert_eq!(revoked.status_code, Some(StatusCode::BAD_REQUEST));
    let revoked_body: Value = revoked.take_json().await.unwrap();
    assert_eq!(revoked_body["error"], "invalid_grant");
    assert_eq!(oauth_token_counts(&db), counts_before_revoked);
}

#[tokio::test]
async fn rotating_dcr_refresh_token_is_consumed_once_across_independent_database_connections() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (_tmp, db) = test_db();
    let owner = seed_user(&db, "rotating-owner");
    let config = dcr_config(&owner);
    let service = Service::new(build_router(config.clone(), db.clone()));
    let registration = register(
        &service,
        json!({
            "redirect_uris":[CALLBACK],
            "client_name":"Rotating DCR concurrency fixture",
            "grant_types":["authorization_code","refresh_token"]
        }),
    )
    .await;
    let client_id = registration["client_id"].as_str().unwrap();
    let client_secret = registration["client_secret"].as_str().unwrap();
    let client = db
        .get_oauth_client_by_client_id(client_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        client
            .dynamic_registration
            .as_ref()
            .unwrap()
            .refresh_token_policy,
        crate::models::RefreshTokenPolicy::Rotating
    );

    let now = chrono::Utc::now().timestamp();
    let refresh_token = crate::auth::generate_oauth_refresh_token();
    let original = crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh_token),
        client_id: client_id.to_owned(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: Some("https://webcodex.example/mcp".to_string()),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 60,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    };
    db.insert_oauth_refresh_token(&original).unwrap();
    let counts_before = oauth_token_counts(&db);

    let independent_db = Arc::new(crate::Database::open(&_tmp.path().join("oauth.db")).unwrap());
    let independent_service = Service::new(build_router(config, independent_db));
    let request_body = || {
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ])
    };
    let request_one = post_form(TOKEN, request_body()).basic_auth(client_id, Some(client_secret));
    let request_two = post_form(TOKEN, request_body()).basic_auth(client_id, Some(client_secret));
    let (response_one, response_two) = tokio::join!(
        request_one.send(&service),
        request_two.send(&independent_service)
    );
    let statuses = [response_one.status_code, response_two.status_code];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == Some(StatusCode::OK))
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == Some(StatusCode::BAD_REQUEST))
            .count(),
        1
    );

    let mut success = if response_one.status_code == Some(StatusCode::OK) {
        response_one
    } else {
        response_two
    };
    let tokens: Value = success.take_json().await.unwrap();
    assert_ne!(tokens["refresh_token"], refresh_token);
    let revoked = db
        .get_oauth_refresh_token_by_hash_for_rotate(&hash_token(&refresh_token))
        .unwrap()
        .unwrap();
    assert!(revoked.revoked_at.is_some());
    let (access_after, refresh_after) = oauth_token_counts(&db);
    assert_eq!(access_after, counts_before.0 + 1);
    assert_eq!(refresh_after, counts_before.1 + 1);
}

#[test]
fn legacy_dynamic_registration_json_defaults_to_rotating() {
    let registration: crate::models::DynamicClientRegistration = serde_json::from_value(json!({
        "issuer": ISSUER,
        "auth_method": "client_secret_basic",
        "refresh": true
    }))
    .unwrap();
    assert_eq!(
        registration.refresh_token_policy,
        crate::models::RefreshTokenPolicy::Rotating
    );
}

#[tokio::test]
async fn code_only_registration_enforces_its_auth_method_pkce_and_exact_redirect() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (_tmp, db) = test_db();
    let owner = seed_user(&db, "owner");
    let pat = seed_user_token_with_scopes(&db, &owner, "runtime:read");
    let service = Service::new(build_router(dcr_config(&owner), db.clone()));
    let verifier = "v".repeat(43);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    for method in ["none", "client_secret_post"] {
        let reg = register(&service,json!({"redirect_uris":[CALLBACK],"scope":"runtime:read","token_endpoint_auth_method":method})).await;
        let id = reg["client_id"].as_str().unwrap();
        assert_eq!(reg["grant_types"], json!(["authorization_code"]));
        assert_eq!(reg.get("client_secret").is_none(), method == "none");
        let url = |uri, challenge| {
            authorize_url(&[
                ("client_id", id),
                ("response_type", "code"),
                ("redirect_uri", uri),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
            ])
        };
        let wrong_redirect =
            authorized_get(&url("https://example.com/elsewhere", &challenge), &pat)
                .send(&service)
                .await;
        assert_eq!(wrong_redirect.status_code, Some(StatusCode::BAD_REQUEST));
        let bad_challenge = authorized_get(&url(CALLBACK, "short"), &pat)
            .send(&service)
            .await;
        assert!(location_header(&bad_challenge)
            .unwrap()
            .contains("error=invalid_request"));
        for valid_verifier in [false, true] {
            let (_, _, _, code) =
                authorize_success(&service, &db, &url(CALLBACK, &challenge), &pat).await;
            let mut params = vec![
                ("client_id", id),
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", CALLBACK),
                (
                    "code_verifier",
                    if valid_verifier { &verifier } else { "wrong" },
                ),
            ];
            if let Some(secret) = reg["client_secret"].as_str() {
                let denied = post_form(TOKEN, form_body(&params)).send(&service).await;
                assert_eq!(denied.status_code, Some(StatusCode::UNAUTHORIZED));
                params.push(("client_secret", secret));
            }
            let mut resp = post_form(TOKEN, form_body(&params)).send(&service).await;
            assert_eq!(
                resp.status_code,
                Some(if valid_verifier {
                    StatusCode::OK
                } else {
                    StatusCode::BAD_REQUEST
                })
            );
            let body: Value = resp.take_json().await.unwrap();
            assert!(body.get("refresh_token").is_none());
            assert_eq!(body.get("access_token").is_some(), valid_verifier);
        }
    }
}

#[test]
fn dynamic_registration_capacity_is_atomic_and_reclaims_only_idle_clients() {
    use crate::models::{DynamicClientAuth, DynamicClientRegistration};
    use webcodex_store::DynamicRegistrationOutcome::{AtCapacity, Created};
    let (tmp, db) = test_db();
    let owner = seed_user(&db, "owner");
    let (manual, _) = seed_client(&db, &owner, "manual");
    let now = chrono::Utc::now().timestamp();
    let make = |created_at| OAuthClientRecord {
        id: uuid::Uuid::new_v4().to_string(),
        client_id: crate::auth::generate_oauth_client_id(),
        dynamic_registration: Some(DynamicClientRegistration {
            auth_method: DynamicClientAuth::Post,
            refresh: true,
            issuer: ISSUER.into(),
            refresh_token_policy: crate::models::RefreshTokenPolicy::Rotating,
        }),
        created_at,
        ..manual.clone()
    };
    let protected = make(now - 86402);
    assert_eq!(
        db.register_dynamic_oauth_client(&protected, None).unwrap(),
        Created
    );
    seed_refresh_token(&db, &protected, &owner, "runtime:read");
    let idle = make(now - 86401);
    assert_eq!(
        db.register_dynamic_oauth_client(&idle, None).unwrap(),
        Created
    );
    for _ in 0..125 {
        assert_eq!(
            db.register_dynamic_oauth_client(&make(now), None).unwrap(),
            Created
        );
    }
    // Two independent writers compete for the last free and last reclaimable slot.
    let other = crate::Database::open(&tmp.path().join("oauth.db")).unwrap();
    std::thread::scope(|s| {
        let request = make(now);
        let t = s.spawn(move || other.register_dynamic_oauth_client(&request, None).unwrap());
        assert_eq!(
            db.register_dynamic_oauth_client(&make(now), None).unwrap(),
            Created
        );
        assert_eq!(t.join().unwrap(), Created);
    });
    assert_eq!(
        db.register_dynamic_oauth_client(&make(now), None).unwrap(),
        AtCapacity
    );
    assert!(db
        .get_oauth_client_by_client_id(&idle.client_id)
        .unwrap()
        .is_none());
    for client in [manual, protected] {
        assert!(db
            .get_oauth_client_by_client_id(&client.client_id)
            .unwrap()
            .is_some());
    }
}

#[tokio::test]
async fn reusable_dcr_policy_survives_server_restart_rejects_disabled_owner_scope_widening_and_never_stores_plaintext(
) {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (tmp, db) = test_db();
    let db_path = tmp.path().join("oauth.db");
    let owner = seed_user(&db, "restart-owner");
    let config_reusable =
        dcr_config_with_policy(&owner, crate::models::RefreshTokenPolicy::Reusable);
    let service = Service::new(build_router(config_reusable.clone(), db.clone()));

    let reg = register(
        &service,
        json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Gemini Persistent Linking restart fixture",
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    let client_secret = reg["client_secret"].as_str().unwrap().to_owned();

    let now = chrono::Utc::now().timestamp();
    let refresh_token = crate::auth::generate_oauth_refresh_token();
    let record = crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh_token),
        client_id: client_id.clone(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: Some("https://webcodex.example/mcp".to_string()),
        shared_key_hash: None,
        created_at: now - 3600,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    };
    db.insert_oauth_refresh_token(&record).unwrap();

    // Scope widening must fail without mutating the refresh token.
    let counts_before = oauth_token_counts(&db);
    let mut widen = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
            ("scope", "runtime:read admin"),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&service)
    .await;
    assert_eq!(widen.status_code, Some(StatusCode::BAD_REQUEST));
    let widen_text = widen.take_string().await.unwrap();
    assert!(!widen_text.contains(&refresh_token));
    assert!(!widen_text.contains(&client_secret));
    assert_eq!(oauth_token_counts(&db), counts_before);

    // Simulate response loss on first refresh followed by retry with the exact same refresh token.
    let mut first = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&service)
    .await;
    assert_eq!(first.status_code, Some(StatusCode::OK));
    let first_json: Value = first.take_json().await.unwrap();
    let access_one = first_json["access_token"].as_str().unwrap().to_owned();
    assert_eq!(first_json["refresh_token"], refresh_token);

    let mut retry_after_loss = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&service)
    .await;
    assert_eq!(retry_after_loss.status_code, Some(StatusCode::OK));
    let retry_json: Value = retry_after_loss.take_json().await.unwrap();
    let access_two = retry_json["access_token"].as_str().unwrap().to_owned();
    assert_eq!(retry_json["refresh_token"], refresh_token);
    assert_ne!(access_one, access_two);
    assert!(crate::auth::OAuth2Verifier
        .verify(&config_reusable, Some(&db), &access_two)
        .await
        .is_ok());

    // Simulate Server restart with default Rotating policy config: persisted reusable
    // client keeps Reusable semantics, while newly registered clients default to Rotating.
    drop(service);
    drop(db);
    let reopened = Arc::new(crate::Database::open(&db_path).unwrap());
    let config_default_rotating = dcr_config(&owner);
    let restarted_service = Service::new(build_router(
        config_default_rotating.clone(),
        reopened.clone(),
    ));

    let mut after_restart = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&restarted_service)
    .await;
    assert_eq!(after_restart.status_code, Some(StatusCode::OK));
    let after_restart_json: Value = after_restart.take_json().await.unwrap();
    let access_three = after_restart_json["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(after_restart_json["refresh_token"], refresh_token);
    assert!(crate::auth::OAuth2Verifier
        .verify(&config_default_rotating, Some(&reopened), &access_three)
        .await
        .is_ok());

    // Wrong issuer config rejects the client registered under another issuer.
    let mut wrong_issuer = (*config_default_rotating).clone();
    wrong_issuer.oauth2.issuer = Some("https://different-issuer.example".to_string());
    let wrong_issuer_service = Service::new(build_router(Arc::new(wrong_issuer), reopened.clone()));
    let rejected_issuer = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&wrong_issuer_service)
    .await;
    assert_eq!(rejected_issuer.status_code, Some(StatusCode::UNAUTHORIZED));

    // A new registration after restart follows the default Rotating policy.
    let post_restart_reg = register(
        &restarted_service,
        json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Default rotating after restart",
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    let new_client = reopened
        .get_oauth_client_by_client_id(post_restart_reg["client_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        new_client
            .dynamic_registration
            .as_ref()
            .unwrap()
            .refresh_token_policy,
        crate::models::RefreshTokenPolicy::Rotating
    );

    // Verify no plaintext secrets or tokens exist anywhere in SQLite OAuth tables.
    {
        let conn = reopened.conn_for_tests();
        for secret in [
            &refresh_token,
            &client_secret,
            &access_one,
            &access_two,
            &access_three,
        ] {
            let hits: i64 = conn
                .query_row(
                    "SELECT
                        (SELECT COUNT(*) FROM oauth_clients WHERE client_secret_hash = ?1 OR dynamic_registration LIKE '%' || ?1 || '%')
                        + (SELECT COUNT(*) FROM oauth_access_tokens WHERE token_hash = ?1)
                        + (SELECT COUNT(*) FROM oauth_refresh_tokens WHERE token_hash = ?1)",
                    [secret],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                hits, 0,
                "plaintext OAuth material must never be stored in SQLite"
            );
        }
    }

    // Disabling the owner rejects reusable refresh with zero new tokens and zero expiry extension.
    let counts_before_disable = oauth_token_counts(&reopened);
    let expires_before_disable = reopened
        .get_oauth_refresh_token_by_hash(&hash_token(&refresh_token))
        .unwrap()
        .unwrap()
        .expires_at;
    reopened
        .set_user_disabled(&owner.id, true, chrono::Utc::now().timestamp())
        .unwrap();
    let mut disabled_resp = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&restarted_service)
    .await;
    assert_eq!(disabled_resp.status_code, Some(StatusCode::BAD_REQUEST));
    let disabled_body: Value = disabled_resp.take_json().await.unwrap();
    assert_eq!(disabled_body["error"], "invalid_grant");
    assert!(!disabled_body.to_string().contains(&refresh_token));
    assert_eq!(oauth_token_counts(&reopened), counts_before_disable);
    assert_eq!(
        reopened
            .get_oauth_refresh_token_by_hash(&hash_token(&refresh_token))
            .unwrap()
            .unwrap()
            .expires_at,
        expires_before_disable
    );

    // Re-enabling owner restores access; revoking the client permanently rejects refresh.
    reopened
        .set_user_disabled(&owner.id, false, chrono::Utc::now().timestamp())
        .unwrap();
    reopened
        .revoke_oauth_client_by_client_id(&client_id, chrono::Utc::now().timestamp())
        .unwrap();
    let revoked_client_resp = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&restarted_service)
    .await;
    assert_eq!(
        revoked_client_resp.status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(oauth_token_counts(&reopened), counts_before_disable);
}

#[tokio::test]
async fn legacy_sqlite_dcr_row_migrates_to_rotating_and_response_loss_retry_fails_closed() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (tmp, db) = test_db();
    let db_path = tmp.path().join("oauth.db");
    let owner = seed_user(&db, "legacy-migration-owner");
    let now = chrono::Utc::now().timestamp();
    let client_id = crate::auth::generate_oauth_client_id();
    let client_secret = crate::auth::generate_oauth_client_secret();
    let refresh_token = crate::auth::generate_oauth_refresh_token();

    // Write a pre-LAR-01 DCR row without `refresh_token_policy` directly into SQLite.
    db.conn_for_tests()
        .execute(
            "INSERT INTO oauth_clients (
                id, client_id, client_secret_hash, name, owner_user_id,
                redirect_uris, allowed_scopes, created_at, dynamic_registration
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                uuid::Uuid::new_v4().to_string(),
                client_id,
                hash_token(&client_secret),
                "Legacy DCR Client",
                owner.id,
                CALLBACK,
                "runtime:read",
                now,
                json!({
                    "issuer": ISSUER,
                    "auth_method": "client_secret_basic",
                    "refresh": true
                })
                .to_string(),
            ],
        )
        .unwrap();
    db.insert_oauth_refresh_token(&crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh_token),
        client_id: client_id.clone(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: None,
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    })
    .unwrap();
    drop(db);

    // Reopen through full DB initialization even when server config enables Reusable for NEW clients.
    let reopened = Arc::new(crate::Database::open(&db_path).unwrap());
    let config = dcr_config_with_policy(&owner, crate::models::RefreshTokenPolicy::Reusable);
    let service = Service::new(build_router(config, reopened.clone()));

    let loaded = reopened
        .get_oauth_client_by_client_id(&client_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        loaded
            .dynamic_registration
            .as_ref()
            .unwrap()
            .refresh_token_policy,
        crate::models::RefreshTokenPolicy::Rotating
    );

    // First refresh rotates the token (suppose client lost this HTTP response).
    let mut first = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&service)
    .await;
    assert_eq!(first.status_code, Some(StatusCode::OK));
    let first_json: Value = first.take_json().await.unwrap();
    let rotated_refresh = first_json["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rotated_refresh, refresh_token);

    // Retrying with the already-consumed old refresh token fails closed without revoking the successor.
    let retry_old = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&service)
    .await;
    assert_eq!(retry_old.status_code, Some(StatusCode::BAD_REQUEST));

    let next_with_successor = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rotated_refresh),
        ]),
    )
    .basic_auth(&client_id, Some(&client_secret))
    .send(&service)
    .await;
    assert_eq!(next_with_successor.status_code, Some(StatusCode::OK));
}

#[tokio::test]
async fn reusable_dcr_resource_less_grant_allows_valid_rfc8707_resource_narrowing() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (_tmp, db) = test_db();
    let owner = seed_user(&db, "resource-narrowing-owner");
    let config = dcr_config_with_policy(&owner, crate::models::RefreshTokenPolicy::Reusable);
    let service = Service::new(build_router(config.clone(), db.clone()));

    let reg = register(
        &service,
        json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Gemini RFC 8707 Narrowing",
            "grant_types": ["authorization_code", "refresh_token"]
        }),
    )
    .await;
    let client_id = reg["client_id"].as_str().unwrap();
    let client_secret = reg["client_secret"].as_str().unwrap();

    let now = chrono::Utc::now().timestamp();
    let refresh_token = crate::auth::generate_oauth_refresh_token();
    db.insert_oauth_refresh_token(&crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh_token),
        client_id: client_id.to_owned(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: None,
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    })
    .unwrap();

    // Valid RFC 8707 resource on a resource-less reusable grant must succeed (200 OK),
    // not return HTTP 500 `server_error`.
    let mut narrowed = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
            ("resource", "https://webcodex.example/mcp"),
        ]),
    )
    .basic_auth(client_id, Some(client_secret))
    .send(&service)
    .await;
    assert_eq!(narrowed.status_code, Some(StatusCode::OK));
    let body: Value = narrowed.take_json().await.unwrap();
    assert_eq!(body["refresh_token"], refresh_token);
    let access_token = body["access_token"].as_str().unwrap();
    assert!(crate::auth::OAuth2Verifier
        .verify(&config, Some(&db), access_token)
        .await
        .is_ok());

    // Foreign resource still fails cleanly with HTTP 400 `invalid_target`.
    let mut foreign = post_form(
        TOKEN,
        form_body(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
            ("resource", "https://other.example/mcp"),
        ]),
    )
    .basic_auth(client_id, Some(client_secret))
    .send(&service)
    .await;
    assert_eq!(foreign.status_code, Some(StatusCode::BAD_REQUEST));
    let foreign_body: Value = foreign.take_json().await.unwrap();
    assert_eq!(foreign_body["error"], "invalid_target");
}

#[tokio::test]
async fn public_dcr_client_always_rotates_refresh_tokens_even_when_config_is_reusable() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let (_tmp, db) = test_db();
    let owner = seed_user(&db, "owner");
    let config = dcr_config_with_policy(&owner, crate::models::RefreshTokenPolicy::Reusable);
    let service = Service::new(build_router(config.clone(), db.clone()));
    let registration = register(
        &service,
        json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Public DCR client",
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none"
        }),
    )
    .await;
    let client_id = registration["client_id"].as_str().unwrap();
    let stored = db
        .get_oauth_client_by_client_id(client_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored
            .dynamic_registration
            .as_ref()
            .unwrap()
            .refresh_token_policy,
        crate::models::RefreshTokenPolicy::Rotating
    );
    assert!(stored.client_secret_hash.is_empty());

    let now = chrono::Utc::now().timestamp();
    let refresh_token = crate::auth::generate_oauth_refresh_token();
    db.insert_oauth_refresh_token(&crate::models::OAuthRefreshTokenRecord {
        admin_authority: false,
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh_token),
        client_id: client_id.to_owned(),
        subject_kind: "managed_user".to_string(),
        subject_id: owner.id.clone(),
        user_id: Some(owner.id.clone()),
        scopes: "runtime:read".to_string(),
        resource: Some("https://webcodex.example/mcp".to_string()),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 60,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
    })
    .unwrap();
    let refresh = |token: &str| {
        post_form(
            TOKEN,
            form_body(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", client_id),
            ]),
        )
    };
    let mut first = refresh(&refresh_token).send(&service).await;
    assert_eq!(first.status_code, Some(StatusCode::OK));
    let first_body: Value = first.take_json().await.unwrap();
    assert_ne!(first_body["refresh_token"], refresh_token);
    let mut replay = refresh(&refresh_token).send(&service).await;
    assert_eq!(replay.status_code, Some(StatusCode::BAD_REQUEST));
    let replay_body: Value = replay.take_json().await.unwrap();
    assert_eq!(replay_body["error"], "invalid_grant");
}
