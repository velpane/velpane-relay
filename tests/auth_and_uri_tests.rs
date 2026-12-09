//! Unit, negative, and property-based tests for `SPEC-20` connection strings (`F6-05`),
//! `SecretToken` zeroization/redaction, and stateless 12-hour `turn-rest` / static-token authentication.
//!
//! Security rule (`development/02 §9.3`): negative test count >= positive test count.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use proptest::prelude::*;
use velpane_relay::stun::{
    ATTR_NONCE, ATTR_REALM, ATTR_USERNAME, MSG_ALLOCATE_REQUEST, StunMessageBuilder,
    TRANSPORT_PROTOCOL_UDP, WireFrame, decode_wire_frame,
};
use velpane_relay::{
    AuthError, AuthMode, DEFAULT_MAX_CREDENTIAL_TTL_SECS, RawRelayConfig, RelayAuthenticator,
    RelayConnectionUri, SELF_HOSTED_ENTITY_ID, SecretError, SecretToken, StunIntegrityKeys,
    TestClock, UriError, derive_turn_rest_password, parse_turn_rest_username,
};

const VALID_SECRET: &str = "vpr_9f8e7d6c5b4a3210fedcba98k9Qz";
const ALT_SECRET: &str = "vpr_00112233445566778899aabbccdd";

// ============================================================================
// 1. SPEC-20 Connection String & Secret Hygiene Tests (10 Positive, 25 Negative)
// ============================================================================

#[test]
fn spec20_positive_standard_tls_443_domain_and_redaction() {
    let raw = format!("velpane-relay://relay.example.com:443?secret={VALID_SECRET}");
    let parsed = RelayConnectionUri::parse(&raw).unwrap();

    assert_eq!(parsed.host(), "relay.example.com");
    assert_eq!(parsed.port(), 443);
    assert!(parsed.tls());
    assert_eq!(parsed.turn_address(), "turns://relay.example.com:443");
    assert_eq!(parsed.masked_secret_hint(), "••••••••••••k9Qz");
    assert_eq!(parsed.to_pasteable_uri(), raw);

    // Redaction red lines: secret MUST NEVER appear in Display or Debug output!
    let display_out = format!("{parsed}");
    let debug_out = format!("{parsed:?}");
    let secret_display = format!("{}", parsed.secret());
    let secret_debug = format!("{:?}", parsed.secret());
    assert!(!display_out.contains(VALID_SECRET));
    assert!(!debug_out.contains(VALID_SECRET));
    assert!(!secret_display.contains(VALID_SECRET));
    assert!(!secret_debug.contains(VALID_SECRET));
    assert!(display_out.contains("[REDACTED]"));

    let banner = parsed.format_startup_banner("0.1.0", "self-hosted");
    assert!(banner.contains(&raw));
}

#[test]
fn spec20_positive_plain_udp_3478_domain() {
    let raw = format!("velpane-relay://turn.example.org:3478?secret={VALID_SECRET}");
    let parsed = RelayConnectionUri::parse(&raw).unwrap();
    assert_eq!(parsed.host(), "turn.example.org");
    assert_eq!(parsed.port(), 3478);
    assert!(!parsed.tls());
    assert_eq!(parsed.turn_address(), "turn://turn.example.org:3478");
    assert_eq!(parsed.to_pasteable_uri(), raw);
}

#[test]
fn spec20_positive_explicit_tls_overrides() {
    let custom_tls =
        format!("velpane-relay://relay.example.net:8443?secret={VALID_SECRET}&tls=true");
    let p1 = RelayConnectionUri::parse(&custom_tls).unwrap();
    assert!(p1.tls());
    assert_eq!(p1.turn_address(), "turns://relay.example.net:8443");
    assert_eq!(p1.to_pasteable_uri(), custom_tls);

    let plain_443 =
        format!("velpane-relay://relay.example.net:443?secret={VALID_SECRET}&tls=false");
    let p2 = RelayConnectionUri::parse(&plain_443).unwrap();
    assert!(!p2.tls());
    assert_eq!(p2.turn_address(), "turn://relay.example.net:443");
    assert_eq!(p2.to_pasteable_uri(), plain_443);
}

#[test]
fn spec20_positive_ipv4_endpoint() {
    let raw = format!("velpane-relay://198.51.100.10:3478?secret={VALID_SECRET}");
    let parsed = RelayConnectionUri::parse(&raw).unwrap();
    assert_eq!(parsed.host(), "198.51.100.10");
    assert_eq!(parsed.port(), 3478);
    assert_eq!(parsed.turn_address(), "turn://198.51.100.10:3478");
}

#[test]
fn spec20_positive_bracketed_ipv6_endpoint() {
    let raw = format!("velpane-relay://[2001:db8::42]:443?secret={VALID_SECRET}");
    let parsed = RelayConnectionUri::parse(&raw).unwrap();
    assert_eq!(parsed.host(), "2001:db8::42");
    assert_eq!(parsed.port(), 443);
    assert!(parsed.tls());
    assert_eq!(parsed.turn_address(), "turns://[2001:db8::42]:443");
    assert_eq!(parsed.to_pasteable_uri(), raw);
}

#[test]
fn spec20_positive_percent_encoded_base64_secret() {
    let raw = "velpane-relay://relay.example.com:443?secret=AbCdEfGhIjKlMnOpQrSt%2B%2F%3D%3D";
    let parsed = RelayConnectionUri::parse(raw).unwrap();
    assert_eq!(parsed.secret().expose_bytes(), b"AbCdEfGhIjKlMnOpQrSt+/==");
    let roundtrip = RelayConnectionUri::parse(&parsed.to_pasteable_uri()).unwrap();
    assert!(roundtrip.secret().ct_eq_bytes(b"AbCdEfGhIjKlMnOpQrSt+/=="));
}

#[test]
fn spec20_positive_clipboard_outer_whitespace_trim() {
    let clip = format!("  \tvelpane-relay://relay.example.com:443?secret={VALID_SECRET}\r\n ");
    let parsed = RelayConnectionUri::parse_clipboard(&clip).unwrap();
    assert_eq!(parsed.host(), "relay.example.com");
    assert_eq!(parsed.port(), 443);
}

#[test]
fn spec20_positive_split_fields_turns_uri() {
    let parsed =
        RelayConnectionUri::from_split_fields("turns://relay.example.com:443", VALID_SECRET, false)
            .unwrap();
    assert!(parsed.tls());
    assert_eq!(parsed.turn_address(), "turns://relay.example.com:443");
}

#[test]
fn spec20_positive_split_fields_rfc_colon_and_bare_host_port() {
    let p1 = RelayConnectionUri::from_split_fields("turn:198.51.100.10:3478", VALID_SECRET, false)
        .unwrap();
    assert!(!p1.tls());
    assert_eq!(p1.turn_address(), "turn://198.51.100.10:3478");

    let p2 = RelayConnectionUri::from_split_fields("relay.example.com:443", VALID_SECRET, false)
        .unwrap();
    assert!(p2.tls());
}

#[test]
fn spec20_positive_uppercase_domain_normalized_lowercase() {
    let raw = format!("velpane-relay://RELAY.Example.COM.:443?secret={VALID_SECRET}");
    let parsed = RelayConnectionUri::parse(&raw).unwrap();
    assert_eq!(parsed.host(), "relay.example.com");
}

// --- 25 Negative SPEC-20 / Secret / Config Parser Tests ---

#[test]
fn spec20_negative_rejects_empty_input() {
    assert_eq!(RelayConnectionUri::parse(""), Err(UriError::Empty));
    assert_eq!(
        RelayConnectionUri::from_split_fields("", VALID_SECRET, false),
        Err(UriError::Empty)
    );
}

#[test]
fn spec20_negative_rejects_oversized_uri() {
    let huge_host = "a".repeat(520);
    let raw = format!("velpane-relay://{huge_host}.example.com:443?secret={VALID_SECRET}");
    assert!(matches!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::TooLong { .. })
    ));
}

#[test]
fn spec20_negative_rejects_embedded_whitespace() {
    let raw = "velpane-relay://relay.example.com:443?secret=abcd efghijklmnopqrst";
    assert_eq!(
        RelayConnectionUri::parse(raw),
        Err(UriError::WhitespaceOrControl)
    );
}

#[test]
fn spec20_negative_rejects_control_characters() {
    let raw = format!("velpane-relay://relay.example.com:443?secret={VALID_SECRET}\0");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::WhitespaceOrControl)
    );
}

#[test]
fn spec20_negative_rejects_wrong_scheme() {
    let raw = format!("https://relay.example.com:443?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UnsupportedScheme)
    );
}

#[test]
fn spec20_negative_rejects_missing_scheme() {
    let raw = format!("relay.example.com:443?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UnsupportedScheme)
    );
}

#[test]
fn spec20_negative_rejects_embedded_userinfo() {
    let raw = format!("velpane-relay://user:pass@relay.example.com:443?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UserInfoNotAllowed)
    );
}

#[test]
fn spec20_negative_rejects_unexpected_path_segment() {
    let raw = format!("velpane-relay://relay.example.com:443/turn?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UnexpectedPath)
    );
}

#[test]
fn spec20_negative_rejects_url_fragment() {
    let raw = format!("velpane-relay://relay.example.com:443?secret={VALID_SECRET}#section");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::FragmentNotAllowed)
    );
}

#[test]
fn spec20_negative_rejects_missing_port() {
    let raw = format!("velpane-relay://relay.example.com?secret={VALID_SECRET}");
    assert_eq!(RelayConnectionUri::parse(&raw), Err(UriError::InvalidPort));
}

#[test]
fn spec20_negative_rejects_zero_port() {
    let raw = format!("velpane-relay://relay.example.com:0?secret={VALID_SECRET}");
    assert_eq!(RelayConnectionUri::parse(&raw), Err(UriError::InvalidPort));
}

#[test]
fn spec20_negative_rejects_port_overflow() {
    let raw = format!("velpane-relay://relay.example.com:65536?secret={VALID_SECRET}");
    assert_eq!(RelayConnectionUri::parse(&raw), Err(UriError::InvalidPort));
}

#[test]
fn spec20_negative_rejects_unbracketed_ipv6() {
    let raw = format!("velpane-relay://2001:db8::42:443?secret={VALID_SECRET}");
    assert_eq!(RelayConnectionUri::parse(&raw), Err(UriError::InvalidHost));
}

#[test]
fn spec20_negative_rejects_invalid_ipv4_octets() {
    let raw = format!("velpane-relay://999.999.999.999:443?secret={VALID_SECRET}");
    assert_eq!(RelayConnectionUri::parse(&raw), Err(UriError::InvalidHost));
}

#[test]
fn spec20_negative_rejects_unspecified_ipv4_wildcard() {
    let raw = format!("velpane-relay://0.0.0.0:443?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UnspecifiedHostAddress)
    );
}

#[test]
fn spec20_negative_rejects_unspecified_ipv6_wildcard() {
    let raw = format!("velpane-relay://[::]:443?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UnspecifiedHostAddress)
    );
}

#[test]
fn spec20_negative_rejects_malformed_domain_labels() {
    let leading_hyphen = format!("velpane-relay://-bad.example.com:443?secret={VALID_SECRET}");
    let double_dot = format!("velpane-relay://relay..example.com:443?secret={VALID_SECRET}");
    let numeric_tld = format!("velpane-relay://relay.example.123:443?secret={VALID_SECRET}");
    assert_eq!(
        RelayConnectionUri::parse(&leading_hyphen),
        Err(UriError::InvalidHost)
    );
    assert_eq!(
        RelayConnectionUri::parse(&double_dot),
        Err(UriError::InvalidHost)
    );
    assert_eq!(
        RelayConnectionUri::parse(&numeric_tld),
        Err(UriError::InvalidHost)
    );
}

#[test]
fn spec20_negative_rejects_missing_secret_query() {
    assert_eq!(
        RelayConnectionUri::parse("velpane-relay://relay.example.com:443"),
        Err(UriError::MissingSecret)
    );
    assert_eq!(
        RelayConnectionUri::parse("velpane-relay://relay.example.com:443?tls=true"),
        Err(UriError::MissingSecret)
    );
}

#[test]
fn spec20_negative_rejects_duplicate_secret_param() {
    let raw = format!(
        "velpane-relay://relay.example.com:443?secret={VALID_SECRET}&secret={VALID_SECRET}"
    );
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::DuplicateQueryParam { param: "secret" })
    );
}

#[test]
fn spec20_negative_rejects_unknown_query_param() {
    let raw = format!("velpane-relay://relay.example.com:443?secret={VALID_SECRET}&extra=1");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::UnknownQueryParam)
    );
}

#[test]
fn spec20_negative_rejects_malformed_percent_encoding() {
    let raw = "velpane-relay://relay.example.com:443?secret=abcdefghijklmnop%ZZ";
    assert_eq!(
        RelayConnectionUri::parse(raw),
        Err(UriError::MalformedPercentEncoding)
    );
}

#[test]
fn spec20_negative_rejects_invalid_tls_boolean() {
    let raw = format!("velpane-relay://relay.example.com:443?secret={VALID_SECRET}&tls=yes");
    assert_eq!(
        RelayConnectionUri::parse(&raw),
        Err(UriError::InvalidTlsFlag)
    );
}

#[test]
fn spec20_negative_rejects_short_secret_under_16_bytes() {
    let raw = "velpane-relay://relay.example.com:443?secret=too_short_15chr";
    assert!(matches!(
        RelayConnectionUri::parse(raw),
        Err(UriError::InvalidSecret(SecretError::TooShort { .. }))
    ));
}

#[test]
fn spec20_negative_rejects_dev_prefixed_secret_in_production_mode() {
    let raw = "velpane-relay://relay.example.com:443?secret=dev-local-testing-secret-token";
    assert_eq!(
        RelayConnectionUri::parse_with_mode(raw, true),
        Err(UriError::InvalidSecret(
            SecretError::DevSecretRejectedInProduction
        ))
    );
}

#[test]
fn spec20_negative_split_fields_and_edge_branches() {
    let tok = SecretToken::from_str_checked(VALID_SECRET, false).unwrap();
    assert_eq!(
        RelayConnectionUri::new("relay.example.com", 0, true, tok.clone()),
        Err(UriError::InvalidPort)
    );
    let ipv6_uri = RelayConnectionUri::new("2001:db8::99", 443, true, tok.clone()).unwrap();
    assert!(ipv6_uri.to_redacted_uri().contains("[2001:db8::99]:443"));
    assert_eq!(
        RelayConnectionUri::new("::", 443, true, tok),
        Err(UriError::UnspecifiedHostAddress)
    );

    // Trailing slash + lowercase hex percent-encoding succeeds
    let ok_slash = format!("velpane-relay://relay.example.com:443/?secret={VALID_SECRET}%2b");
    assert!(RelayConnectionUri::parse(&ok_slash).is_ok());

    // Empty query, trailing ampersand, duplicate tls, truncated percent-encoding, non-digit port
    assert_eq!(
        RelayConnectionUri::parse("velpane-relay://relay.example.com:443?"),
        Err(UriError::MissingSecret)
    );
    assert_eq!(
        RelayConnectionUri::parse(&format!(
            "velpane-relay://relay.example.com:443?secret={VALID_SECRET}&"
        )),
        Err(UriError::UnknownQueryParam)
    );
    assert_eq!(
        RelayConnectionUri::parse(&format!(
            "velpane-relay://relay.example.com:443?secret={VALID_SECRET}&tls=true&tls=false"
        )),
        Err(UriError::DuplicateQueryParam { param: "tls" })
    );
    assert_eq!(
        RelayConnectionUri::parse(
            "velpane-relay://relay.example.com:443?secret=0123456789abcdef%2"
        ),
        Err(UriError::MalformedPercentEncoding)
    );
    assert_eq!(
        RelayConnectionUri::parse(&format!(
            "velpane-relay://relay.example.com:abc?secret={VALID_SECRET}"
        )),
        Err(UriError::InvalidPort)
    );
    assert_eq!(
        RelayConnectionUri::parse(&format!("velpane-relay://:443?secret={VALID_SECRET}")),
        Err(UriError::InvalidHost)
    );

    // Split-field negative and alternate scheme branches
    assert!(
        RelayConnectionUri::from_split_fields(
            "turn://relay.example.com:3478/",
            VALID_SECRET,
            false
        )
        .is_ok()
    );
    assert!(
        RelayConnectionUri::from_split_fields("turns:relay.example.com:443", VALID_SECRET, false)
            .is_ok()
    );
    assert!(matches!(
        RelayConnectionUri::from_split_fields(&"a".repeat(520), VALID_SECRET, false),
        Err(UriError::TooLong { .. })
    ));
    assert_eq!(
        RelayConnectionUri::from_split_fields(
            "turns://relay.example.com:443 ",
            VALID_SECRET,
            false
        ),
        Err(UriError::WhitespaceOrControl)
    );
    assert_eq!(
        RelayConnectionUri::from_split_fields(
            "turns://relay.example.com:443?x=1",
            VALID_SECRET,
            false
        ),
        Err(UriError::UnexpectedPath)
    );
    assert_eq!(
        RelayConnectionUri::from_split_fields("https://relay.example.com:443", VALID_SECRET, false),
        Err(UriError::UnsupportedScheme)
    );
    assert_eq!(
        RelayConnectionUri::from_split_fields(
            "turns://u@relay.example.com:443",
            VALID_SECRET,
            false
        ),
        Err(UriError::UserInfoNotAllowed)
    );
    assert_eq!(
        RelayConnectionUri::from_split_fields(
            "turns://relay.example.com:443/p",
            VALID_SECRET,
            false
        ),
        Err(UriError::UnexpectedPath)
    );
}

#[test]
fn config_negative_rejects_exposed_internal_bind_and_missing_secrets() {
    let missing_auth = RawRelayConfig::default().validate();
    assert!(missing_auth.is_err());

    let mut raw_with_secrets = RawRelayConfig::default();
    raw_with_secrets.relay_secret = Some(VALID_SECRET.to_owned());
    raw_with_secrets.turn_rest_secret = Some(ALT_SECRET.to_owned());
    raw_with_secrets.control_token = Some(VALID_SECRET.to_owned());
    raw_with_secrets.internal_bind = Some("127.0.0.1:9090".to_owned());
    let raw_dbg = format!("{raw_with_secrets:?}");
    assert!(!raw_dbg.contains(VALID_SECRET));
    assert!(!raw_dbg.contains(ALT_SECRET));
    let validated = raw_with_secrets.validate().unwrap();
    let val_dbg = format!("{validated:?}");
    assert!(!val_dbg.contains(VALID_SECRET));
    assert!(!val_dbg.contains(ALT_SECRET));

    let mut raw_exposed = RawRelayConfig::default();
    raw_exposed.relay_secret = Some(VALID_SECRET.to_owned());
    raw_exposed.internal_bind = Some("0.0.0.0:9090".to_owned());
    raw_exposed.allow_nonlocal_internal = false;
    let exposed_internal = raw_exposed.validate();
    assert!(exposed_internal.is_err());
}

// ============================================================================
// 2. Stateless 12-Hour TURN-REST & Static Token Auth (8 Positive, 18 Negative)
// ============================================================================

fn make_turn_rest_auth(now_unix: u64) -> (Arc<TestClock>, RelayAuthenticator, SecretToken) {
    let clock = Arc::new(TestClock::at_unix_secs(now_unix));
    let secret = SecretToken::from_str_checked(VALID_SECRET, true).unwrap();
    let auth = RelayAuthenticator::new(
        "velpane-relay",
        AuthMode::TurnRest {
            secret: secret.clone(),
            max_ttl_secs: DEFAULT_MAX_CREDENTIAL_TTL_SECS,
        },
        clock.clone(),
    );
    (clock, auth, secret)
}

#[test]
fn auth_positive_turn_rest_canonical_12h_credential_succeeds() {
    let base = 1_800_000_000;
    let (clock, auth, secret) = make_turn_rest_auth(base);
    let expiry = base + DEFAULT_MAX_CREDENTIAL_TTL_SECS; // exact 12h TTL
    let username = format!("{expiry}:ent_01JPROUSER");
    let pw = derive_turn_rest_password(&secret, &username);

    let principal = auth.verify_direct_password(&username, &pw).unwrap();
    assert_eq!(principal.billing_entity_id, "ent_01JPROUSER");
    assert_eq!(principal.credential_expiry_unix, Some(expiry));

    // Advance 11h 59m 59s -> still valid!
    clock.advance_secs(DEFAULT_MAX_CREDENTIAL_TTL_SECS - 1);
    assert!(auth.verify_direct_password(&username, &pw).is_ok());
}

#[test]
fn auth_positive_turn_rest_paid_tier_suffixes_accepted() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    for tier in ["pro", "team", "enterprise"] {
        let username = format!("{}:org_acme:{tier}", base + 3_600);
        let pw = derive_turn_rest_password(&secret, &username);
        let principal = auth.verify_direct_password(&username, &pw).unwrap();
        assert_eq!(principal.billing_entity_id, "org_acme");
    }
}

#[test]
fn auth_positive_stateless_nonce_fresh_across_25_minutes() {
    let (clock, auth, _) = make_turn_rest_auth(1_800_000_000);
    let nonce = auth.issue_nonce();
    assert!(auth.verify_nonce(&nonce).is_ok());

    clock.advance_secs(25 * 60);
    assert!(auth.verify_nonce(&nonce).is_ok());
}

#[test]
fn auth_positive_static_token_mode_direct_and_stun_keys() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let secret = SecretToken::from_str_checked(VALID_SECRET, true).unwrap();
    let auth = RelayAuthenticator::new(
        "velpane-relay",
        AuthMode::StaticToken {
            secret: secret.clone(),
        },
        clock,
    );

    let principal = auth
        .verify_direct_password("host_macbook", VALID_SECRET)
        .unwrap();
    assert_eq!(principal.billing_entity_id, SELF_HOSTED_ENTITY_ID);
    assert_eq!(principal.credential_expiry_unix, None);

    let nonce = auth.issue_nonce();
    let (stun_principal, _keys) = auth
        .resolve_stun_keys("host_macbook", "velpane-relay", &nonce)
        .unwrap();
    assert_eq!(stun_principal.billing_entity_id, SELF_HOSTED_ENTITY_ID);
}

#[test]
fn auth_positive_dual_mode_accepts_both_turn_rest_and_static_token() {
    let base = 1_800_000_000;
    let clock = Arc::new(TestClock::at_unix_secs(base));
    let rest_secret = SecretToken::from_str_checked(VALID_SECRET, true).unwrap();
    let static_secret = SecretToken::from_str_checked(ALT_SECRET, true).unwrap();
    let auth = RelayAuthenticator::new(
        "velpane-relay",
        AuthMode::Dual {
            turn_rest_secret: rest_secret.clone(),
            static_secret,
            max_ttl_secs: DEFAULT_MAX_CREDENTIAL_TTL_SECS,
        },
        clock,
    );

    let rest_user = format!("{}:ent_dual", base + 7_200);
    let rest_pw = derive_turn_rest_password(&rest_secret, &rest_user);
    assert_eq!(
        auth.verify_direct_password(&rest_user, &rest_pw)
            .unwrap()
            .billing_entity_id,
        "ent_dual"
    );
    assert_eq!(
        auth.verify_direct_password("selfhost_client", ALT_SECRET)
            .unwrap()
            .billing_entity_id,
        SELF_HOSTED_ENTITY_ID
    );
}

#[test]
fn auth_positive_stun_message_integrity_sha1_with_trailing_fingerprint() {
    let base = 1_800_000_000;
    let (_clock, auth, _secret) = make_turn_rest_auth(base);
    let username = format!("{}:ent_sha1", base + 3_600);
    let nonce = auth.issue_nonce();
    let (_, keys) = auth
        .resolve_stun_keys(&username, "velpane-relay", &nonce)
        .unwrap();

    let mut b = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [7u8; 12]);
    b.push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, "velpane-relay")
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha1(&keys)
        .push_fingerprint();
    let raw = b.build();

    let WireFrame::Stun(view) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN packet");
    };
    let attrs = view.parse_attributes().unwrap();
    assert!(view.verify_integrity(&attrs, &keys));
}

#[test]
fn auth_positive_stun_message_integrity_sha256_with_trailing_fingerprint() {
    let base = 1_800_000_000;
    let (_clock, auth, _secret) = make_turn_rest_auth(base);
    let username = format!("{}:ent_sha256", base + 3_600);
    let nonce = auth.issue_nonce();
    let (_, keys) = auth
        .resolve_stun_keys(&username, "velpane-relay", &nonce)
        .unwrap();

    let mut b = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [9u8; 12]);
    b.push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, "velpane-relay")
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys)
        .push_fingerprint();
    let raw = b.build();

    let WireFrame::Stun(view) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN packet");
    };
    let attrs = view.parse_attributes().unwrap();
    assert!(view.verify_integrity(&attrs, &keys));
}

#[test]
fn auth_positive_constant_time_secret_equality() {
    let tok = SecretToken::from_str_checked(VALID_SECRET, true).unwrap();
    assert!(tok.ct_eq_bytes(VALID_SECRET.as_bytes()));
    assert!(!tok.ct_eq_bytes(ALT_SECRET.as_bytes()));
    assert!(!tok.ct_eq_bytes(&VALID_SECRET.as_bytes()[..16]));
}

// --- 18 Negative Auth Tests ---

#[test]
fn auth_negative_rejects_exact_expiry_second() {
    let base = 1_800_000_000;
    let (clock, auth, secret) = make_turn_rest_auth(base);
    let username = format!("{}:ent_exp", base + 600);
    let pw = derive_turn_rest_password(&secret, &username);

    clock.advance_secs(600);
    assert_eq!(
        auth.verify_direct_password(&username, &pw),
        Err(AuthError::CredentialExpired)
    );
}

#[test]
fn auth_negative_rejects_past_expired_credential() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    let username = format!("{}:ent_old", base - 1);
    let pw = derive_turn_rest_password(&secret, &username);
    assert_eq!(
        auth.verify_direct_password(&username, &pw),
        Err(AuthError::CredentialExpired)
    );
}

#[test]
fn auth_negative_rejects_ttl_exceeding_12_hours() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    let too_far = base + DEFAULT_MAX_CREDENTIAL_TTL_SECS + 120;
    let username = format!("{too_far}:ent_long");
    let pw = derive_turn_rest_password(&secret, &username);
    assert_eq!(
        auth.verify_direct_password(&username, &pw),
        Err(AuthError::CredentialTtlExceeded)
    );
}

#[test]
fn auth_negative_rejects_free_tier_credentials_in_any_case() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    for free_variant in ["free", "FREE", "Free"] {
        let username = format!("{}:ent_free:{free_variant}", base + 3_600);
        let pw = derive_turn_rest_password(&secret, &username);
        assert_eq!(
            auth.verify_direct_password(&username, &pw),
            Err(AuthError::FreeTierNotPermitted)
        );
    }
}

#[test]
fn auth_negative_rejects_tampered_hmac_password() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    let username = format!("{}:ent_user", base + 3_600);
    let mut tampered = (*derive_turn_rest_password(&secret, &username)).clone();
    let replacement = if tampered.starts_with('A') { "B" } else { "A" };
    tampered.replace_range(0..1, replacement);

    assert_eq!(
        auth.verify_direct_password(&username, &tampered),
        Err(AuthError::SignatureMismatch)
    );
}

#[test]
fn auth_negative_rejects_extended_expiry_with_original_signature() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    let orig_user = format!("{}:ent_user", base + 1_000);
    let pw = derive_turn_rest_password(&secret, &orig_user);
    let forged_user = format!("{}:ent_user", base + 2_000);

    assert_eq!(
        auth.verify_direct_password(&forged_user, &pw),
        Err(AuthError::SignatureMismatch)
    );
}

#[test]
fn auth_negative_rejects_swapped_entity_id_with_original_signature() {
    let base = 1_800_000_000;
    let (_clock, auth, secret) = make_turn_rest_auth(base);
    let orig_user = format!("{}:ent_alice", base + 1_000);
    let pw = derive_turn_rest_password(&secret, &orig_user);
    let forged_user = format!("{}:ent_bob", base + 1_000);

    assert_eq!(
        auth.verify_direct_password(&forged_user, &pw),
        Err(AuthError::SignatureMismatch)
    );
}

#[test]
fn auth_negative_rejects_credential_signed_with_wrong_secret() {
    let base = 1_800_000_000;
    let (_clock, auth, _) = make_turn_rest_auth(base);
    let wrong_secret = SecretToken::from_str_checked(ALT_SECRET, true).unwrap();
    let username = format!("{}:ent_user", base + 3_600);
    let wrong_pw = derive_turn_rest_password(&wrong_secret, &username);

    assert_eq!(
        auth.verify_direct_password(&username, &wrong_pw),
        Err(AuthError::SignatureMismatch)
    );
}

#[test]
fn auth_negative_rejects_malformed_username_variants() {
    let bad_usernames = [
        "",
        "nocolon",
        "1800003600:",
        ":ent_1",
        "01800003600:ent_leading_zero",
        "+1800003600:ent_plus",
        "notanumber:ent_1",
        "1800003600:ent/slash",
        "1800003600:ent space",
        "1800003600:ent_1:pro:extra_fourth_segment",
        "1800003600:ent_1:",
    ];
    for bad in bad_usernames {
        assert_eq!(
            parse_turn_rest_username(bad),
            Err(AuthError::MalformedUsername),
            "expected MalformedUsername for '{bad}'"
        );
    }
}

#[test]
fn auth_negative_rejects_oversized_entity_id() {
    let long_entity = "e".repeat(129);
    let user = format!("1800003600:{long_entity}");
    assert_eq!(
        parse_turn_rest_username(&user),
        Err(AuthError::MalformedUsername)
    );
}

#[test]
fn auth_negative_rejects_realm_mismatch() {
    let base = 1_800_000_000;
    let (_clock, auth, _) = make_turn_rest_auth(base);
    let nonce = auth.issue_nonce();
    let user = format!("{}:ent_1", base + 600);
    assert_eq!(
        auth.resolve_stun_keys(&user, "wrong-realm", &nonce)
            .unwrap_err(),
        AuthError::RealmMismatch
    );
}

#[test]
fn auth_negative_rejects_forged_nonce_signature() {
    let (_clock, auth, _) = make_turn_rest_auth(1_800_000_000);
    let mut nonce = auth.issue_nonce();
    let tail = if nonce.ends_with('0') { "1" } else { "0" };
    nonce.replace_range(nonce.len() - 1..nonce.len(), tail);
    assert_eq!(auth.verify_nonce(&nonce), Err(AuthError::InvalidNonce));
}

#[test]
fn auth_negative_rejects_truncated_or_non_hex_nonce() {
    let (_clock, auth, _) = make_turn_rest_auth(1_800_000_000);
    assert_eq!(auth.verify_nonce("short"), Err(AuthError::InvalidNonce));
    assert_eq!(
        auth.verify_nonce("zzzzzzzzzzzzzzzz.0123456789abcdef0123456789abcdef"),
        Err(AuthError::InvalidNonce)
    );
}

#[test]
fn auth_negative_flags_stale_nonce_after_freshness_window() {
    let (clock, auth, _) = make_turn_rest_auth(1_800_000_000);
    let nonce = auth.issue_nonce();

    // Advance 40 minutes (> 30 min fresh window, within stale recognition window)
    clock.advance_secs(40 * 60);
    assert_eq!(auth.verify_nonce(&nonce), Err(AuthError::StaleNonce));

    // Advance 6 hours -> completely expired / invalid
    clock.advance_secs(6 * 3_600);
    assert_eq!(auth.verify_nonce(&nonce), Err(AuthError::InvalidNonce));
}

#[test]
fn auth_negative_rejects_wall_clock_rollback_future_nonce() {
    let (clock, auth, _) = make_turn_rest_auth(1_800_005_000);
    let future_nonce = auth.issue_nonce();
    clock.set_wall_clock_unix_secs(1_800_000_000);
    assert_eq!(
        auth.verify_nonce(&future_nonce),
        Err(AuthError::InvalidNonce)
    );
}

#[test]
fn auth_negative_rejects_static_password_in_turn_rest_only_mode() {
    let (_clock, auth, _) = make_turn_rest_auth(1_800_000_000);
    assert_eq!(
        auth.verify_direct_password("selfhosted", VALID_SECRET),
        Err(AuthError::MalformedUsername)
    );
}

#[test]
fn auth_negative_rejects_empty_credentials() {
    let (_clock, auth, _) = make_turn_rest_auth(1_800_000_000);
    assert_eq!(
        auth.verify_direct_password("", ""),
        Err(AuthError::MissingCredentials)
    );
}

#[test]
fn auth_negative_rejects_tampered_stun_message_integrity() {
    let keys = StunIntegrityKeys::derive("user1", "velpane-relay", VALID_SECRET.as_bytes());
    let wrong_keys = StunIntegrityKeys::derive("user1", "velpane-relay", ALT_SECRET.as_bytes());

    let mut b = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [3u8; 12]);
    b.push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, "user1")
        .push_str(ATTR_REALM, "velpane-relay")
        .push_str(ATTR_NONCE, "nonce")
        .sign_integrity_sha256(&keys);
    let mut raw = b.build();

    let WireFrame::Stun(view) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN");
    };
    let attrs = view.parse_attributes().unwrap();
    assert!(!view.verify_integrity(&attrs, &wrong_keys));

    // Flip 1 bit in transaction ID after signing -> verification must fail!
    raw[10] ^= 0x01;
    let WireFrame::Stun(tampered_view) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN");
    };
    let tampered_attrs = tampered_view.parse_attributes().unwrap();
    assert!(!tampered_view.verify_integrity(&tampered_attrs, &keys));
}

// ============================================================================
// 3. Property-Based Fuzz & Roundtrip Tests (`proptest`)
// ============================================================================

proptest! {
    #[test]
    fn proptest_spec20_parser_never_panics_on_arbitrary_strings(arbitrary in ".*") {
        let _ = RelayConnectionUri::parse(&arbitrary);
        let _ = RelayConnectionUri::parse_clipboard(&arbitrary);
    }

    #[test]
    fn proptest_spec20_valid_domains_roundtrip(
        label in "[a-z][a-z0-9]{1,15}",
        tld in "[a-z]{2,8}",
        port in 1u16..=65535u16,
        secret in "[A-Za-z0-9_-]{16,48}",
    ) {
        let uri_str = format!("velpane-relay://{label}.{tld}:{port}?secret={secret}");
        let parsed = RelayConnectionUri::parse(&uri_str).unwrap();
        prop_assert_eq!(parsed.port(), port);
        prop_assert!(parsed.secret().ct_eq_bytes(secret.as_bytes()));
        let reparsed = RelayConnectionUri::parse(&parsed.to_pasteable_uri()).unwrap();
        prop_assert_eq!(reparsed.host(), parsed.host());
        prop_assert_eq!(reparsed.port(), parsed.port());
    }
}
