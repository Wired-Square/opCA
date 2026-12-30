#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use opca_acme_broker::{ATTEMPTS, Broker, Config, SCHEME};
use tempfile::TempDir;
use wslib_crypto::KeyAlgorithm;
use wslib_crypto_ca::Csr;
use wslib_pairing::{OneTimeCode, PairingUri, Redemption, Status};
use wslib_telemetry::Logs;

fn config(state: &Path) -> Config {
    Config {
        state_dir: state.into(),
        ..Config::parse(r#"host = "acme.home.example""#).unwrap()
    }
}

fn private_tempdir() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

async fn first_start() -> (TempDir, Broker, PairingUri) {
    let state = private_tempdir();
    let (broker, uri) = Broker::start(&config(state.path())).await.unwrap();
    (state, broker, uri.expect("a first start issues a code"))
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn a_first_start_makes_every_secret_owner_only() {
    let (state, _, _) = first_start().await;
    for secret in ["subordinate.key", "api.key", "pairing-code", "acme.db"] {
        assert_eq!(mode(&state.path().join(secret)), 0o600, "{secret}");
    }
    for public in ["subordinate.csr", "api.crt"] {
        assert!(state.path().join(public).is_file(), "{public}");
    }
}

#[tokio::test]
async fn a_restart_issues_nothing_new() {
    let (state, broker, uri) = first_start().await;
    let files = [
        "subordinate.key",
        "subordinate.csr",
        "api.crt",
        "api.key",
        "pairing-code",
    ];
    let before = files.map(|file| fs::read(state.path().join(file)).unwrap());
    let (pin, spki) = (broker.pin(), broker.subordinate().spki().to_vec());
    drop(broker);

    let (restarted, again) = Broker::start(&config(state.path())).await.unwrap();
    assert!(again.is_none());
    assert_eq!(
        files.map(|file| fs::read(state.path().join(file)).unwrap()),
        before
    );
    assert_eq!(
        (restarted.pin(), restarted.subordinate().spki()),
        (pin, &spki[..])
    );
    assert_eq!(
        restarted.code_status().unwrap(),
        Status::Pending {
            remaining: ATTEMPTS.get(),
            limit: ATTEMPTS.get()
        }
    );
    let code = OneTimeCode::open(state.path().join("pairing-code"))
        .unwrap()
        .unwrap();
    assert_eq!(code.redeem(uri.code()).unwrap(), Redemption::Accepted);
}

#[tokio::test]
async fn an_unusable_api_key_is_replaced_and_the_log_says_why() {
    let (state, broker, _) = first_start().await;
    let pin = broker.pin();
    drop(broker);
    fs::write(state.path().join("api.key"), "not a key").unwrap();

    let logs = Logs::new(&["opca_acme_broker"]);
    let _logging = tracing::subscriber::set_default(logs.subscriber());
    let (broker, _) = Broker::start(&config(state.path())).await.unwrap();

    assert_ne!(broker.pin(), pin);
    let records = logs.snapshot().records;
    let warned = records
        .iter()
        .find(|record| record.message.contains("opCA refuses the new key"))
        .expect("the operator is warned");
    let fields = format!("{:?}", warned.fields);
    assert!(fields.contains("the private key is unusable: "), "{fields}");
    assert!(fields.contains("api.key"), "{fields}");
}

#[tokio::test]
async fn the_uri_names_the_host_and_port_and_pins_the_api_key() {
    let (_state, broker, uri) = first_start().await;
    let printed = uri.expose();
    assert!(printed.starts_with("opca-enrol://acme.home.example:9443#pin="));

    let parsed = PairingUri::parse(SCHEME, &printed).unwrap();
    assert_eq!(parsed.pin(), broker.pin());
    assert_eq!(
        parsed.pin().as_bytes(),
        broker.serving().key_fingerprint().0.as_bytes()
    );
}

#[tokio::test]
async fn the_csr_verifies_and_carries_the_subordinate_key_on_p256() {
    let (_state, broker, _) = first_start().await;
    let provider = rustls_openssl::default_provider();
    let csr = Csr::from_pem(
        broker.subordinate().csr_pem(),
        provider.signature_verification_algorithms.all,
    )
    .unwrap();

    assert_eq!(csr.spki(), broker.subordinate().spki());
    assert_eq!(csr.key_algorithm(), Some(KeyAlgorithm::EcP256));
    assert_eq!(
        csr.common_name(),
        Some("opCA ACME broker acme.home.example")
    );
    assert!(csr.names().is_empty());
}

#[tokio::test]
async fn a_lost_or_stale_csr_is_remade_over_the_same_key() {
    let (state, broker, _) = first_start().await;
    let key = fs::read(state.path().join("subordinate.key")).unwrap();
    let spki = broker.subordinate().spki().to_vec();
    drop(broker);

    fs::remove_file(state.path().join("subordinate.csr")).unwrap();
    let (remade, _) = Broker::start(&config(state.path())).await.unwrap();
    assert_eq!(remade.subordinate().spki(), spki);
    drop(remade);

    let moved = Config {
        host: "broker.home.example".into(),
        ..config(state.path())
    };
    let (rehosted, _) = Broker::start(&moved).await.unwrap();
    let csr = wslib_crypto_ca::CsrView::from_pem(rehosted.subordinate().csr_pem()).unwrap();
    assert_eq!(
        csr.common_name(),
        Some("opCA ACME broker broker.home.example")
    );
    assert_eq!(csr.spki(), spki);
    assert_eq!(fs::read(state.path().join("subordinate.key")).unwrap(), key);
}

#[tokio::test]
async fn an_unreadable_key_stops_the_start_and_is_never_replaced() {
    let state = private_tempdir();
    let key = state.path().join("subordinate.key");
    fs::write(&key, "not a key").unwrap();

    assert!(Broker::start(&config(state.path())).await.is_err());
    assert_eq!(fs::read_to_string(&key).unwrap(), "not a key");
}

#[tokio::test]
async fn a_state_dir_others_can_read_is_refused_before_anything_is_written() {
    let state = private_tempdir();
    fs::set_permissions(state.path(), fs::Permissions::from_mode(0o755)).unwrap();

    assert!(Broker::start(&config(state.path())).await.is_err());
    assert_eq!(fs::read_dir(state.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_host_that_is_not_a_name_or_address_is_refused() {
    let state = private_tempdir();
    let config = Config {
        host: "ops@home.example".into(),
        ..config(state.path())
    };
    assert!(Broker::start(&config).await.is_err());
    assert_eq!(fs::read_dir(state.path()).unwrap().count(), 0);
}

#[test]
fn the_config_needs_only_a_host() {
    let config = Config::parse(r#"host = "acme.home.example""#).unwrap();
    assert_eq!(config.listen, "[::]:9443".parse().unwrap());
    assert!(config.domains.is_empty());
    assert_eq!(config.state_dir, Path::new("/var/lib/opca-acme"));
    assert_eq!(config.acme_listen, "[::]:443".parse().unwrap());

    let full = Config::parse(
        r#"
        host = "10.0.0.5"
        listen = "10.0.0.5:8443"
        domains = ["home.example", "lab.example"]
        state_dir = "/srv/opca-acme"
        "#,
    )
    .unwrap();
    assert_eq!(full.listen.port(), 8443);
    assert_eq!(full.domains, ["home.example", "lab.example"]);
}

#[test]
fn a_config_with_no_host_or_an_unknown_key_is_refused() {
    assert!(Config::parse("").is_err());
    assert!(Config::parse("host = \"a.example\"\ndomain = [\"a.example\"]").is_err());
}

#[test]
fn a_config_naming_step_ca_is_refused_by_name() {
    let refused = Config::parse("host = \"a.example\"\nstep_ca = \"/usr/bin/step-ca\"")
        .unwrap_err()
        .to_string();
    assert!(refused.contains("step_ca"), "{refused}");
}

#[test]
fn a_daemon_that_cannot_start_fails_and_says_why_once() {
    let ran = Command::new(env!("CARGO_BIN_EXE_opca-acme-broker"))
        .args(["--config", "/nonexistent/broker.toml"])
        .output()
        .unwrap();
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&[ran.stdout, ran.stderr].concat()).into_owned();
    let why = "the service ended in error: reading /nonexistent/broker.toml: No such file";
    assert_eq!(said.matches(why).count(), 1, "{said}");
}
