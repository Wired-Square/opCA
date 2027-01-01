use std::io::{BufRead, IsTerminal};

use openssl::x509::X509;

use opca_core::error::OpcaError;
use opca_core::op::{Runner, ShellRunner};
use opca_core::services::cert::{CertBundleConfig, CertType, CertificateBundle};
use opca_core::services::database::{CertLookup, CertificateAuthorityDB};
use opca_core::utils::files::{Readers, write_bytes};

use crate::app::{AppContext, with_lock};
use crate::output;
use crate::{
    CertAction, CertArgs, CertCreateArgs, CertDeleteArgs, CertExportArgs, CertIdentifier,
    CertRekeyArgs, CertRenewArgs, CertRevokeArgs,
};

pub fn dispatch(args: CertArgs, app: &mut AppContext<ShellRunner>) -> Result<(), OpcaError> {
    match args.action {
        CertAction::Create(create_args) => handle_create(app, create_args),
        CertAction::Export(export_args) => handle_export(app, export_args),
        CertAction::Info(id) => handle_info(app, id),
        CertAction::Import {
            cert_file,
            key_file,
            cn,
            external,
        } => handle_import(app, cert_file, key_file, cn, external),
        CertAction::Rekey(args) => handle_rekey(app, args),
        CertAction::Renew(args) => handle_renew(app, args),
        CertAction::Revoke(revoke_args) => handle_revoke(app, revoke_args),
        CertAction::Delete(args) => handle_delete(app, args),
        CertAction::Publish { id } => handle_publish(app, &id),
    }
}

fn handle_create<R: Runner>(
    app: &mut AppContext<R>,
    args: CertCreateArgs,
) -> Result<(), OpcaError> {
    output::title("Creating Certificate");

    let cert_type: CertType = args.cert_type.parse()?;

    // Build list of CNs to create
    let cn_list: Vec<(String, Vec<String>)> = if let Some(file) = args.file {
        parse_bulk_file(&file)?
    } else if let Some(cn) = args.cn {
        vec![(cn, args.alt)]
    } else {
        return Err(OpcaError::Other("Either --cn or --file is required".into()));
    };

    with_lock(app, "cert_create", |app| {
        for (cn, alt_names) in &cn_list {
            let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
            let db = ca
                .ca_database
                .as_ref()
                .ok_or_else(|| OpcaError::Other("Database not loaded".into()))?;
            let ca_config = db.get_config()?;

            let config = CertBundleConfig {
                cn: Some(cn.clone()),
                key_algorithm: args.key,
                org: ca_config.org,
                ou: ca_config.ou,
                email: ca_config.email,
                city: ca_config.city,
                state: ca_config.state,
                country: ca_config.country,
                alt_names: if alt_names.is_empty() {
                    None
                } else {
                    Some(alt_names.clone())
                },
                next_serial: ca_config.next_serial,
                ca_days: ca_config.days,
            };

            let (bundle, issuance_warnings) =
                ca.generate_certificate_bundle(cert_type.clone(), cn, config, args.days)?;
            let valid = bundle.is_valid().unwrap_or(false);
            output::print_result(&format!("Certificate '{cn}'"), valid);
            for w in &issuance_warnings {
                output::warning(&w.message);
            }
        }
        Ok(())
    })
}

fn handle_export<R: Runner>(
    app: &mut AppContext<R>,
    args: CertExportArgs,
) -> Result<(), OpcaError> {
    let (bundle, cn) = retrieve_bundle(app, args.cn.as_deref(), args.serial.as_deref())?;

    if args.format == "pkcs12" {
        let password = get_password("Enter export password: ")?;
        let pkcs12_data = bundle.export_pkcs12(Some(&password), Some(&cn), None)?;

        if args.to_stdout {
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(&pkcs12_data);
            println!("{encoded}");
        } else if let Some(ref path) = args.outfile {
            write_bytes(path, &pkcs12_data, false, false, Readers::Private)?;
            output::print_result(&format!("PKCS#12 written to {path}"), true);
        } else {
            return Err(OpcaError::Other(
                "PKCS#12 export requires --outfile or --to-stdout".into(),
            ));
        }
    } else {
        // PEM format
        let cert_pem = bundle.certificate_pem()?;
        let key_pem = if args.with_key {
            Some(bundle.private_key_pem()?)
        } else {
            None
        };

        if args.with_key && args.cert_out.is_none() && args.key_out.is_none() && !args.to_stdout {
            return Err(OpcaError::Other(
                "Cannot export private key without an explicit destination".into(),
            ));
        }

        if let Some(ref path) = args.cert_out {
            write_bytes(path, cert_pem.as_bytes(), false, false, Readers::Readable)?;
            output::print_result(&format!("Certificate written to {path}"), true);
        }
        if let Some(ref path) = args.key_out
            && let Some(ref kp) = key_pem
        {
            write_bytes(path, kp.as_bytes(), false, false, Readers::Private)?;
            output::print_result(&format!("Private key written to {path}"), true);
        }

        if args.to_stdout || (args.cert_out.is_none() && args.key_out.is_none()) {
            print!("{cert_pem}");
            if let Some(ref kp) = key_pem {
                print!("{kp}");
            }
        }
    }

    Ok(())
}

fn handle_info<R: Runner>(app: &mut AppContext<R>, id: CertIdentifier) -> Result<(), OpcaError> {
    let (bundle, cn) = retrieve_bundle(app, id.cn.as_deref(), id.serial.as_deref())?;

    output::subtitle(&format!("Certificate: {cn}"));

    let attr = |name: &str| -> String {
        bundle
            .get_certificate_attrib(name)
            .ok()
            .flatten()
            .unwrap_or_else(|| "N/A".to_string())
    };

    output::info("Type", &bundle.cert_type.to_string());
    output::info("Subject", &attr("subject"));
    output::info("Issuer", &attr("issuer"));
    output::info("Serial", &attr("serial"));
    output::info("Not Before", &attr("not_before"));
    output::info("Not After", &attr("not_after"));
    output::info("Key Type", &attr("key_type"));
    output::info("Key Size", &attr("key_size"));

    let san = attr("san");
    if san != "N/A" {
        output::info("SAN", &san);
    }

    let valid = bundle.is_valid().unwrap_or(false);
    output::info("Valid", if valid { "Yes" } else { "No" });

    // Print PEM
    if let Ok(pem) = bundle.certificate_pem() {
        println!();
        print!("{pem}");
    }

    Ok(())
}

fn handle_import<R: Runner>(
    app: &mut AppContext<R>,
    cert_file: String,
    key_file: Option<String>,
    cn: Option<String>,
    external: bool,
) -> Result<(), OpcaError> {
    output::title("Importing Certificate");

    let cert_pem = std::fs::read(&cert_file)?;
    let key_pem = key_file.as_ref().map(std::fs::read).transpose()?;

    with_lock(app, "cert_import", |app| {
        let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
        if external
            && let Ok(cert) = X509::from_pem(&cert_pem)
            && ca.is_cert_valid(&cert)?
        {
            return Err(OpcaError::InvalidCertificate(
                "it was signed by this CA; import it without --external".into(),
            ));
        }
        let bundle =
            ca.import_certificate_bundle(&cert_pem, key_pem.as_deref(), None, None, cn.as_deref())?;

        let imported_cn = bundle
            .get_certificate_attrib("cn")
            .ok()
            .flatten()
            .unwrap_or_else(|| "Unknown".to_string());
        output::print_result(&format!("Import certificate '{imported_cn}'"), true);
        Ok(())
    })
}

fn handle_rekey<R: Runner>(app: &mut AppContext<R>, args: CertRekeyArgs) -> Result<(), OpcaError> {
    output::title("Rekeying Certificate");

    let lookup = make_lookup(args.id.cn.as_deref(), args.id.serial.as_deref())?;

    with_lock(app, "cert_rekey", |app| {
        let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
        let (new_pem, new_serial, issuance_warnings) =
            ca.rekey_certificate_bundle(&lookup, args.key, args.days)?;
        output::print_result(
            &format!("Certificate rekeyed (new serial {new_serial})"),
            true,
        );
        for w in &issuance_warnings {
            output::warning(&w.message);
        }
        print!("{new_pem}");
        Ok(())
    })
}

fn handle_renew<R: Runner>(app: &mut AppContext<R>, args: CertRenewArgs) -> Result<(), OpcaError> {
    output::title("Renewing Certificate");

    let lookup = make_lookup(args.id.cn.as_deref(), args.id.serial.as_deref())?;

    with_lock(app, "cert_renew", |app| {
        let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
        let renewal = ca.renew_certificate_bundle(&lookup, args.days)?;
        output::print_result(
            &format!("Certificate renewed (new serial {})", renewal.serial),
            true,
        );
        for w in &renewal.warnings {
            output::warning(&w.message);
        }
        match &renewal.republished {
            Some(Ok(uri)) => output::print_result(&format!("Published to {uri}"), true),
            Some(Err(e)) => output::warning(&format!(
                "Publishing the renewal failed: {e}. Retry with `opca cert publish {}`",
                renewal.serial
            )),
            None => {}
        }
        print!("{}", renewal.pem);
        Ok(())
    })
}

fn handle_revoke<R: Runner>(
    app: &mut AppContext<R>,
    args: CertRevokeArgs,
) -> Result<(), OpcaError> {
    output::title("Revoking Certificate(s)");

    // Collect lookups
    let mut lookups: Vec<CertLookup> = Vec::new();

    if let Some(serial) = args.serial {
        lookups.push(CertLookup::Serial(serial));
    }
    if let Some(cn) = args.cn {
        lookups.push(CertLookup::Cn(cn));
    }
    if let Some(file) = args.file {
        for (cn, _) in parse_bulk_file(&file)? {
            lookups.push(CertLookup::Cn(cn));
        }
    }

    if lookups.is_empty() {
        return Err(OpcaError::Other(
            "At least one of --cn, --serial, or --file is required".into(),
        ));
    }

    let mut any_revoked = false;

    with_lock(app, "cert_revoke", |app| {
        for lookup in &lookups {
            let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
            let label = format!("{lookup:?}");
            match ca.revoke_certificate(lookup) {
                Ok(true) => {
                    output::print_result(&format!("Revoke {label}"), true);
                    any_revoked = true;
                }
                Ok(false) => {
                    output::print_result(&format!("Revoke {label}"), false);
                }
                Err(e) => {
                    output::warning(&format!("Revoke {label}: {e}"));
                }
            }
        }

        // Regenerate CRL if any were revoked
        if any_revoked {
            let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
            let crl_pem = ca.generate_crl()?;
            output::print_result("CRL regenerated", true);
            print!("{crl_pem}");
        }

        Ok(())
    })
}

fn handle_delete<R: Runner>(
    app: &mut AppContext<R>,
    CertDeleteArgs { id, external }: CertDeleteArgs,
) -> Result<(), OpcaError> {
    output::title("Deleting Certificate");

    with_lock(app, "cert_delete", |app| {
        let serial = match (id.serial, id.cn) {
            (Some(serial), _) => serial,
            (None, Some(cn)) => deletable_serial_for_cn(app, &cn)?,
            (None, None) => {
                return Err(OpcaError::Other(
                    "Either --cn or --serial is required".into(),
                ));
            }
        };
        let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
        let (kind, cn) = if external {
            (
                "external certificate",
                ca.delete_external_certificate(&serial)?.cn,
            )
        } else {
            ("certificate", ca.delete_certificate(&serial)?.cn)
        };
        output::print_result(
            &format!("Deleted {kind} {serial} ({})", cn.as_deref().unwrap_or("-")),
            true,
        );
        Ok(())
    })
}

fn handle_publish<R: Runner>(app: &mut AppContext<R>, id: &str) -> Result<(), OpcaError> {
    output::title("Publishing Certificate");

    with_lock(app, "cert_publish", |app| {
        let ca = app.ca.as_mut().ok_or(OpcaError::CaNotFound)?;
        let lookup = serial_or_cn(ca.ca_database.as_ref().ok_or(OpcaError::CaNotFound)?, id)?;
        let uri = ca.publish_certificate(&lookup)?;
        output::print_result(&format!("Published to {uri}"), true);
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn serial_or_cn(db: &CertificateAuthorityDB, id: &str) -> Result<CertLookup, OpcaError> {
    let serial = CertLookup::Serial(id.to_string());
    Ok(if db.query_cert(&serial, false)?.is_some() {
        serial
    } else {
        CertLookup::Cn(id.to_string())
    })
}

/// A CN is shared by every renewal of a certificate, so it names a delete only
/// when exactly one of its certificates is revoked or expired.
fn deletable_serial_for_cn<R: Runner>(app: &AppContext<R>, cn: &str) -> Result<String, OpcaError> {
    let db = app
        .ca
        .as_ref()
        .and_then(|ca| ca.ca_database.as_ref())
        .ok_or(OpcaError::CaNotFound)?;
    let serials: Vec<String> = db
        .query_all_certs()?
        .into_iter()
        .filter(|c| {
            c.cn.as_deref() == Some(cn)
                && c.cert_type.as_deref() != Some("ca")
                && matches!(c.status.as_deref(), Some("Revoked" | "Expired"))
        })
        .map(|c| c.serial)
        .collect();
    match serials.as_slice() {
        [serial] => Ok(serial.clone()),
        [] => Err(OpcaError::Other(format!(
            "No revoked or expired certificate for CN {cn}"
        ))),
        _ => Err(OpcaError::Other(format!(
            "CN {cn} has several revoked or expired certificates (serials {}); pass --serial",
            serials.join(", ")
        ))),
    }
}

/// Item titles are `CRT_<serial>_<cn>`; a CN shared by renewals resolves to its valid certificate.
/// Returns the bundle and the certificate's CN.
fn retrieve_bundle<R: Runner>(
    app: &AppContext<R>,
    cn: Option<&str>,
    serial: Option<&str>,
) -> Result<(CertificateBundle, String), OpcaError> {
    let ca = app.ca.as_ref().ok_or(OpcaError::CaNotFound)?;
    let db = ca.ca_database.as_ref().ok_or(OpcaError::CaNotFound)?;
    let lookup = make_lookup(cn, serial)?;
    let not_found =
        || OpcaError::CertificateNotFound(cn.or(serial).unwrap_or_default().to_string());
    let record = match db.query_cert(&lookup, true)? {
        Some(record) => record,
        None => db.query_cert(&lookup, false)?.ok_or_else(not_found)?,
    };
    let title = record.title.unwrap_or_else(|| record.serial.clone());
    let bundle = ca.retrieve_certbundle(&title)?.ok_or_else(not_found)?;
    Ok((bundle, record.cn.unwrap_or(record.serial)))
}

fn make_lookup(cn: Option<&str>, serial: Option<&str>) -> Result<CertLookup, OpcaError> {
    if let Some(cn) = cn {
        return Ok(CertLookup::Cn(cn.to_string()));
    }
    if let Some(serial) = serial {
        return Ok(CertLookup::Serial(serial.to_string()));
    }
    Err(OpcaError::Other(
        "Either --cn or --serial is required".into(),
    ))
}

/// Parse a bulk file: one CN per line, # comments, blank lines ignored.
fn parse_bulk_file(path: &str) -> Result<Vec<(String, Vec<String>)>, OpcaError> {
    let content = std::fs::read_to_string(path)?;
    let mut result = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Format: CN [--alt ALT1 --alt ALT2 ...]
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let cn = parts[0].to_string();
        let mut alts = Vec::new();
        let mut i = 1;
        while i < parts.len() {
            if parts[i] == "--alt" && i + 1 < parts.len() {
                alts.push(parts[i + 1].to_string());
                i += 2;
            } else {
                i += 1;
            }
        }
        result.push((cn, alts));
    }
    Ok(result)
}

pub fn get_password(prompt: &str) -> Result<String, OpcaError> {
    let password = get_password_single(prompt)?;
    if password != get_password_single("Confirm password: ")? {
        return Err(OpcaError::Other("Passwords do not match".into()));
    }
    Ok(password)
}

/// Piped input is read here because `rpassword` reads only the terminal.
pub fn get_password_single(prompt: &str) -> Result<String, OpcaError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        rpassword::prompt_password(prompt)
    } else {
        read_password_line(stdin.lock())
    }
    .map_err(|e| OpcaError::Other(format!("Failed to read password: {e}")))
}

fn read_password_line(input: impl BufRead) -> std::io::Result<String> {
    input
        .lines()
        .next()
        .unwrap_or_else(|| Err(std::io::ErrorKind::UnexpectedEof.into()))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use opca_core::services::database::{CaConfig, CertRecord};

    use super::*;
    use crate::{Cli, Commands};

    #[test]
    fn a_piped_password_and_its_confirmation_are_read_line_by_line() {
        let mut piped: &[u8] = b"hunter 2\r\nhunter 2\n";
        assert_eq!(read_password_line(&mut piped).unwrap(), "hunter 2");
        assert_eq!(read_password_line(&mut piped).unwrap(), "hunter 2");
        assert!(read_password_line(&mut piped).is_err());
    }

    #[test]
    fn publish_takes_one_serial_or_cn() {
        let cli =
            Cli::try_parse_from(["opca", "-v", "CA", "cert", "publish", "*.example.com"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Cert(CertArgs {
                action: CertAction::Publish { id }
            }) if id == "*.example.com"
        ));
        assert!(Cli::try_parse_from(["opca", "-v", "CA", "cert", "publish"]).is_err());
    }

    #[test]
    fn an_external_delete_is_by_serial() {
        let delete = |args: &[&str]| {
            Cli::try_parse_from([&["opca", "-v", "CA", "cert", "delete"], args].concat())
        };
        assert!(matches!(
            delete(&["--external", "-s", "ABC123"]).unwrap().command,
            Commands::Cert(CertArgs {
                action: CertAction::Delete(CertDeleteArgs { external: true, .. })
            })
        ));
        assert!(delete(&["--external", "-n", "ext.example.com"]).is_err());
    }

    #[test]
    fn an_external_import_refuses_a_certificate_this_ca_signed() {
        use opca_core::constants::DEFAULT_OP_CONF;
        use opca_core::services::ca::CertificateAuthority;
        use opca_core::services::cert::KeyAlgorithm;
        use opca_core::testutil::{FakeRunner, Output, created, fake_vault};

        let mut ca_bundle = CertificateBundle::generate(
            CertType::Ca,
            "CA",
            CertBundleConfig {
                cn: Some("Test CA".into()),
                key_algorithm: Some(KeyAlgorithm::EcP256),
                ca_days: Some(3650),
                ..CertBundleConfig::default()
            },
        )
        .unwrap();
        ca_bundle.self_sign_ca().unwrap();
        let runner = FakeRunner::new();
        let mut ca = CertificateAuthority {
            vault: fake_vault(&runner),
            op_config: DEFAULT_OP_CONF,
            ca_bundle: Some(ca_bundle),
            ca_database: Some(CertificateAuthorityDB::new(&CaConfig::default()).unwrap()),
            crl: None,
            local_backup: None,
        };
        let leaf = CertificateBundle::generate(
            CertType::WebServer,
            "www.example.com",
            CertBundleConfig {
                cn: Some("www.example.com".into()),
                ..CertBundleConfig::default()
            },
        )
        .unwrap();
        let (signed, _) = ca
            .issue_certificate(leaf.csr.as_ref().unwrap(), &CertType::WebServer, Some(30))
            .unwrap();
        let cert_file =
            std::env::temp_dir().join(format!("opca-ext-import-{}.pem", std::process::id()));
        std::fs::write(&cert_file, signed.to_pem().unwrap()).unwrap();
        for response in [
            Output::fail(""),
            created("CA_Lock"),
            Output::ok("[]"),
            created("www.example.com"),
            Output::ok(""),
            Output::ok(""),
        ] {
            runner.respond(response);
        }
        let mut app = AppContext::with_ca(ca);

        let result = handle_import(
            &mut app,
            cert_file.to_string_lossy().into_owned(),
            None,
            None,
            true,
        );
        std::fs::remove_file(&cert_file).unwrap();

        let err = result.unwrap_err();
        assert!(err.to_string().contains("signed by this CA"), "{err}");
        assert_eq!(
            app.ca.unwrap().ca_database.unwrap().count_certs().unwrap(),
            0
        );
    }

    #[test]
    fn a_publish_id_is_a_serial_when_one_matches_and_otherwise_a_cn() {
        let mut db = CertificateAuthorityDB::new(&CaConfig::default()).unwrap();
        db.add_cert(&CertRecord {
            serial: "7".into(),
            cn: Some("www.example.com".into()),
            ..CertRecord::default()
        })
        .unwrap();

        assert!(matches!(serial_or_cn(&db, "7").unwrap(), CertLookup::Serial(s) if s == "7"));
        for id in ["8", "www.example.com"] {
            assert!(matches!(serial_or_cn(&db, id).unwrap(), CertLookup::Cn(cn) if cn == id));
        }
    }
}
