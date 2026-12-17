//! Custom `ureq` agent for ggshield. It extends `ureq`'s default config as follows:
//! - trusts OS trust store to handle internal CAs
//! - trusts Mozilla root certificates on top of the OS trust store, as Python does with certifi
//! - respects `SSL_CERT_FILE` and `SSL_CERT_DIR` overrides on Linux
//! - trusts the CA bundle it is given on top of the OS trust store, which callers read
//!   from `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` for backwards compatibility
//! - returns error statuses as responses, not as errors
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::ring::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_platform_verifier::Verifier;
use ureq::Agent;
use ureq::tls::TlsConfig;
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout,
    TcpConnector, Transport, TransportAdapter,
};

#[derive(Debug, Clone, thiserror::Error)]
pub enum TlsError {
    #[error("Could not read the TLS CA certificate directory {}", .path.display())]
    CaDirectoryUnreadable {
        path: PathBuf,
        #[source]
        source: Arc<std::io::Error>,
    },
    #[error(
        "Could not find a suitable TLS CA certificate bundle, invalid path: {}",
        .path.display()
    )]
    CaBundleNotFound { path: PathBuf },
    #[error("No certificate found in the TLS CA certificate bundle: {}", .path.display())]
    CaBundleEmpty { path: PathBuf },
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
}

/// Returns an agent that verifies certificates against the OS trust store and
/// `ca_bundle`, or the Mozilla roots without one. `insecure` skips the verification
/// unless a CA bundle is set. Connecting, and each read and write, fail after `timeout`.
pub fn agent(
    insecure: bool,
    ca_bundle: Option<&Path>,
    timeout: Duration,
) -> Result<Agent, TlsError> {
    build_agent(insecure, ca_bundle, timeout, true)
}

/// Returns an agent as `agent` does, that returns a redirect as a response
/// instead of following it.
pub fn agent_without_redirects(
    insecure: bool,
    ca_bundle: Option<&Path>,
    timeout: Duration,
) -> Result<Agent, TlsError> {
    build_agent(insecure, ca_bundle, timeout, false)
}

fn build_agent(
    insecure: bool,
    ca_bundle: Option<&Path>,
    timeout: Duration,
    follow_redirects: bool,
) -> Result<Agent, TlsError> {
    let mut config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(timeout))
        .timeout_per_read(Some(timeout))
        .timeout_per_write(Some(timeout));
    if !follow_redirects {
        config = config.max_redirects(0);
    }
    if insecure && ca_bundle.is_none() {
        let tls = TlsConfig::builder().disable_verification(true).build();
        return Ok(ureq::Agent::new_with_config(config.tls_config(tls).build()));
    }

    let provider = Arc::new(default_provider());
    let roots = match ca_bundle {
        Some(path) => load_ca_bundle(path)?,
        None => webpki_root_certs::TLS_SERVER_ROOT_CERTS.to_vec(),
    };
    let verifier = Verifier::new_with_extra_roots(roots, provider.clone())?;
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let connector =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(TlsConnector {
                client_config: Arc::new(client_config),
            });
    Ok(ureq::Agent::with_parts(
        config.build(),
        connector,
        DefaultResolver::default(),
    ))
}

/// Loads the PEM certificates from a CA bundle file or directory
fn load_ca_bundle(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let files = if path.is_dir() {
        std::fs::read_dir(path)
            .map_err(|source| TlsError::CaDirectoryUnreadable {
                path: path.to_path_buf(),
                source: Arc::new(source),
            })?
            .flatten()
            .map(|entry| entry.path())
            .filter(|file| file.is_file())
            .collect()
    } else if path.is_file() {
        vec![path.to_path_buf()]
    } else {
        return Err(TlsError::CaBundleNotFound {
            path: path.to_path_buf(),
        });
    };

    let mut certs = Vec::new();
    for file in &files {
        let blocks = match CertificateDer::pem_file_iter(file) {
            Ok(blocks) => blocks,
            Err(e) => {
                eprintln!(
                    "Warning: skipping the TLS CA certificate file {}: {e}",
                    file.display()
                );
                continue;
            }
        };
        for block in blocks {
            match block {
                Ok(cert) if RootCertStore::empty().add(cert.clone()).is_ok() => certs.push(cert),
                Ok(_) => eprintln!(
                    "Warning: skipping an invalid certificate in {}",
                    file.display()
                ),
                Err(e) => eprintln!(
                    "Warning: skipping an unreadable certificate in {}: {e}",
                    file.display()
                ),
            }
        }
    }
    if certs.is_empty() {
        return Err(TlsError::CaBundleEmpty {
            path: path.to_path_buf(),
        });
    }
    Ok(certs)
}

struct TlsConnector {
    client_config: Arc<ClientConfig>,
}

impl<In: Transport> Connector<In> for TlsConnector {
    type Out = Either<In, TlsTransport>;

    /// Wraps the chained transport in TLS for `https` URLs
    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }

        let host = details.uri.host().ok_or(ureq::Error::Tls(
            "no host to verify the certificate against",
        ))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name = ServerName::try_from(host)
            .map_err(|_| ureq::Error::Tls("invalid host name for TLS"))?
            .to_owned();

        let mut conn = ClientConnection::new(Arc::clone(&self.client_config), name)?;
        let mut sock = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        sock.set_timeout(details.timeout);
        conn.complete_io(&mut sock)?;

        Ok(Some(Either::B(TlsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned { conn, sock },
        })))
    }
}

impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnector").finish()
    }
}

struct TlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl Transport for TlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

impl fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTransport").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, date_time_ymd,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn validity(params: &mut CertificateParams) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after 1970")
            .as_secs();
        let year = 1970 + (secs / 31_556_952) as i32;
        params.not_before = date_time_ymd(year - 1, 1, 1);
        params.not_after = date_time_ymd(year + 1, 1, 1);
    }

    static NEXT_CA_ID: AtomicUsize = AtomicUsize::new(0);

    fn https_server() -> (String, CertificateDer<'static>, String) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_id = NEXT_CA_ID.fetch_add(1, Ordering::Relaxed);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("ggshield test CA {ca_id}"));
        let ca_key = KeyPair::generate().expect("ca key");
        validity(&mut ca_params);
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca");

        let mut leaf_params =
            CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf params");
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        validity(&mut leaf_params);
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf = leaf_params.signed_by(&leaf_key, &ca).expect("leaf");

        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("server config");
        let server_config = Arc::new(server_config);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("https://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&server_config)) else {
                    continue;
                };
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                let mut complete = false;
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        complete = true;
                        break;
                    }
                    line.clear();
                }
                if complete {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = stream.flush();
                }
            }
        });
        (url, ca.der().clone(), ca.pem())
    }

    fn get(agent: &ureq::Agent, url: &str) -> Result<String, ureq::Error> {
        agent.get(url).call()?.body_mut().read_to_string()
    }

    /// GIVEN a server certificate issued by a root neither the OS nor Mozilla trusts
    /// WHEN the agent calls the server
    /// THEN the handshake fails with UnknownIssuer
    #[test]
    fn a_certificate_from_an_unknown_root_is_rejected() {
        let (url, _, _) = https_server();
        let agent = agent(false, None, TIMEOUT).expect("agent");

        let error = get(&agent, &url).expect_err("unknown issuer must be rejected");

        assert!(
            error.to_string().contains("UnknownIssuer"),
            "unexpected error: {error}"
        );
    }

    /// GIVEN `insecure` in the config
    /// WHEN the agent calls a server with an untrusted certificate
    /// THEN the request succeeds
    #[test]
    fn insecure_accepts_any_certificate() {
        let (url, _, _) = https_server();
        let agent = agent(true, None, TIMEOUT).expect("agent");

        assert_eq!(get(&agent, &url).expect("request"), "ok");
    }

    /// GIVEN a CA bundle file holding the server's root
    /// WHEN the agent uses it
    /// THEN the request succeeds
    #[test]
    fn a_ca_bundle_file_is_trusted() {
        let (url, _, ca_pem) = https_server();
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("bundle.pem");
        std::fs::write(&bundle, ca_pem).expect("write bundle");

        let agent = agent(false, Some(&bundle), TIMEOUT).expect("agent");

        assert_eq!(get(&agent, &url).expect("request"), "ok");
    }

    /// GIVEN a CA directory holding the server's root and a non-certificate file
    /// WHEN the agent uses it
    /// THEN the request succeeds
    #[test]
    fn a_ca_bundle_directory_is_trusted() {
        let (url, _, ca_pem) = https_server();
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("corporate.pem"), ca_pem).expect("write cert");
        std::fs::write(dir.path().join("README"), "not a certificate").expect("write readme");

        let agent = agent(false, Some(dir.path()), TIMEOUT).expect("agent");

        assert_eq!(get(&agent, &url).expect("request"), "ok");
    }

    /// GIVEN a CA bundle path that does not exist
    /// WHEN the agent is built
    /// THEN it fails and names the path
    #[test]
    fn a_missing_ca_bundle_is_an_error() {
        let error = agent(false, Some(Path::new("/nonexistent/bundle.pem")), TIMEOUT)
            .expect_err("missing bundle");

        assert!(
            error.to_string().contains("/nonexistent/bundle.pem"),
            "unexpected error: {error}"
        );
    }

    /// GIVEN a CA bundle file with no certificate
    /// WHEN the agent is built
    /// THEN it fails and names the path
    #[test]
    fn a_ca_bundle_without_certificates_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("empty.pem");
        std::fs::write(&bundle, "no certificate here").expect("write bundle");
        let path = bundle.to_str().expect("utf-8 path");

        let error = agent(false, Some(Path::new(path)), TIMEOUT).expect_err("empty bundle");

        assert!(
            error.to_string().contains(path),
            "unexpected error: {error}"
        );
    }

    /// GIVEN `insecure` and a CA bundle that does not hold the server's root
    /// WHEN the agent calls the server
    /// THEN the certificate is still verified against the bundle, as requests does
    #[test]
    fn insecure_does_not_override_the_ca_bundle() {
        let (url, _, _) = https_server();
        let (_, _, other_ca_pem) = https_server();
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("bundle.pem");
        std::fs::write(&bundle, other_ca_pem).expect("write bundle");

        let agent = agent(true, Some(&bundle), TIMEOUT).expect("agent");

        let error = get(&agent, &url).expect_err("unknown issuer must be rejected");
        assert!(
            error.to_string().contains("UnknownIssuer"),
            "unexpected error: {error}"
        );
    }

    /// GIVEN a server that answers with a redirect
    /// WHEN an agent without redirects calls it
    /// THEN the redirect is the response
    #[test]
    fn an_agent_without_redirects_returns_the_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for mut tcp in listener.incoming().flatten() {
                let mut reader = BufReader::new(&mut tcp);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                let _ = tcp.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /moved\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let agent = agent_without_redirects(false, None, TIMEOUT).expect("agent");

        let response = agent.get(&url).call().expect("request");

        assert_eq!(response.status(), 302);
    }

    /// GIVEN `insecure` and an invalid CA bundle path
    /// WHEN the agent is built
    /// THEN it fails, as requests does
    #[test]
    fn insecure_with_a_missing_ca_bundle_is_an_error() {
        agent(true, Some(Path::new("/nonexistent/bundle.pem")), TIMEOUT)
            .expect_err("missing bundle");
    }

    /// GIVEN a CA bundle holding an invalid certificate before the server's root
    /// WHEN the agent uses it
    /// THEN the invalid certificate is skipped and the request succeeds
    #[test]
    fn an_invalid_certificate_in_the_ca_bundle_is_skipped() {
        let (url, _, ca_pem) = https_server();
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("bundle.pem");
        std::fs::write(
            &bundle,
            format!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{ca_pem}"),
        )
        .expect("write bundle");

        let agent = agent(false, Some(&bundle), TIMEOUT).expect("agent");

        assert_eq!(get(&agent, &url).expect("request"), "ok");
    }

    /// GIVEN a plain-HTTP URL
    /// WHEN the agent calls it
    /// THEN the connection is not wrapped in TLS
    #[test]
    fn plain_http_is_not_wrapped_in_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            if let Some(mut tcp) = listener.incoming().flatten().next() {
                let mut reader = BufReader::new(tcp.try_clone().expect("clone"));
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let _ = tcp.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let agent = agent(false, None, TIMEOUT).expect("agent");

        assert_eq!(get(&agent, &url).expect("request"), "ok");
    }
}
