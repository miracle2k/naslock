use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::{Client, RequestBuilder, multipart};
use reqwest::header::{COOKIE, HeaderMap, HeaderValue};
use serde_json::Value;
use std::time::Duration;
use url::Url;

const AUTH: &str = "SYNO.API.Auth";
const VOLUME: &str = "SYNO.Storage.CGI.Volume";
const SESSION: &str = "naslock";

pub struct Dsm {
    client: Client,
    endpoint: Url,
}

pub struct Login<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub otp: Option<&'a str>,
}

pub enum Unlock<'a> {
    Vault,
    RecoveryKey(&'a str),
    VaultPassword(&'a str),
}

impl Dsm {
    pub fn new(host: &str, skip_tls_verify: bool) -> Result<Self> {
        let host = host.trim();
        let mut endpoint = if host.contains("://") {
            Url::parse(host)
        } else {
            Url::parse(&format!("https://{host}"))
        }
        .context("invalid DSM host")?;
        ensure!(
            endpoint.scheme() == "https"
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.path() == "/"
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "use a DSM HTTPS origin such as https://nas.example:5001"
        );
        endpoint.set_path("/webapi/entry.cgi");

        let client = Client::builder()
            .user_agent(concat!("naslock/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(60))
            .danger_accept_invalid_certs(skip_tls_verify)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()?;
        Ok(Self { client, endpoint })
    }

    pub fn unlock(
        &self,
        login: Login<'_>,
        path: &str,
        method: Unlock<'_>,
        vault_password: Option<&str>,
    ) -> Result<()> {
        self.check_apis()?;
        let headers = self.login(login)?;
        let result = self.send_unlock(&headers, path, method, vault_password);

        // A failed logout must never cause a second unlock or hide its outcome.
        if let Err(error) = self.logout(headers) {
            eprintln!("warning: {error:#}");
        }
        result
    }

    fn logout(&self, headers: HeaderMap) -> Result<()> {
        let request = self
            .client
            .post(self.endpoint.clone())
            .headers(headers)
            .form(&[
                ("api", AUTH),
                ("version", "6"),
                ("method", "logout"),
                ("session", SESSION),
            ]);
        send(request, "logout")?;
        Ok(())
    }

    fn check_apis(&self) -> Result<()> {
        let request = self.client.post(self.endpoint.clone()).form(&[
            ("api", "SYNO.API.Info"),
            ("version", "1"),
            ("method", "query"),
            ("query", "SYNO.API.Auth,SYNO.Storage.CGI.Volume"),
        ]);
        let apis = send(request, "API discovery")?;
        // Only send credentials to the configured origin and known DSM endpoint.
        for (api, version) in [(AUTH, 6), (VOLUME, 1)] {
            let info = &apis[api];
            ensure!(
                info["path"] == "entry.cgi"
                    && info["minVersion"]
                        .as_u64()
                        .is_some_and(|min| min <= version)
                    && info["maxVersion"]
                        .as_u64()
                        .is_some_and(|max| version <= max),
                "DSM does not advertise {api} v{version} at entry.cgi"
            );
        }
        Ok(())
    }

    fn login(&self, login: Login<'_>) -> Result<HeaderMap> {
        let mut fields = vec![
            ("api", AUTH),
            ("version", "6"),
            ("method", "login"),
            ("account", login.username),
            ("passwd", login.password),
            ("session", SESSION),
            ("format", "sid"),
            ("enable_syno_token", "yes"),
        ];
        if let Some(otp) = login.otp {
            fields.push(("otp_code", otp));
        }
        let request = self.client.post(self.endpoint.clone()).form(&fields);
        let data = send(request, "login")?;
        let sid = data["sid"]
            .as_str()
            .filter(|s| !s.is_empty() && !s.contains(';'))
            .context("DSM login returned no valid session ID")?;
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, sensitive_header(&format!("id={sid}"))?);
        if let Some(token) = data["synotoken"].as_str().filter(|s| !s.is_empty()) {
            headers.insert("X-SYNO-TOKEN", sensitive_header(token)?);
        }
        Ok(headers)
    }

    fn send_unlock(
        &self,
        headers: &HeaderMap,
        path: &str,
        method: Unlock<'_>,
        vault_password: Option<&str>,
    ) -> Result<()> {
        let request = self
            .client
            .post(self.endpoint.clone())
            .headers(headers.clone());
        let request = match method {
            Unlock::RecoveryKey(key) => {
                // DSM takes the original .rkey file and a raw path in multipart data.
                // Only the non-secret API routing fields belong in the query.
                let file = multipart::Part::text(key.trim_end_matches(['\r', '\n']).to_owned())
                    .file_name("volume.rkey")
                    .mime_str("application/octet-stream")?;
                let mut form = multipart::Form::new()
                    .part("recovery_key_file_path", file)
                    .text("vol_path", path.to_owned());
                if let Some(password) = vault_password {
                    form = form.text("vault_passwd", password.to_owned());
                }
                request
                    .query(&[
                        ("api", VOLUME),
                        ("version", "1"),
                        ("method", "unlock_by_recovery_key"),
                    ])
                    .multipart(form)
            }
            Unlock::Vault | Unlock::VaultPassword(_) => {
                // Storage Manager uses JSON string values inside URL-encoded forms.
                let mut fields = vec![
                    ("api", VOLUME.to_owned()),
                    ("version", "1".to_owned()),
                    ("vol_path", serde_json::to_string(path)?),
                ];
                if let Unlock::VaultPassword(password) = method {
                    fields.push(("method", "unlock_by_vault_password_key".to_owned()));
                    fields.push(("vault_password_key", serde_json::to_string(password)?));
                    if let Some(current) = vault_password {
                        fields.push(("vault_passwd", serde_json::to_string(current)?));
                    }
                } else {
                    fields.push(("method", "unlock_by_vault".to_owned()));
                }
                request.form(&fields)
            }
        };
        send(request, "volume unlock")?;
        Ok(())
    }
}

fn sensitive_header(value: &str) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(value).context("invalid DSM session header")?;
    value.set_sensitive(true);
    Ok(value)
}

fn send(request: RequestBuilder, action: &str) -> Result<Value> {
    let response = request
        .send()
        .with_context(|| format!("DSM {action} request failed"))?;
    let status = response.status();
    ensure!(status.is_success(), "DSM {action} returned HTTP {status}");
    // DSM can reject a request with HTTP 200. Never display a body or server
    // error string as it may echo credentials, the session or the recovery key.
    let mut body: Value = response
        .json()
        .with_context(|| format!("invalid DSM {action} response"))?;
    match body["success"].as_bool() {
        Some(true) => Ok(body["data"].take()),
        Some(false) => {
            let error = &body["error"];
            let code = error["code"]
                .as_i64()
                .with_context(|| format!("DSM rejected {action} without an error code"))?;
            let reason = match (action, code) {
                ("login", 400) => "incorrect DSM account or password",
                ("login", 403 | 406) => "two-factor authentication required, set prompt_otp = true",
                ("login", 404) => "invalid one-time code",
                (_, 102..=104) => "API or method unavailable on this DSM version",
                (_, 105) | ("login", 402) => "insufficient DSM permissions",
                _ if error["errors"]["passwd_for_unlock_invalid"] == true => {
                    "invalid volume key or password"
                }
                _ if error["errors"]["passwd_invalid"] == true => {
                    "check the current vault password (vault_entry)"
                }
                _ => "request rejected",
            };
            bail!("DSM {action} failed (code {code}): {reason}")
        }
        None => bail!("invalid DSM {action} response"),
    }
}

#[cfg(test)]
mod tests;
