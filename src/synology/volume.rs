use super::{Dsm, Login, send};
use anyhow::Result;
use reqwest::blocking::multipart;
use reqwest::header::HeaderMap;

const VOLUME: &str = "SYNO.Storage.CGI.Volume";

pub enum VolumeUnlock<'a> {
    Vault,
    RecoveryKey(&'a str),
    VaultPassword(&'a str),
}

impl Dsm {
    pub fn unlock_volume(
        &self,
        login: Login<'_>,
        path: &str,
        method: VolumeUnlock<'_>,
        vault_password: Option<&str>,
    ) -> Result<()> {
        self.with_session(login, &[VOLUME], |headers| {
            self.send_volume_unlock(headers, path, method, vault_password)
        })
    }

    fn send_volume_unlock(
        &self,
        headers: &HeaderMap,
        path: &str,
        method: VolumeUnlock<'_>,
        vault_password: Option<&str>,
    ) -> Result<()> {
        let request = self.post(headers);
        let request = match method {
            VolumeUnlock::RecoveryKey(key) => {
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
            VolumeUnlock::Vault | VolumeUnlock::VaultPassword(_) => {
                // Storage Manager uses JSON string values inside URL-encoded forms.
                let mut fields = vec![
                    ("api", VOLUME.to_owned()),
                    ("version", "1".to_owned()),
                    ("vol_path", serde_json::to_string(path)?),
                ];
                if let VolumeUnlock::VaultPassword(password) = method {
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
