use super::{Dsm, Login, send};
use anyhow::{Context, Result, bail, ensure};
use reqwest::header::HeaderMap;

const SHARE: &str = "SYNO.Core.Share";
const CRYPTO: &str = "SYNO.Core.Share.Crypto";

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Locked,
    Mounted,
}

impl Dsm {
    pub fn mount_folder(&self, login: Login<'_>, name: &str, password: &str) -> Result<()> {
        self.set_folder_state(login, name, State::Mounted, |headers| {
            let request = self.post(headers).form(&[
                ("api", CRYPTO),
                ("version", "1"),
                ("method", "decrypt"),
                ("name", &serde_json::to_string(name)?),
                ("password", &serde_json::to_string(password)?),
            ]);
            send(request, "shared folder mount")?;
            Ok(())
        })
    }

    pub fn unmount_folder(
        &self,
        login: Login<'_>,
        name: &str,
        confirm_pause: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.set_folder_state(login, name, State::Locked, |headers| {
            // These are DSM's names for unmounting an already encrypted folder.
            let encoded_name = serde_json::to_string(name)?;
            let request = |method| {
                self.post(headers).form(&[
                    ("api", CRYPTO),
                    ("version", "1"),
                    ("method", method),
                    ("name", encoded_name.as_str()),
                ])
            };
            let check = send(request("validate_encrypt"), "shared folder unmount check")?;
            ensure!(
                check.is_null() || check.is_object(),
                "invalid DSM shared folder unmount check"
            );
            for key in ["hard", "soft"] {
                let restrictions = &check[key];
                ensure!(
                    restrictions.is_null()
                        || restrictions.is_object()
                        || restrictions.as_array().is_some_and(Vec::is_empty),
                    "unexpected DSM unmount restrictions. Review the folder in Control Panel."
                );
            }
            ensure!(
                check["hard"][name].is_null(),
                "DSM blocked the unmount. Check the folder in Control Panel."
            );
            ensure!(
                check["soft"][name].is_null(),
                "DSM requires additional confirmation. Review the warning in Control Panel."
            );
            if !check["warning_pause_service"].is_null()
                && !check["warning_pause_service"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
            {
                confirm_pause()?;
            }
            send(request("encrypt"), "shared folder unmount")?;
            Ok(())
        })
    }

    fn set_folder_state(
        &self,
        login: Login<'_>,
        name: &str,
        desired: State,
        change: impl FnOnce(&HeaderMap) -> Result<()>,
    ) -> Result<()> {
        self.with_session(login, &[SHARE, CRYPTO], |headers| {
            if self.folder_state(headers, name)? == desired {
                return Ok(());
            }
            change(headers)?;
            let state = self
                .folder_state(headers, name)
                .context("DSM accepted the request but the folder state could not be verified")?;
            ensure!(
                state == desired,
                "DSM accepted the request but the folder state has not changed. Check Control Panel."
            );
            Ok(())
        })
    }

    fn folder_state(&self, headers: &HeaderMap, name: &str) -> Result<State> {
        let request = self.post(headers).form(&[
            ("api", SHARE),
            ("version", "1"),
            ("method", "get"),
            ("name", &serde_json::to_string(name)?),
            ("additional", r#"["encryption"]"#),
        ]);
        let data = send(request, "shared folder status")?;
        ensure!(
            data["name"] == name,
            "DSM returned a different shared folder. Check shared_folder spelling and case."
        );
        match data["encryption"].as_u64() {
            Some(1) => Ok(State::Locked),
            Some(2) => Ok(State::Mounted),
            Some(0) => bail!("the DSM shared folder is not encrypted"),
            _ => bail!("unknown DSM shared folder encryption status"),
        }
    }
}
