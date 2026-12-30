use super::*;
use crate::test_http::{read_http_request, send_http_response};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::thread;
use url::form_urlencoded;

const INFO: &str = r#"{"success":true,"data":{
    "SYNO.API.Auth":{"minVersion":1,"maxVersion":7,"path":"entry.cgi"},
    "SYNO.Storage.CGI.Volume":{"minVersion":1,"maxVersion":1,"path":"entry.cgi","requestFormat":"JSON"}
}}"#;
const LOGIN: &str = r#"{"success":true,"data":{"sid":"session-secret","synotoken":"csrf-secret"}}"#;
const OK: &str = r#"{"success":true}"#;

fn fields(body: &str) -> HashMap<String, String> {
    form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

fn run(
    method: VolumeUnlock<'_>,
    current_password: Option<&str>,
    replies: &[&str],
) -> (Result<()>, Vec<(String, String)>) {
    exchange(replies, |dsm, login| {
        dsm.unlock_volume(login, "/volume12", method, current_password)
    })
}

// Run the real request sequence against a loopback server. An empty reply
// disconnects after reading the request, simulating an unknown outcome.
fn exchange(
    replies: &[&str],
    operation: impl FnOnce(&Dsm, Login<'_>) -> Result<()> + Send,
) -> (Result<()>, Vec<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/webapi/entry.cgi", listener.local_addr().unwrap());
    let mut dsm = Dsm::new("https://nas.example:5001", false).unwrap();
    dsm.endpoint = Url::parse(&endpoint).unwrap();
    let login = Login {
        username: "test+account",
        password: "login&secret",
        otp: Some("023456"),
    };

    thread::scope(|scope| {
        let client = scope.spawn(|| operation(&dsm, login));
        let mut requests = Vec::new();
        while !client.is_finished() {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(e) => panic!("accept failed: {e}"),
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let reply = replies[requests.len()];
            requests.push(read_http_request(&mut stream));
            match reply {
                "" => (),
                "redirect" => send_http_response(
                    &mut stream,
                    "307 Temporary Redirect\r\nLocation: /redirected",
                    "",
                ),
                _ => send_http_response(&mut stream, "200 OK", reply),
            }
        }
        assert_eq!(requests.len(), replies.len());
        (client.join().unwrap(), requests)
    })
}

#[test]
fn vault_unlock_uses_session_headers_and_logs_out() {
    let (result, requests) = run(VolumeUnlock::Vault, None, &[INFO, LOGIN, OK, OK]);
    result.unwrap();
    for (index, (headers, _)) in requests.iter().enumerate() {
        assert!(headers.starts_with("POST /webapi/entry.cgi HTTP/1.1"));
        let headers = headers.to_ascii_lowercase();
        assert_eq!(headers.contains("cookie: id=session-secret"), index >= 2);
        assert_eq!(headers.contains("x-syno-token: csrf-secret"), index >= 2);
    }
    let info = fields(&requests[0].1);
    assert_eq!(info["api"], "SYNO.API.Info");
    assert_eq!(info["query"], "SYNO.API.Auth,SYNO.Storage.CGI.Volume");
    let login = fields(&requests[1].1);
    assert_eq!(login["api"], AUTH);
    assert_eq!(login["version"], "6");
    assert_eq!(login["method"], "login");
    assert_eq!(login["account"], "test+account");
    assert_eq!(login["passwd"], "login&secret");
    assert_eq!(login["otp_code"], "023456");
    assert_eq!(login["enable_syno_token"], "yes");
    let unlock = fields(&requests[2].1);
    assert_eq!(unlock["api"], "SYNO.Storage.CGI.Volume");
    assert_eq!(unlock["version"], "1");
    assert_eq!(unlock["method"], "unlock_by_vault");
    assert_eq!(unlock["vol_path"], r#""/volume12""#);
    assert_eq!(unlock.len(), 4);
    let logout = fields(&requests[3].1);
    assert_eq!(logout["method"], "logout");
    assert_eq!(logout["session"], login["session"]);
}

#[test]
fn password_unlock_distinguishes_volume_and_current_vault_passwords() {
    let (result, requests) = run(
        VolumeUnlock::VaultPassword("old+&\"ä"),
        Some("current password"),
        &[INFO, LOGIN, OK, OK],
    );
    result.unwrap();
    let (headers, body) = &requests[2];
    assert!(headers.starts_with("POST /webapi/entry.cgi HTTP/1.1"));
    let unlock = fields(body);
    assert_eq!(unlock["method"], "unlock_by_vault_password_key");
    assert_eq!(unlock["vol_path"], r#""/volume12""#);
    assert_eq!(unlock["vault_password_key"], r#""old+&\"ä""#);
    assert_eq!(unlock["vault_passwd"], r#""current password""#);
}

#[test]
fn recovery_key_is_a_multipart_file_and_secrets_stay_out_of_the_url() {
    let (result, requests) = run(
        VolumeUnlock::RecoveryKey("AB+/cd==\r\n"),
        Some("repair+secret"),
        &[INFO, LOGIN, OK, OK],
    );
    result.unwrap();
    let (headers, body) = &requests[2];
    assert!(headers.starts_with("POST /webapi/entry.cgi?api=SYNO.Storage.CGI.Volume&version=1&method=unlock_by_recovery_key HTTP/1.1"));
    assert!(headers.contains("multipart/form-data; boundary="));
    assert!(body.contains(r#"name="recovery_key_file_path"; filename="volume.rkey""#));
    assert!(body.contains("\r\n\r\nAB+/cd==\r\n--"));
    assert!(body.contains("name=\"vol_path\"\r\n\r\n/volume12\r\n"));
    assert!(body.contains("name=\"vault_passwd\"\r\n\r\nrepair+secret\r\n"));
}

#[test]
fn rejects_missing_api_and_failed_or_malformed_login_before_unlock() {
    let (result, _) = run(VolumeUnlock::Vault, None, &[OK]);
    assert!(result.unwrap_err().to_string().contains(AUTH));
    let failure = r#"{"success":false,"error":{"code":403,"message":"login&secret"}}"#;
    let (result, _) = run(VolumeUnlock::Vault, None, &[INFO, failure]);
    let message = format!("{:#}", result.unwrap_err());
    assert!(message.contains("prompt_otp"));
    assert!(!message.contains("login&secret"));
    let (result, _) = run(VolumeUnlock::Vault, None, &[INFO, OK]);
    assert!(result.unwrap_err().to_string().contains("session ID"));
}

#[test]
fn logout_after_failed_or_ambiguous_unlock_without_retry_or_secret_leaks() {
    let failure = r#"{"success":false,"error":{"code":117,"errors":{"passwd_invalid":true,"echo":"vault-secret"}}}"#;
    for reply in [failure, "malformed vault-secret", "redirect", ""] {
        let (result, requests) = run(
            VolumeUnlock::VaultPassword("vault-secret"),
            None,
            &[INFO, LOGIN, reply, OK],
        );
        let message = format!("{:#}", result.unwrap_err());
        assert!(!message.contains("vault-secret"));
        if reply == failure {
            assert!(message.contains("117") && message.contains("vault_entry"));
        }
        assert_eq!(fields(&requests[3].1)["method"], "logout");
    }
}

#[test]
fn login_without_optional_token_and_failed_logout_preserve_accepted_unlock() {
    let login = r#"{"success":true,"data":{"sid":"session-secret"}}"#;
    let (result, requests) = run(VolumeUnlock::Vault, None, &[INFO, login, OK, ""]);
    result.unwrap();
    assert!(!requests[2].0.to_ascii_lowercase().contains("x-syno-token"));
    assert_eq!(fields(&requests[3].1)["method"], "logout");
}

#[test]
fn requires_a_clean_https_origin() {
    let dsm = Dsm::new("nas.example:5001", false).unwrap();
    assert_eq!(
        dsm.endpoint.as_str(),
        "https://nas.example:5001/webapi/entry.cgi"
    );
    for host in [
        "http://nas.example",
        "wss://nas.example",
        "https://user:pass@nas.example",
        "https://nas.example/path",
        "https://nas.example?query",
    ] {
        assert!(Dsm::new(host, false).is_err());
    }
}

const FOLDER_APIS: &str = r#"{"success":true,"data":{
    "SYNO.API.Auth":{"minVersion":1,"maxVersion":7,"path":"entry.cgi"},
    "SYNO.Core.Share":{"minVersion":1,"maxVersion":1,"path":"entry.cgi","requestFormat":"JSON"},
    "SYNO.Core.Share.Crypto":{"minVersion":1,"maxVersion":1,"path":"entry.cgi","requestFormat":"JSON"}
}}"#;
const FOLDER: &str = "Family & friends";
const LOCKED: &str = r#"{"success":true,"data":{"name":"Family & friends","encryption":1}}"#;
const MOUNTED: &str = r#"{"success":true,"data":{"name":"Family & friends","encryption":2}}"#;
const PAUSE: &str = r#"{"success":true,"data":{"warning_pause_service":["service"]}}"#;

#[test]
fn mount_uses_the_folder_api_and_checks_the_result() {
    let (result, requests) = exchange(
        &[FOLDER_APIS, LOGIN, LOCKED, OK, MOUNTED, OK],
        |dsm, login| dsm.mount_folder(login, FOLDER, "Key+&\"ß"),
    );
    result.unwrap();
    assert_eq!(
        fields(&requests[0].1)["query"],
        "SYNO.API.Auth,SYNO.Core.Share,SYNO.Core.Share.Crypto"
    );
    for (headers, body) in &requests[2..5] {
        assert!(headers.starts_with("POST /webapi/entry.cgi HTTP/1.1"));
        assert!(headers.contains("id=session-secret"));
        assert!(headers.contains("csrf-secret"));
        assert_eq!(fields(body)["name"], r#""Family & friends""#);
        assert_eq!(fields(body)["version"], "1");
    }
    for index in [2, 4] {
        let check = fields(&requests[index].1);
        assert_eq!(check["api"], "SYNO.Core.Share");
        assert_eq!(check["method"], "get");
        assert_eq!(check["additional"], r#"["encryption"]"#);
        assert!(!check.contains_key("password"));
    }
    let mount = fields(&requests[3].1);
    assert_eq!(mount["api"], "SYNO.Core.Share.Crypto");
    assert_eq!(mount["method"], "decrypt");
    assert_eq!(mount["password"], r#""Key+&\"ß""#);
    assert_eq!(fields(&requests[5].1)["method"], "logout");
}

#[test]
fn unmount_checks_first_and_never_submits_the_folder_key() {
    let (result, requests) = exchange(
        &[FOLDER_APIS, LOGIN, MOUNTED, OK, OK, LOCKED, OK],
        |dsm, login| dsm.unmount_folder(login, FOLDER, || panic!("no pause warning")),
    );
    result.unwrap();
    for (index, method) in [(3, "validate_encrypt"), (4, "encrypt")] {
        let body = fields(&requests[index].1);
        assert_eq!(body["api"], "SYNO.Core.Share.Crypto");
        assert_eq!(body["method"], method);
        assert_eq!(body["name"], r#""Family & friends""#);
        assert_eq!(body.len(), 4);
    }
    assert_eq!(fields(&requests[5].1)["method"], "get");
    assert_eq!(fields(&requests[6].1)["method"], "logout");
}

#[test]
fn unmount_needs_confirmation_for_service_interruptions() {
    let (result, requests) = exchange(&[FOLDER_APIS, LOGIN, MOUNTED, PAUSE, OK], |dsm, login| {
        dsm.unmount_folder(login, FOLDER, || bail!("declined"))
    });
    assert_eq!(result.unwrap_err().to_string(), "declined");
    assert_eq!(fields(&requests[4].1)["method"], "logout");

    let (result, _) = exchange(
        &[FOLDER_APIS, LOGIN, MOUNTED, PAUSE, OK, LOCKED, OK],
        |dsm, login| dsm.unmount_folder(login, FOLDER, || Ok(())),
    );
    result.unwrap();
}

#[test]
fn unmount_stops_on_dsm_restrictions() {
    for check in [
        r#"{"success":true,"data":{"hard":{"Family & friends":["blocked"]}}}"#,
        r#"{"success":true,"data":{"soft":{"Family & friends":["needs review"]}}}"#,
        r#"{"success":true,"data":{"hard":["blocked"]}}"#,
        r#"{"success":true,"data":{"soft":"needs review"}}"#,
        r#"{"success":true,"data":false}"#,
        r#"{"success":false,"error":{"code":105}}"#,
    ] {
        let (result, requests) =
            exchange(&[FOLDER_APIS, LOGIN, MOUNTED, check, OK], |dsm, login| {
                dsm.unmount_folder(login, FOLDER, || panic!("not a service warning"))
            });
        assert!(result.is_err());
        assert_eq!(fields(&requests[4].1)["method"], "logout");
    }
}

#[test]
fn skips_repeated_actions_and_rejects_unexpected_folder_status() {
    for state in [
        MOUNTED,
        LOCKED,
        r#"{"success":true,"data":{"name":"Family & friends","encryption":0}}"#,
        r#"{"success":true,"data":{"name":"Family & friends","encryption":9}}"#,
        r#"{"success":true,"data":{"name":"Other","encryption":2}}"#,
    ] {
        let (result, requests) = exchange(&[FOLDER_APIS, LOGIN, state, OK], |dsm, login| {
            if state == MOUNTED {
                dsm.mount_folder(login, FOLDER, "unused")
            } else {
                dsm.unmount_folder(login, FOLDER, || Ok(()))
            }
        });
        assert_eq!(result.is_ok(), state == MOUNTED || state == LOCKED);
        assert_eq!(fields(&requests[3].1)["method"], "logout");
    }
}

#[test]
fn folder_failure_does_not_leak_secrets_or_repeat_the_change() {
    for reply in [
        "",
        "redirect",
        r#"{"success":false,"error":{"code":117,"message":"secret-key"}}"#,
    ] {
        let (result, requests) =
            exchange(&[FOLDER_APIS, LOGIN, LOCKED, reply, OK], |dsm, login| {
                dsm.mount_folder(login, FOLDER, "secret-key")
            });
        assert!(!format!("{:#}", result.unwrap_err()).contains("secret-key"));
        assert_eq!(fields(&requests[4].1)["method"], "logout");
    }
    let (result, _) = exchange(
        &[FOLDER_APIS, LOGIN, MOUNTED, OK, OK, MOUNTED, OK],
        |dsm, login| dsm.unmount_folder(login, FOLDER, || Ok(())),
    );
    assert!(result.unwrap_err().to_string().contains("has not changed"));
}
