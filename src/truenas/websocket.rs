use super::{
    Auth, LockResult, UnlockOptions, UnlockResult, UnlockSecret, build_lock_options_body,
    build_unlock_options_body, parse_lock_response, parse_unlock_response,
};
use anyhow::{Context, Result, bail};
use native_tls::TlsConnector;
use serde_json::{Value, json};
use std::fmt;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Connector, Message, WebSocket, client_tls_with_config};
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;

pub(super) struct WebSocketClient {
    socket: Socket,
    next_request_id: u64,
}

pub(super) fn connect(
    base_url: &Url,
    api_version: &str,
    skip_tls_verify: bool,
) -> Result<WebSocketClient> {
    let url = websocket_url(base_url, api_version)?;
    let host = url.host_str().context("WebSocket URL is missing a host")?;
    let port = url
        .port_or_known_default()
        .context("WebSocket URL has no known port")?;
    let stream = connect_tcp(host, port)?;

    let connector = if skip_tls_verify {
        let mut builder = TlsConnector::builder();
        builder.danger_accept_invalid_certs(true);
        builder.danger_accept_invalid_hostnames(true);
        Some(Connector::NativeTls(
            builder
                .build()
                .context("failed to configure insecure WebSocket TLS")?,
        ))
    } else {
        None
    };

    let (socket, _) = client_tls_with_config(url.as_str(), stream, None, connector)
        .map_err(|error| anyhow::anyhow!("WebSocket handshake failed: {}", error))?;

    Ok(WebSocketClient {
        socket,
        next_request_id: 1,
    })
}

pub(super) fn unlock_dataset(
    client: &mut WebSocketClient,
    auth: Auth<'_>,
    dataset: &str,
    secret: UnlockSecret<'_>,
    options: UnlockOptions,
) -> Result<UnlockResult> {
    client.authenticate(auth)?;

    let options = build_unlock_options_body(dataset, secret, options);
    let result = client.call("pool.dataset.unlock", json!([dataset, options]))?;
    parse_unlock_response(&result.to_string())
}

pub(super) fn lock_dataset(
    client: &mut WebSocketClient,
    auth: Auth<'_>,
    dataset: &str,
    force_umount: bool,
) -> Result<LockResult> {
    client.authenticate(auth)?;

    let options = build_lock_options_body(force_umount);
    let result = client.call("pool.dataset.lock", json!([dataset, options]))?;
    parse_lock_response(&result.to_string())
}

impl WebSocketClient {
    fn authenticate(&mut self, auth: Auth<'_>) -> Result<()> {
        match auth {
            Auth::Basic { username, password } => self.authenticate_password(username, password),
            // auth.login_with_api_key is available on the versioned WebSocket API through
            // TrueNAS 26. It keeps API-key configuration compatible with 25.04/25.10;
            // later TrueNAS versions will require a SCRAM-capable API-key flow.
            Auth::ApiKey { key } => self.authenticate_api_key(key),
        }
    }

    fn authenticate_password(&mut self, username: &str, password: &str) -> Result<()> {
        let params = json!([{
            "mechanism": "PASSWORD_PLAIN",
            "username": username,
            "password": password,
            "login_options": {
                "user_info": false,
                "reconnect_token": false,
            },
        }]);

        match self.call("auth.login_ex", params) {
            Ok(result) => {
                if result.get("response_type").and_then(Value::as_str) == Some("SUCCESS") {
                    Ok(())
                } else {
                    bail!("TrueNAS WebSocket authentication failed")
                }
            }
            Err(error) if error.is_method_not_found() => {
                let result = self.call("auth.login", json!([username, password, null]))?;
                if result.as_bool() == Some(true) {
                    Ok(())
                } else {
                    bail!("TrueNAS WebSocket authentication failed")
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    fn authenticate_api_key(&mut self, key: &str) -> Result<()> {
        let result = self.call("auth.login_with_api_key", json!([key]))?;
        if result.as_bool() == Some(true) {
            Ok(())
        } else {
            bail!("TrueNAS WebSocket API-key authentication failed")
        }
    }

    fn call(&mut self, method: &str, params: Value) -> std::result::Result<Value, RpcError> {
        let request_id = self.next_request_id;
        self.next_request_id = self
            .next_request_id
            .checked_add(1)
            .ok_or_else(|| RpcError::Protocol("request id overflow".to_string()))?;

        let request = json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        });
        self.socket
            .send(Message::text(request.to_string()))
            .map_err(|error| RpcError::Transport(error.to_string()))?;

        loop {
            let message = self
                .socket
                .read()
                .map_err(|error| RpcError::Transport(error.to_string()))?;
            match message {
                Message::Text(text) => {
                    if let Some(result) = parse_rpc_response(text.as_str(), request_id)? {
                        return Ok(result);
                    }
                }
                Message::Binary(bytes) => {
                    let text = std::str::from_utf8(&bytes)
                        .map_err(|error| RpcError::Protocol(error.to_string()))?;
                    if let Some(result) = parse_rpc_response(text, request_id)? {
                        return Ok(result);
                    }
                }
                Message::Ping(payload) => self
                    .socket
                    .send(Message::Pong(payload))
                    .map_err(|error| RpcError::Transport(error.to_string()))?,
                Message::Pong(_) => {}
                Message::Close(frame) => {
                    return Err(RpcError::Transport(format!(
                        "connection closed by server: {:?}",
                        frame
                    )));
                }
                Message::Frame(_) => {
                    return Err(RpcError::Protocol(
                        "received an unexpected raw WebSocket frame".to_string(),
                    ));
                }
            }
        }
    }
}

fn websocket_url(base_url: &Url, api_version: &str) -> Result<Url> {
    let api_version = api_version.trim();
    if api_version.is_empty()
        || !api_version.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        bail!(
            "invalid WebSocket API version {:?}; use current or a version such as v26.0",
            api_version
        );
    }

    let mut url = base_url.clone();
    let scheme = match url.scheme() {
        "http" | "ws" => "ws",
        "https" | "wss" => "wss",
        scheme => bail!("unsupported NAS host URL scheme: {}", scheme),
    };
    url.set_scheme(scheme)
        .map_err(|_| anyhow::anyhow!("failed to convert NAS URL to WebSocket"))?;
    url.set_path(&format!("/api/{}", api_version));
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let addresses: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve WebSocket host {}", host))?
        .collect();
    if addresses.is_empty() {
        bail!("WebSocket host {} resolved to no addresses", host);
    }

    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream
                    .set_nodelay(true)
                    .context("failed to configure WebSocket TCP connection")?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }

    let error = last_error.context("failed to connect to WebSocket host")?;
    Err(anyhow::Error::new(error))
        .with_context(|| format!("failed to connect to WebSocket host {}:{}", host, port))
}

fn parse_rpc_response(text: &str, request_id: u64) -> std::result::Result<Option<Value>, RpcError> {
    let response: Value = serde_json::from_str(text)
        .map_err(|error| RpcError::Protocol(format!("invalid JSON-RPC response: {}", error)))?;
    if response.get("id").and_then(Value::as_u64) != Some(request_id) {
        // JSON-RPC notifications (for example job events) have no id. There is only
        // one outstanding request, so unrelated responses can be ignored as well.
        return Ok(None);
    }

    if let Some(error) = response.get("error") {
        return Err(RpcError::Remote {
            code: error.get("code").and_then(Value::as_i64),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown remote error")
                .to_string(),
            details: error.get("data").map(Value::to_string),
        });
    }

    response
        .get("result")
        .cloned()
        .map(Some)
        .ok_or_else(|| RpcError::Protocol("JSON-RPC response is missing result".to_string()))
}

#[derive(Debug)]
enum RpcError {
    Transport(String),
    Protocol(String),
    Remote {
        code: Option<i64>,
        message: String,
        details: Option<String>,
    },
}

impl RpcError {
    fn is_method_not_found(&self) -> bool {
        match self {
            Self::Remote {
                code,
                message,
                details,
            } => {
                *code == Some(-32601)
                    || contains_method_not_found(message)
                    || details.as_deref().is_some_and(contains_method_not_found)
            }
            _ => false,
        }
    }
}

fn contains_method_not_found(value: &str) -> bool {
    value.to_ascii_lowercase().contains("method not found")
}

impl fmt::Display for RpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(message) => write!(formatter, "WebSocket transport error: {}", message),
            Self::Protocol(message) => write!(formatter, "WebSocket protocol error: {}", message),
            Self::Remote { code, message, .. } => {
                if let Some(code) = code {
                    write!(formatter, "TrueNAS JSON-RPC error {}: {}", code, message)
                } else {
                    write!(formatter, "TrueNAS JSON-RPC error: {}", message)
                }
            }
        }
    }
}

impl std::error::Error for RpcError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};
    use tungstenite::accept;

    fn start_websocket_server<F>(handler: F) -> (Url, JoinHandle<()>)
    where
        F: FnOnce(WebSocket<TcpStream>) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handler(accept(stream).unwrap());
        });
        (Url::parse(&format!("http://{}/", address)).unwrap(), server)
    }

    fn receive_json(socket: &mut WebSocket<TcpStream>) -> Value {
        let message = socket.read().unwrap();
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    fn send_result(socket: &mut WebSocket<TcpStream>, id: &Value, result: Value) {
        socket
            .send(Message::text(
                json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string(),
            ))
            .unwrap();
    }

    #[test]
    fn websocket_endpoint_uses_current_or_explicit_api_version() {
        let base_url = Url::parse("https://truenas.example:8443/").unwrap();

        assert_eq!(
            websocket_url(&base_url, "current").unwrap().as_str(),
            "wss://truenas.example:8443/api/current"
        );
        assert_eq!(
            websocket_url(&base_url, "v26.0").unwrap().as_str(),
            "wss://truenas.example:8443/api/v26.0"
        );
    }

    #[test]
    fn websocket_endpoint_rejects_path_injection() {
        let base_url = Url::parse("http://truenas.example/").unwrap();
        assert!(websocket_url(&base_url, "../../api/v26.0").is_err());
    }

    #[test]
    fn auto_transport_authenticates_and_unlocks_over_websocket() {
        let (base_url, server) = start_websocket_server(|mut socket| {
            let login = receive_json(&mut socket);
            assert_eq!(login["method"], "auth.login_ex");
            assert_eq!(login["params"][0]["mechanism"], "PASSWORD_PLAIN");
            assert_eq!(login["params"][0]["username"], "naslock");
            send_result(
                &mut socket,
                &login["id"],
                json!({ "response_type": "SUCCESS" }),
            );

            let unlock = receive_json(&mut socket);
            assert_eq!(unlock["method"], "pool.dataset.unlock");
            assert_eq!(unlock["params"][0], "tank/secure");
            assert_eq!(unlock["params"][1]["datasets"][0]["passphrase"], "secret");
            send_result(
                &mut socket,
                &unlock["id"],
                json!({ "unlocked": ["tank/secure"], "failed": {} }),
            );
        });

        let rest_client = super::super::build_client(false).unwrap();
        let result = super::super::unlock_dataset(
            &rest_client,
            &base_url,
            Auth::Basic {
                username: "naslock",
                password: "password",
            },
            "tank/secure",
            UnlockSecret::Passphrase("secret"),
            UnlockOptions {
                recursive: true,
                force: false,
                toggle_attachments: true,
            },
            super::super::TransportConfig {
                protocol: super::super::TransportProtocol::Auto,
                rest_schema: super::super::RestSchema::Auto,
                websocket_api_version: "current",
                skip_tls_verify: false,
            },
        )
        .unwrap();

        assert_eq!(result.unlocked, ["tank/secure"]);
        assert!(!result.wait_for_job);
        server.join().unwrap();
    }

    #[test]
    fn websocket_password_auth_falls_back_for_transitional_servers() {
        let (base_url, server) = start_websocket_server(|mut socket| {
            let login_ex = receive_json(&mut socket);
            assert_eq!(login_ex["method"], "auth.login_ex");
            socket
                .send(Message::text(
                    json!({
                        "jsonrpc": "2.0",
                        "id": login_ex["id"],
                        "error": { "code": -32601, "message": "Method not found" },
                    })
                    .to_string(),
                ))
                .unwrap();

            let legacy_login = receive_json(&mut socket);
            assert_eq!(legacy_login["method"], "auth.login");
            send_result(&mut socket, &legacy_login["id"], json!(true));

            let lock = receive_json(&mut socket);
            assert_eq!(lock["method"], "pool.dataset.lock");
            assert_eq!(
                lock["params"],
                json!(["tank/secure", { "force_umount": false }])
            );
            send_result(&mut socket, &lock["id"], json!(true));
        });

        let rest_client = super::super::build_client(false).unwrap();
        let result = super::super::lock_dataset(
            &rest_client,
            &base_url,
            Auth::Basic {
                username: "naslock",
                password: "password",
            },
            "tank/secure",
            false,
            super::super::TransportConfig {
                protocol: super::super::TransportProtocol::Websocket,
                rest_schema: super::super::RestSchema::Auto,
                websocket_api_version: "current",
                skip_tls_verify: false,
            },
        )
        .unwrap();

        assert!(result.locked);
        assert!(!result.wait_for_job);
        server.join().unwrap();
    }

    #[test]
    fn websocket_api_key_authentication_is_supported() {
        let (base_url, server) = start_websocket_server(|mut socket| {
            let login = receive_json(&mut socket);
            assert_eq!(login["method"], "auth.login_with_api_key");
            assert_eq!(login["params"], json!(["api-key"]));
            send_result(&mut socket, &login["id"], json!(true));

            let lock = receive_json(&mut socket);
            assert_eq!(lock["method"], "pool.dataset.lock");
            send_result(&mut socket, &lock["id"], json!(true));
        });

        let rest_client = super::super::build_client(false).unwrap();
        let result = super::super::lock_dataset(
            &rest_client,
            &base_url,
            Auth::ApiKey { key: "api-key" },
            "tank/secure",
            false,
            super::super::TransportConfig {
                protocol: super::super::TransportProtocol::Websocket,
                rest_schema: super::super::RestSchema::Auto,
                websocket_api_version: "current",
                skip_tls_verify: false,
            },
        )
        .unwrap();

        assert!(result.locked);
        server.join().unwrap();
    }
}
