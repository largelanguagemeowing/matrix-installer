//! Minimal Matrix client that acts as any imported user through the application service token.

use anyhow::{Result, bail};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::sleep;

pub struct Matrix {
    pub http: Client,
    pub base: String,
    pub token: String,
    pub server_name: String,
    /// The application service's own user, which creates and administers every room.
    pub bot: String,
}

/// A 4xx answer: retrying can't help, the caller decides whether it matters.
#[derive(Debug)]
pub struct Refused(pub StatusCode, pub String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Matrix {}: {}", self.0, self.1)
    }
}
impl std::error::Error for Refused {}

pub fn enc(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

impl Matrix {
    /// Call the client-server API as `user`, retrying while the homeserver is unavailable.
    pub async fn call(&self, method: Method, user: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let url = format!("{}/_matrix/client/v3{path}{sep}user_id={}", self.base, enc(user));
        let mut attempt = 0;
        loop {
            let mut req = self.http.request(method.clone(), &url).bearer_auth(&self.token);
            if let Some(body) = body {
                req = req.json(body);
            }
            match req.send().await {
                Ok(r) if r.status().is_success() => return Ok(r.json().await?),
                Ok(r) if r.status().is_client_error() && r.status() != StatusCode::TOO_MANY_REQUESTS => {
                    bail!(Refused(r.status(), r.text().await?));
                }
                failed => {
                    attempt += 1;
                    if attempt > 8 {
                        failed?.error_for_status()?;
                        bail!("Matrix server unavailable");
                    }
                    sleep(Duration::from_secs(1 << attempt.min(5))).await;
                }
            }
        }
    }

    /// False when the username is taken.
    pub async fn register(&self, localpart: &str, password: &str) -> Result<bool> {
        let body = json!({"type": "m.login.application_service", "username": localpart, "password": password, "inhibit_login": true});
        match self.call(Method::POST, &self.bot, "/register", Some(&body)).await {
            Err(e) if e.to_string().contains("M_USER_IN_USE") => Ok(false),
            other => other.map(|_| true),
        }
    }

    /// An access token. `client_ip` is what the homeserver's login limits go by.
    pub async fn login(&self, user: &str, password: &str, client_ip: &str) -> Result<String> {
        let login: Value = self.http.post(format!("{}/_matrix/client/v3/login", self.base))
            .header("X-Forwarded-For", client_ip).json(&Self::proof(user, password))
            .send().await?.error_for_status()?.json().await?;
        Ok(login["access_token"].as_str().unwrap_or_default().to_owned())
    }

    fn proof(user: &str, password: &str) -> Value {
        json!({"type": "m.login.password", "identifier": {"type": "m.id.user", "user": user}, "password": password})
    }

    /// Replace the placeholder password with the owner's, and sign out everything that used the old one.
    pub async fn change_password(&self, user: &str, old: &str, new: &str, client_ip: &str) -> Result<()> {
        let token = self.login(user, old, client_ip).await?;
        let post = |path: &str, body: Value| self.http.post(format!("{}/_matrix/client/v3{path}", self.base))
            .header("X-Forwarded-For", client_ip).bearer_auth(&token).json(&body).send();
        let body = json!({"new_password": new, "auth": Self::proof(user, old), "logout_devices": true});
        let changed = post("/account/password", body).await?;
        if !changed.status().is_success() {
            bail!(Refused(changed.status(), changed.text().await?));
        }
        post("/logout", json!({})).await?;
        Ok(())
    }

    pub async fn create_room(&self, body: Value) -> Result<String> {
        let room = self.call(Method::POST, &self.bot, "/createRoom", Some(&body)).await?;
        Ok(room["room_id"].as_str().unwrap_or_default().to_owned())
    }

    pub async fn set_state(&self, room: &str, kind: &str, key: &str, body: &Value) -> Result<()> {
        let path = format!("/rooms/{}/state/{kind}/{}", enc(room), enc(key));
        self.call(Method::PUT, &self.bot, &path, Some(body)).await.map(drop)
    }

    pub async fn state(&self, room: &str) -> Result<Vec<Value>> {
        let state = self.call(Method::GET, &self.bot, &format!("/rooms/{}/state", enc(room)), None).await?;
        Ok(state.as_array().cloned().unwrap_or_default())
    }

    /// Bring one of our users into a room: the bot invites, the user accepts.
    pub async fn join(&self, room: &str, user: &str) -> Result<()> {
        let invited = self.invite(room, user).await;
        let joined = self.call(Method::POST, user, &format!("/rooms/{}/join", enc(room)), Some(&json!({}))).await;
        joined.map(drop).map_err(|e| match invited {
            Err(i) => e.context(i),
            Ok(()) => e,
        })
    }

    pub async fn invite(&self, room: &str, user: &str) -> Result<()> {
        let path = format!("/rooms/{}/invite", enc(room));
        self.call(Method::POST, &self.bot, &path, Some(&json!({"user_id": user}))).await.map(drop)
    }

    pub async fn kick(&self, room: &str, user: &str) -> Result<()> {
        let path = format!("/rooms/{}/kick", enc(room));
        self.call(Method::POST, &self.bot, &path, Some(&json!({"user_id": user}))).await.map(drop)
    }

    /// Send a message as `user`, dated `ts`. `txn` makes repeats harmless.
    pub async fn send(&self, room: &str, user: &str, txn: &str, ts: u64, body: &Value) -> Result<String> {
        let path = format!("/rooms/{}/send/m.room.message/{txn}?ts={ts}", enc(room));
        let sent = self.call(Method::PUT, user, &path, Some(body)).await?;
        Ok(sent["event_id"].as_str().unwrap_or_default().to_owned())
    }

    pub async fn upload(&self, name: &str, mime: &str, bytes: Vec<u8>) -> Result<String> {
        let resp = self.http.post(format!("{}/_matrix/media/v3/upload?filename={}", self.base, enc(name)))
            .bearer_auth(&self.token).header("Content-Type", mime).body(bytes).send().await?;
        if !resp.status().is_success() {
            bail!("upload of {name} failed: {} {}", resp.status(), resp.text().await?);
        }
        Ok(resp.json::<Value>().await?["content_uri"].as_str().unwrap_or_default().to_owned())
    }
}
