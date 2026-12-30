//! The admin's dashboard for this chat server.
//!
//! One process: the page where people create their account (join.rs), the Discord import (import.rs), the role
//! translation (roles.rs), and here the dashboard and the endpoint where the homeserver reports events.
//! Updates are done by the host (installer/update.py); the dashboard only asks for them.

mod discord;
mod import;
mod join;
mod matrix;
mod roles;
mod store;
mod text;

use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Localpart of the application service's user; must match its registration.
pub const BOT: &str = "dashboard-bot";

#[derive(Default, Clone)]
pub struct Channel {
    name: String,
    state: String,
    messages: u64,
    percent: u64,
    reached: String,
}

#[derive(Default)]
pub struct Status {
    step: String,
    error: String,
    emojis: usize,
    copied: u64,
    left_out: u64,
    channels: Vec<Channel>,
    warnings: Vec<String>,
}

pub struct App {
    store: store::Store,
    discord: discord::Discord,
    mx: matrix::Matrix,
    /// 0 when no Discord server is being brought over
    guild: u64,
    /// The homeserver admin, who gets full rights in every room.
    admin: String,
    cdn: String,
    media: String,
    max_upload: u64,
    password: String,
    hs_token: String,
    status: Mutex<Status>,
    /// Discord OAuth application, only used on the join page
    client_id: String,
    client_secret: String,
    authorize_url: String,
    join_url: String,
    /// Folder shared with the host
    control: String,
    offsite: bool,
    chat_url: String,
    tickets: Mutex<join::Tickets>,
    /// Held while an account is created or handed over, so two requests can't do it at once.
    joining: tokio::sync::Mutex<()>,
    wake: Notify,
    roles_changed: Mutex<bool>,
}

impl App {
    fn status(&self, change: impl FnOnce(&mut Status)) {
        change(&mut self.status.lock().unwrap());
    }

    fn step(&self, step: &str) {
        println!("{step}");
        self.status(|s| s.step = step.to_owned());
    }

    fn warn(&self, warning: String) {
        eprintln!("warning: {warning}");
        self.status(|s| {
            s.warnings.push(warning);
            if s.warnings.len() > 200 {
                s.warnings.remove(0);
            }
        });
    }

    /// waiting (for the button) | running | paused | done
    fn phase(&self) -> String {
        self.store.get("phase").ok().flatten().unwrap_or_else(|| "waiting".into())
    }

    fn paused(&self) -> bool {
        self.phase() != "running"
    }

    /// Whether proving a Discord membership still gets people an account.
    fn discord_open(&self) -> bool {
        self.guild != 0 && self.store.get("discord_closed").is_ok_and(|v| v.is_none())
    }

    fn sync_soon(&self) {
        *self.roles_changed.lock().unwrap() = true;
        self.wake.notify_one();
    }

    /// The only place that changes rooms, so an import and a role change never overlap.
    async fn work(self: Arc<Self>) {
        let (mut registered, mut prepared) = (false, false);
        if self.phase() == "done" {
            self.step("Done");
        }
        loop {
            let result = if !registered {
                let password = import::random_hex();
                let done = async { self.mx.register(BOT, &password?).await }.await;
                registered = done.is_ok();
                done.map(drop).context("the homeserver doesn't answer")
            } else if self.phase() == "running" {
                self.import().await
            } else if !prepared && self.phase() == "waiting" && self.discord_open() {
                let done = self.prepare().await;
                prepared = done.is_ok();
                if prepared {
                    self.step("Ready. Members can create their accounts now.");
                }
                done
            } else if std::mem::take(&mut *self.roles_changed.lock().unwrap()) {
                self.sync_roles().await
            } else {
                Ok(())
            };
            if self.phase() == "paused" {
                self.step("Paused");
            }
            let failed = result.is_err();
            let error = result.err().map(|e| format!("{e:#}")).unwrap_or_default();
            if failed {
                eprintln!("error: {error}");
            }
            self.status(|s| s.error = error);
            let to_prepare = !prepared && self.phase() == "waiting" && self.discord_open();
            if !failed && (to_prepare || self.phase() == "running" || *self.roles_changed.lock().unwrap()) {
                continue;
            }
            let _ = tokio::time::timeout(Duration::from_secs(30), self.wake.notified()).await;
        }
    }
}

type Shared = State<Arc<App>>;

/// Constant-time comparison, so response times don't leak a secret.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The dashboard uses HTTP Basic auth. Changes also need a header that other websites can't make a browser send.
async fn admin_only(State(app): Shared, req: Request, next: Next) -> Response {
    let sent = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !same(sent, &format!("Basic {}", base64(&format!("admin:{}", app.password)))) {
        return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Basic realm=\"Chat server\"")]).into_response();
    }
    if req.method() != "GET" && !req.headers().contains_key("x-dashboard") {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

fn base64(s: &str) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    s.as_bytes().chunks(3).map(|c| {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        (0..4).map(|i| if i > c.len() { '=' } else { ABC[(n >> (18 - 6 * i) & 63) as usize] as char }).collect::<String>()
    }).collect()
}

struct Failure(anyhow::Error);
impl<E: Into<anyhow::Error>> From<E> for Failure {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        eprintln!("error: {:#}", self.0); // may name internal addresses, so it stays in the log
        (StatusCode::BAD_GATEWAY, "Something went wrong. Please try again in a moment.").into_response()
    }
}

async fn status(State(app): Shared) -> Json<Value> {
    let joined: Vec<String> = app.store.keys("joined:").unwrap_or_default().iter()
        .filter_map(|id| app.store.get(&format!("name:{id}")).ok()?).collect();
    let (phase, mode) = (app.phase(), app.store.get("mode").ok().flatten());
    let members = app.store.keys("member:").unwrap_or_default().len();
    let update: Value = std::fs::read_to_string(format!("{}/status.json", app.control)).ok()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}));
    let (invites, server) = (join::list_invites(&app), app.server());
    let s = app.status.lock().unwrap();
    let channels: Vec<_> = s.channels.iter().map(|c| json!({
        "name": c.name, "state": c.state, "messages": c.messages, "percent": c.percent, "reached": c.reached,
    })).collect();
    Json(json!({
        "phase": phase, "mode": mode, "server": server, "step": s.step, "error": s.error, "members": members,
        "discord": app.guild != 0, "discord_open": app.discord_open(), "join_url": app.join_url, "invites": invites,
        "update": update, "offsite": app.offsite,
        "joined": joined, "emojis": s.emojis, "copied": s.copied, "left_out": s.left_out,
        "channels": channels, "warnings": s.warnings,
    }))
}

/// The button. `mode` says what to do with people who haven't joined:
/// "ghosts" copies their messages under the accounts they get when they join later, "skip" leaves those messages out,
/// and "none" copies no history at all.
async fn bridge(State(app): Shared, Json(body): Json<Value>) -> Result<StatusCode, Failure> {
    if app.guild == 0 {
        return Ok(StatusCode::BAD_REQUEST);
    }
    if let Some(mode) = body["mode"].as_str() {
        if !["ghosts", "skip", "none"].contains(&mode) {
            return Ok(StatusCode::BAD_REQUEST);
        }
        app.store.set("mode", mode)?;
    }
    app.store.set("phase", "running")?;
    app.wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

async fn pause(State(app): Shared) -> Result<StatusCode, Failure> {
    if app.phase() == "running" {
        app.store.set("phase", "paused")?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Ask the host for something. It decides itself which release that is; see installer/update.py.
async fn update(State(app): Shared, Json(body): Json<Value>) -> Result<StatusCode, Failure> {
    let Some(word) = body["do"].as_str().filter(|w| ["check", "update"].contains(w)) else {
        return Ok(StatusCode::BAD_REQUEST);
    };
    std::fs::write(format!("{}/request.new", app.control), word)?;
    std::fs::rename(format!("{}/request.new", app.control), format!("{}/request", app.control))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Open or close the join page for people from Discord. Invite links work either way.
async fn discord_join(State(app): Shared, Json(body): Json<Value>) -> Result<StatusCode, Failure> {
    match body["open"].as_bool() {
        Some(true) => app.store.remove("discord_closed")?,
        Some(false) => app.store.set("discord_closed", "1")?,
        None => return Ok(StatusCode::BAD_REQUEST),
    }
    app.wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

async fn list_roles(State(app): Shared) -> Result<Json<Value>, Failure> {
    let Some(space) = app.store.get("space")? else { return Ok(Json(json!({"roles": [], "members": []}))) };
    let r = roles::Roles::from_state(&app.mx.state(&space).await?);
    let roles: Vec<_> = r.roles.iter().filter(|(id, _)| **id != app.guild)
        .map(|(id, v)| json!({"id": id.to_string(), "name": v["name"], "position": v["position"]})).collect();
    let members: Vec<_> = r.members.iter().map(|(user, held)| {
        let name = app.store.get(&format!("name:{}", r.discord_ids.get(user).copied().unwrap_or(0)));
        json!({"user": user, "name": name.ok().flatten(), "roles": held.iter().map(u64::to_string).collect::<Vec<_>>()})
    }).collect();
    Ok(Json(json!({"roles": roles, "members": members})))
}

/// Give a user exactly these roles. The homeserver reports the change back and `transactions` applies it.
async fn set_roles(State(app): Shared, Json(body): Json<Value>) -> Result<StatusCode, Failure> {
    let space = app.store.get("space")?.context("there are no roles yet")?;
    let (Some(user), true) = (body["user"].as_str().filter(|u| u.starts_with('@')), body["roles"].is_array()) else {
        return Ok(StatusCode::BAD_REQUEST);
    };
    let known = roles::Roles::from_state(&app.mx.state(&space).await?).discord_ids.get(user).copied().unwrap_or(0);
    let member = json!({"roles": body["roles"], "discord_id": known.to_string()});
    app.mx.set_state(&space, roles::MEMBER, roles::member_key(user), &member).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Events pushed by the homeserver. Only role changes matter to us.
async fn transactions(State(app): Shared, Path(_): Path<String>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let sent = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !same(sent, &format!("Bearer {}", app.hs_token)) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let kinds = [roles::SERVER, roles::ROLE, roles::MEMBER, roles::OVERWRITES];
    let ours = |e: &Value| e["state_key"].is_string() && kinds.iter().any(|k| e["type"] == *k);
    // The importer applies its own changes, so ignore the echo of what it writes.
    if app.phase() != "running" && body["events"].as_array().is_some_and(|events| events.iter().any(ours)) {
        app.sync_soon();
    }
    Json(json!({})).into_response()
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} is not set"))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

#[tokio::main]
async fn main() -> Result<()> {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(300)).build()?;
    let server_name = env("SERVER_NAME")?;
    let app = Arc::new(App {
        store: store::Store::open(&env_or("DATABASE", "/data/dashboard.db"))?,
        discord: discord::Discord::new(http.clone(), env_or("DISCORD_API", "https://discord.com/api/v10"), env_or("DISCORD_TOKEN", "")),
        mx: matrix::Matrix { http, base: env("HOMESERVER")?, token: env("AS_TOKEN")?, bot: format!("@{BOT}:{server_name}"), server_name },
        guild: match env_or("DISCORD_SERVER", "").as_str() {
            "" => 0,
            id => id.parse().context("DISCORD_SERVER must be the server's numeric ID")?,
        },
        admin: env("ADMIN")?,
        cdn: env_or("DISCORD_CDN", "https://cdn.discordapp.com"),
        media: env_or("DISCORD_MEDIA", "https://media.discordapp.net"),
        max_upload: env_or("MAX_UPLOAD", "104857600").parse()?,
        password: env("DASHBOARD_PASSWORD")?,
        hs_token: env("HS_TOKEN")?,
        status: Mutex::default(),
        client_id: env_or("DISCORD_CLIENT_ID", ""),
        client_secret: env_or("DISCORD_CLIENT_SECRET", ""),
        authorize_url: env_or("DISCORD_AUTHORIZE", "https://discord.com/oauth2/authorize"),
        join_url: env("JOIN_URL")?,
        control: env_or("CONTROL", "/control"),
        offsite: !env_or("OFFSITE", "").is_empty(),
        chat_url: env("CHAT_URL")?,
        tickets: Mutex::default(),
        joining: tokio::sync::Mutex::default(),
        wake: Notify::new(),
        roles_changed: Mutex::new(true), // catch up on changes made while we were not running
    });
    let dashboard = Router::new()
        .route("/admin/", get(|| async { Html(include_str!("dashboard.html")) }))
        .route("/admin/status", get(status))
        .route("/admin/bridge", post(bridge))
        .route("/admin/pause", post(pause))
        .route("/admin/update", post(update))
        .route("/admin/discord-join", post(discord_join))
        .route("/admin/invites", post(join::create_invite))
        .route("/admin/invites/revoke", post(join::revoke_invite))
        .route("/admin/roles", get(list_roles).post(set_roles))
        .layer(middleware::from_fn_with_state(app.clone(), admin_only));
    let router = Router::new()
        .route("/_matrix/app/v1/transactions/{txn}", put(transactions))
        .route("/health", get(|| async { "ok" }))
        .route("/join/", get(join::start).post(join::finish))
        .route("/join/discord", get(join::to_discord))
        .route("/join/callback", get(join::callback))
        .merge(dashboard)
        .layer(DefaultBodyLimit::max(64 << 20))
        .with_state(app.clone());
    let listener = tokio::net::TcpListener::bind(env_or("BIND", "0.0.0.0:8080")).await?;
    tokio::spawn(app.work());
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, router).with_graceful_shutdown(async move {
        term.recv().await;
    }).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_matches_rfc_4648() {
        for (plain, coded) in [("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(super::base64(plain), coded);
        }
    }
}
