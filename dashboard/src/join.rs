//! How people get their account. Either way they end up with an ordinary username and password:
//! - from Discord: they prove once who they are and get the account that holds their old messages;
//! - with an invite link from the admin: they pick a free username.

use crate::import::random_hex;
use crate::roles::{self, Roles};
use crate::text::escape;
use crate::{App, Failure, Shared};
use anyhow::{Context, Result, bail};
use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::Json;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TICKET_LIFETIME: Duration = Duration::from_secs(15 * 60);
const MIN_PASSWORD: usize = 12;

/// Discord user IDs that were just proven, by one-time ticket.
#[derive(Default)]
pub struct Tickets(HashMap<String, (u64, Instant)>);

impl Tickets {
    fn issue(&mut self, user: u64) -> Result<String> {
        self.0.retain(|_, (_, made)| made.elapsed() < TICKET_LIFETIME);
        let ticket = random_hex()?;
        self.0.insert(ticket.clone(), (user, Instant::now()));
        Ok(ticket)
    }

    fn user(&self, ticket: &str) -> Option<u64> {
        self.0.get(ticket).filter(|(_, made)| made.elapsed() < TICKET_LIFETIME).map(|(user, _)| *user)
    }
}

fn page(app: &App, body: &str) -> Response {
    let server = app.server();
    let html = include_str!("join.html").replace("{server}", &escape(&server)).replace("{body}", body);
    ([(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer"),
      (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")], Html(html)).into_response()
}

pub async fn start(State(app): Shared, Query(q): Query<HashMap<String, String>>) -> Response {
    if let Some(code) = q.get("invite") {
        return match app.invite(code) {
            Some(_) => page(&app, &invite_form(&app, code, "", "")),
            None => page(&app, NO_INVITE),
        };
    }
    if !app.discord_open() {
        return page(&app, CLOSED);
    }
    page(&app, "<p>To keep your name, roles and old messages, show once that you are a member on Discord. \
        Then you choose a password, and from there on Discord is no longer involved.</p>\
        <p><a class=\"button\" href=\"discord\">Continue with Discord</a></p>")
}

const CLOSED: &str = "<p>You need an invite link to join. Ask the admin of this server for one.</p>";
const NO_INVITE: &str = "<p>This invite link has expired or was already used. Ask for a new one.</p>";

pub async fn to_discord(State(app): Shared) -> Result<Response, Failure> {
    if !app.discord_open() {
        return Ok(page(&app, CLOSED));
    }
    let state = random_hex()?;
    let mut url = reqwest::Url::parse(&app.authorize_url)?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", app.client_id.as_str()), ("response_type", "code"), ("scope", "identify"),
        ("redirect_uri", &app.redirect()), ("state", &state)]);
    // The browser must bring this back, so nobody can be walked into someone else's Discord sign-in.
    let cookie = format!("join={state}; Path=/join; Max-Age=900; HttpOnly; Secure; SameSite=Lax");
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response())
}

pub async fn callback(State(app): Shared, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Result<Response, Failure> {
    if !app.discord_open() {
        return Ok(page(&app, CLOSED));
    }
    let cookies = headers.get(header::COOKIE).and_then(|c| c.to_str().ok()).unwrap_or_default();
    let expected = cookies.split("; ").find_map(|c| c.strip_prefix("join=")).unwrap_or_default();
    let (Some(code), Some(state)) = (q.get("code"), q.get("state")) else {
        return Ok(page(&app, "<p>Discord didn't confirm it. <a href=\"./\">Try again</a></p>"));
    };
    if expected.is_empty() || !crate::same(state, expected) {
        return Ok(page(&app, "<p>That took too long. <a href=\"./\">Try again</a></p>"));
    }
    let user = app.discord_user(code).await?;
    let Some(mxid) = app.member_account(user).await? else {
        return Ok(page(&app, "<p>That Discord account isn't a member of this server. If you have several, \
            switch accounts on Discord and <a href=\"./\">try again</a>.</p>"));
    };
    if app.store.get(&format!("joined:{user}"))?.is_some() {
        return Ok(page(&app, &already(&app, &mxid)));
    }
    let ticket = app.tickets.lock().unwrap().issue(user)?;
    Ok(page(&app, &form(&mxid, &ticket, "")))
}

pub async fn finish(State(app): Shared, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Result<Response, Failure> {
    let field = |name: &str| f.get(name).map(String::as_str).unwrap_or_default();
    if f.contains_key("invite") {
        return finish_invite(&app, field("invite"), field("username"), field("password"), field("again")).await;
    }
    let Some(user) = app.tickets.lock().unwrap().user(field("ticket")).filter(|_| app.discord_open()) else {
        return Ok(page(&app, "<p>That took too long. <a href=\"./\">Try again</a></p>"));
    };
    let mxid = app.store.get(&format!("user:{user}"))?.context("unknown user")?;
    let password = field("password");
    if let Some(problem) = password_problem(password, field("again")) {
        return Ok(page(&app, &form(&mxid, field("ticket"), problem)));
    }
    // Caddy appends the real address as the last one.
    let ip = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).unwrap_or("127.0.0.1").trim();
    let _one_at_a_time = app.joining.lock().await;
    if app.store.get(&format!("joined:{user}"))?.is_none() {
        let placeholder = app.store.get(&format!("password:{user}"))?.context("no placeholder password")?;
        let (_, old) = placeholder.split_once(' ').context("bad placeholder password")?;
        app.mx.change_password(&mxid, old, password, ip).await?;
        app.store.set(&format!("joined:{user}"), "1")?;
        app.store.remove(&format!("password:{user}"))?;
    }
    app.tickets.lock().unwrap().0.remove(field("ticket"));
    Ok(page(&app, &ready(&app, &mxid)))
}

fn password_problem(password: &str, again: &str) -> Option<&'static str> {
    match () {
        _ if password.chars().count() < MIN_PASSWORD => Some("Please use a password of at least 12 characters."),
        _ if password != again => Some("The two passwords are different."),
        _ => None,
    }
}

fn ready(app: &App, mxid: &str) -> String {
    format!("<p>Your account is ready.</p><p>Username: <strong>{}</strong></p>\
        <p><a class=\"button\" href=\"{}\">Open the chat and log in</a></p>", escape(mxid), escape(&app.chat_url))
}

/// The two password fields and the button.
fn password_fields() -> String {
    format!("<label>Choose a password<input type=\"password\" name=\"password\" minlength=\"{MIN_PASSWORD}\" autocomplete=\"new-password\" required></label>\
        <label>Repeat it<input type=\"password\" name=\"again\" autocomplete=\"new-password\" required></label>\
        <button class=\"button\">Create my account</button>")
}

fn form(mxid: &str, ticket: &str, problem: &str) -> String {
    let username = escape(mxid);
    format!("<form method=\"post\" action=\"./\"><p>Your username is <strong>{username}</strong></p>\
        <p class=\"problem\" role=\"alert\">{problem}</p>\
        <input type=\"hidden\" name=\"ticket\" value=\"{}\">\
        <input type=\"hidden\" name=\"username\" autocomplete=\"username\" value=\"{username}\">{}</form>",
        escape(ticket), password_fields())
}

fn invite_form(app: &App, code: &str, username: &str, problem: &str) -> String {
    format!("<form method=\"post\" action=\"./\"><p>You were invited. Pick a username and a password.</p>\
        <p class=\"problem\" role=\"alert\">{problem}</p>\
        <input type=\"hidden\" name=\"invite\" value=\"{}\">\
        <label>Username<input name=\"username\" value=\"{}\" maxlength=\"32\" autocomplete=\"username\" autocapitalize=\"none\" \
        spellcheck=\"false\" required autofocus><small>Others will see @name:{}. It can't be changed later.</small></label>{}</form>",
        escape(code), escape(username), escape(&app.mx.server_name), password_fields())
}

fn already(app: &App, mxid: &str) -> String {
    format!("<p>You already have an account: <strong>{}</strong></p><p>Log in with your password. If you forgot it, ask the \
        server's admin to reset it.</p><p><a class=\"button\" href=\"{}\">Open the chat</a></p>", escape(mxid), escape(&app.chat_url))
}

// ---- invite links

/// Stored as {"note", "left" (uses, null = no limit), "expires" (Unix time, null = never), "used"}.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn usable(invite: &Value) -> bool {
    invite["left"].as_u64() != Some(0) && invite["expires"].as_u64().is_none_or(|t| t > now())
}

pub fn list_invites(app: &App) -> Vec<Value> {
    let codes = app.store.keys("invite:").unwrap_or_default();
    codes.iter().filter_map(|code| {
        let mut invite: Value = serde_json::from_str(&app.store.get(&format!("invite:{code}")).ok()??).ok()?;
        invite["usable"] = usable(&invite).into();
        invite["code"] = code.as_str().into();
        Some(invite)
    }).collect()
}

pub async fn create_invite(State(app): Shared, Json(body): Json<Value>) -> Result<Json<Value>, Failure> {
    let code = random_hex()?[..32].to_owned();
    let note: String = body["note"].as_str().unwrap_or_default().chars().take(60).collect();
    let expires = body["days"].as_u64().map(|days| now() + days.min(3650) * 86400);
    let invite = json!({"note": note, "left": body["uses"].as_u64(), "expires": expires, "used": 0});
    app.store.set(&format!("invite:{code}"), &invite.to_string())?;
    Ok(Json(json!({"code": code})))
}

pub async fn revoke_invite(State(app): Shared, Json(body): Json<Value>) -> Result<StatusCode, Failure> {
    app.store.remove(&format!("invite:{}", body["code"].as_str().unwrap_or_default()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lowercase letters, digits and . _ - as Matrix wants it; starting with a letter so it can't pass for an ID.
fn valid_username(name: &str) -> bool {
    (2..=32).contains(&name.len()) && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

async fn finish_invite(app: &App, code: &str, username: &str, password: &str, again: &str) -> Result<Response, Failure> {
    let username = username.trim().trim_start_matches('@').to_lowercase();
    let _one_at_a_time = app.joining.lock().await; // so the last use can't be spent twice
    let Some(mut invite) = app.invite(code) else { return Ok(page(app, NO_INVITE)) };
    let retry = |problem: &str| Ok(page(app, &invite_form(app, code, &username, problem)));
    if !valid_username(&username) {
        return retry("A username is 2 to 32 characters: letters, digits, dots, dashes and underscores, starting with a letter.");
    }
    if let Some(problem) = password_problem(password, again) {
        return retry(problem);
    }
    if !app.mx.register(&username, password).await? {
        return retry("That username is taken.");
    }
    if let Some(left) = invite["left"].as_u64() {
        invite["left"] = (left - 1).into();
    }
    invite["used"] = (invite["used"].as_u64().unwrap_or(0) + 1).into();
    app.store.set(&format!("invite:{code}"), &invite.to_string())?;
    let mxid = format!("@{username}:{}", app.mx.server_name);
    app.store.set(&format!("user:{username}"), &mxid)?; // usernames start with a letter, Discord IDs don't
    if let Some(space) = app.store.get("space")? {
        // A member without roles sees what @everyone sees. sync_roles lets them in.
        app.mx.set_state(&space, roles::MEMBER, roles::member_key(&mxid), &json!({"roles": []})).await?;
        app.sync_soon();
    }
    Ok(page(app, &ready(app, &mxid)))
}

impl App {
    /// The invite behind a link, if it still works.
    fn invite(&self, code: &str) -> Option<Value> {
        let invite = serde_json::from_str(&self.store.get(&format!("invite:{code}")).ok()??).ok()?;
        usable(&invite).then_some(invite)
    }

    pub fn server(&self) -> String {
        self.store.get("server").ok().flatten().unwrap_or_else(|| self.mx.server_name.clone())
    }

    fn redirect(&self) -> String {
        format!("{}callback", self.join_url)
    }

    /// Trade Discord's one-time code for the user ID, then throw the access away.
    async fn discord_user(&self, code: &str) -> Result<u64> {
        let redirect = self.redirect();
        let auth = |path: &str, field: &str, value: &str| {
            let form: HashMap<&str, &str> = HashMap::from([
                ("grant_type", "authorization_code"), ("redirect_uri", redirect.as_str()), (field, value)]);
            self.mx.http.post(format!("{}{path}", self.discord.api))
                .basic_auth(&self.client_id, Some(&self.client_secret)).form(&form).send()
        };
        let token: Value = auth("/oauth2/token", "code", code).await?.error_for_status()?.json().await?;
        let token = token["access_token"].as_str().context("Discord sent no token")?;
        let me: Value = self.mx.http.get(format!("{}/users/@me", self.discord.api)).bearer_auth(token)
            .send().await?.error_for_status()?.json().await?;
        let _ = auth("/oauth2/token/revoke", "token", token).await;
        match crate::discord::id(&me["id"]) {
            0 => bail!("Discord sent no user ID"),
            user => Ok(user),
        }
    }

    /// The account of a current member, or of someone who was one when we last looked. Others get none.
    async fn member_account(&self, user: u64) -> Result<Option<String>> {
        if self.store.get(&format!("member:{user}"))?.is_none() {
            let Some(member) = self.discord.try_get(&format!("/guilds/{}/members/{user}", self.guild)).await? else {
                return Ok(None);
            };
            let _one_at_a_time = self.joining.lock().await;
            self.ensure_user(&member["user"], &member).await?;
            if let Some(space) = self.store.get("space")? {
                // They came to Discord after the import: the homeserver reports this back and they are let in.
                self.copy_member(&member, &space, &Roles::from_state(&self.mx.state(&space).await?)).await?;
            }
            self.store.set(&format!("member:{user}"), "1")?;
        }
        self.store.get(&format!("user:{user}"))
    }
}
