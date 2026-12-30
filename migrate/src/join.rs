//! How members get their account: they prove with Discord, once, who they are, and choose a password.
//! From then on they log in with that password like on any Matrix server; Discord is never asked again.

use crate::import::random_hex;
use crate::roles::Roles;
use crate::text::escape;
use crate::{App, Failure, Shared};
use anyhow::{Context, Result, bail};
use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};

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
    let server = app.status.lock().unwrap().server.clone();
    let html = include_str!("join.html").replace("{server}", &escape(&server)).replace("{body}", body);
    ([(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer"),
      (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")], Html(html)).into_response()
}

pub async fn start(State(app): Shared) -> Response {
    page(&app, "<p>To keep your name, roles and old messages, show once that you are a member on Discord. \
        Then you choose a password, and from there on Discord is no longer involved.</p>\
        <p><a class=\"button\" href=\"discord\">Continue with Discord</a></p>")
}

pub async fn to_discord(State(app): Shared) -> Result<Response, Failure> {
    let state = random_hex()?;
    let mut url = reqwest::Url::parse(&app.authorize_url)?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", app.client_id.as_str()), ("response_type", "code"), ("scope", "identify"),
        ("redirect_uri", &app.redirect), ("state", &state)]);
    // The browser must bring this back, so nobody can be walked into someone else's Discord sign-in.
    let cookie = format!("join={state}; Path=/join; Max-Age=900; HttpOnly; Secure; SameSite=Lax");
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response())
}

pub async fn callback(State(app): Shared, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Result<Response, Failure> {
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
    let Some(user) = app.tickets.lock().unwrap().user(field("ticket")) else {
        return Ok(page(&app, "<p>That took too long. <a href=\"./\">Try again</a></p>"));
    };
    let mxid = app.store.get(&format!("user:{user}"))?.context("unknown user")?;
    let password = field("password");
    let problem = match () {
        _ if password.chars().count() < MIN_PASSWORD => format!("Please use at least {MIN_PASSWORD} characters."),
        _ if password != field("again") => "The two passwords are different.".into(),
        _ => String::new(),
    };
    if !problem.is_empty() {
        return Ok(page(&app, &form(&mxid, field("ticket"), &problem)));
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
    Ok(page(&app, &format!("<p>Your account is ready.</p><p>Username: <strong>{}</strong></p>\
        <p><a class=\"button\" href=\"{}\">Open the chat and log in</a></p>", escape(&mxid), escape(&app.chat_url))))
}

fn form(mxid: &str, ticket: &str, problem: &str) -> String {
    let username = escape(mxid);
    format!("<form method=\"post\" action=\"./\"><p>Your username is <strong>{username}</strong></p>\
        <p class=\"problem\" role=\"alert\">{problem}</p>\
        <input type=\"hidden\" name=\"ticket\" value=\"{}\">\
        <input type=\"hidden\" name=\"username\" autocomplete=\"username\" value=\"{username}\">\
        <label>Choose a password<input type=\"password\" name=\"password\" minlength=\"{MIN_PASSWORD}\" autocomplete=\"new-password\" required autofocus></label>\
        <label>Repeat it<input type=\"password\" name=\"again\" autocomplete=\"new-password\" required></label>\
        <button class=\"button\">Create my account</button></form>", escape(ticket))
}

fn already(app: &App, mxid: &str) -> String {
    format!("<p>You already have an account: <strong>{}</strong></p><p>Log in with your password. If you forgot it, ask the \
        server's admin to reset it.</p><p><a class=\"button\" href=\"{}\">Open the chat</a></p>", escape(mxid), escape(&app.chat_url))
}

impl App {
    /// Trade Discord's one-time code for the user ID, then throw the access away.
    async fn discord_user(&self, code: &str) -> Result<u64> {
        let auth = |path: &str, field: &str, value: &str| {
            let form: HashMap<&str, &str> = HashMap::from([
                ("grant_type", "authorization_code"), ("redirect_uri", self.redirect.as_str()), (field, value)]);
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
