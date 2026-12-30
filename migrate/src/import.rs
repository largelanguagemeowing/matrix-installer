//! Copies one Discord server into a Matrix space. Safe to stop and repeat at any point: finished
//! work is remembered in the store and Matrix ignores a message sent twice with the same ID.

use crate::App;
use crate::discord::{id, timestamp};
use crate::matrix::enc;
use crate::roles::{self, Roles};
use crate::text::{self, Names, escape};
use anyhow::{Context, Result, bail};
use regex::Regex;
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::LazyLock;

/// Text, voice, category, announcement, stage, forum and media channels.
const CHANNEL_TYPES: [u64; 7] = [0, 2, 4, 5, 13, 15, 16];
const THREADED: [u64; 4] = [0, 5, 15, 16];
const CATEGORY: u64 = 4;

/// An unguessable secret from the operating system.
pub fn random_hex() -> Result<String> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

static EMOJI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<(a?):\w+:(\d+)>").unwrap());

struct Room {
    channel: Value,
    id: u64,
    room: String,
}

struct Lookup<'a> {
    app: &'a App,
    roles: HashMap<u64, Value>,
    channels: HashMap<String, (String, String)>,
}

impl Names for Lookup<'_> {
    fn user(&self, id: &str) -> Option<(String, String)> {
        Some((self.app.store.get(&format!("name:{id}")).ok()??, self.app.store.get(&format!("user:{id}")).ok()??))
    }
    fn role(&self, id: &str) -> Option<String> {
        Some(self.roles.get(&id.parse().ok()?)?["name"].as_str()?.to_owned())
    }
    fn channel(&self, id: &str) -> Option<(String, String)> {
        self.channels.get(id).cloned()
    }
    fn emoji(&self, id: &str) -> Option<String> {
        self.app.store.get(&format!("emoji:{id}")).ok()?
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn display_name(user: &Value, member: &Value) -> String {
    [member["nick"].as_str(), user["global_name"].as_str(), user["username"].as_str()]
        .into_iter().flatten().find(|n| !n.is_empty()).unwrap_or("unknown").to_owned()
}

impl App {
    /// Before the button is pressed: check the bot, and create every member's account so that they can claim them.
    pub async fn prepare(&self) -> Result<()> {
        self.step("Checking the Discord bot");
        let flags = self.discord.get("/applications/@me").await?["flags"].as_u64().unwrap_or(0);
        for (bits, name) in [(3 << 14, "Server Members"), (3 << 18, "Message Content")] {
            if flags & bits == 0 {
                bail!("Turn on the \"{name} Intent\" for your bot in Discord's developer portal, then retry");
            }
        }
        self.mx.register(crate::BOT, &random_hex()?).await.context("the homeserver refused the application service")?;
        let guild = self.discord.get(&format!("/guilds/{}", self.guild)).await?;
        self.status(|s| s.server = str_of(&guild, "name").to_owned());
        self.step("Creating members' accounts");
        let members = self.discord.members(self.guild).await?;
        self.status(|s| s.members = members.iter().filter(|m| m["user"]["bot"] != true).count());
        for m in &members {
            let _one_at_a_time = self.joining.lock().await;
            self.ensure_user(&m["user"], m).await?;
            if m["user"]["bot"] != true {
                self.store.set(&format!("member:{}", id(&m["user"]["id"])), "1")?;
            }
        }
        Ok(())
    }

    /// The person's Matrix ID. Their account is created the first time they are seen: named after their
    /// Discord username, with a random password that is replaced when they join (join.rs).
    pub async fn ensure_user(&self, user: &Value, member: &Value) -> Result<String> {
        let uid = id(&user["id"]);
        let key = format!("user:{uid}");
        if let Some(mxid) = self.store.get(&key)? {
            return Ok(mxid);
        }
        let mxid = format!("@{}:{}", self.create_account(uid, str_of(user, "username")).await?, self.mx.server_name);
        let name = display_name(user, member);
        let path = |field| format!("/profile/{}/{field}", enc(&mxid));
        self.mx.call(Method::PUT, &mxid, &path("displayname"), Some(&json!({"displayname": name}))).await?;
        if let Some(hash) = user["avatar"].as_str() {
            let url = format!("{}/avatars/{uid}/{hash}.png?size=256", self.cdn);
            match self.copy_media(&url, "avatar.png", "image/png").await {
                Ok(mxc) => drop(self.mx.call(Method::PUT, &mxid, &path("avatar_url"), Some(&json!({"avatar_url": mxc}))).await?),
                Err(e) => self.warn(format!("Avatar of {name}: {e}")),
            }
        }
        self.store.set(&format!("name:{uid}"), &name)?;
        self.store.set(&key, &mxid)?;
        Ok(mxid)
    }

    async fn create_account(&self, uid: u64, username: &str) -> Result<String> {
        let mut wanted: String = username.to_lowercase().chars()
            .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(*c)).collect();
        if wanted.is_empty() || wanted.bytes().all(|b| b.is_ascii_digit()) {
            wanted = format!("user{uid}");
        }
        // Someone else here may already have that username; the Discord ID makes the second choice unique.
        for localpart in [wanted.clone(), format!("{wanted}-{uid}")] {
            // Remembered before the attempt, so a crash right after it doesn't lose the account.
            let key = format!("password:{uid}");
            let before = self.store.get(&key)?.and_then(|p| p.strip_prefix(&format!("{localpart} ")).map(str::to_owned));
            let password = before.clone().map_or_else(random_hex, Ok)?;
            self.store.set(&key, &format!("{localpart} {password}"))?;
            if self.mx.register(&localpart, &password).await?
                || before.is_some() && self.mx.login(&localpart, &password, "127.0.0.1").await.is_ok() {
                return Ok(localpart);
            }
        }
        bail!("no free username for Discord user {username} ({uid})")
    }

    async fn copy_media(&self, url: &str, name: &str, mime: &str) -> Result<String> {
        let resp = self.mx.http.get(url).send().await?.error_for_status()?;
        self.mx.upload(name, mime, resp.bytes().await?.into()).await
    }

    async fn emoji(&self, emoji: &str, animated: bool) -> Result<String> {
        let key = format!("emoji:{emoji}");
        if let Some(mxc) = self.store.get(&key)? {
            return Ok(mxc);
        }
        let (ext, mime) = if animated { ("gif", "image/gif") } else { ("png", "image/png") };
        let mxc = self.copy_media(&format!("{}/emojis/{emoji}.{ext}", self.cdn), &format!("{emoji}.{ext}"), mime).await?;
        self.store.set(&key, &mxc)?;
        Ok(mxc)
    }

    /// The whole import. Returns early, with progress kept, when the admin pauses it.
    pub async fn import(&self) -> Result<()> {
        self.prepare().await?;
        let mode = self.store.get("mode")?.unwrap_or_default();
        let guild = self.discord.get(&format!("/guilds/{}", self.guild)).await?;
        let mut channels = self.discord.list(&format!("/guilds/{}/channels", self.guild)).await?;
        channels.retain(|c| CHANNEL_TYPES.contains(&c["type"].as_u64().unwrap_or(99)));
        channels.sort_by_key(|c| (c["type"] != CATEGORY, c["position"].as_i64())); // categories first: channels go inside

        self.step("Creating the space, roles and channels");
        let space = self.create_space(&guild).await?;
        self.copy_roles(&guild, &space).await?;
        self.copy_emojis(&guild, &space).await?;
        let mut rooms = Vec::new();
        for channel in channels {
            rooms.push(self.create_channel(channel, &space).await?);
        }
        self.status(|s| s.channels = rooms.iter().filter(|r| r.channel["type"] != CATEGORY).map(|r| crate::Channel {
            name: str_of(&r.channel, "name").to_owned(),
            ..Default::default()
        }).collect());

        let roles = Roles::from_state(&self.mx.state(&space).await?);
        let names = Lookup {
            app: self,
            roles: roles.roles.clone(),
            channels: rooms.iter()
                .map(|r| (r.id.to_string(), (str_of(&r.channel, "name").to_owned(), r.room.clone()))).collect(),
        };
        self.step("Letting members into the space");
        for target in std::iter::once(&space).chain(rooms.iter().filter(|r| r.channel["type"] == CATEGORY).map(|r| &r.room)) {
            roles::sync_room(&self.mx, &roles, &self.imported()?, &space, target, &self.admin).await?;
        }

        let active = self.discord.get(&format!("/guilds/{}/threads/active", self.guild)).await?;
        let active = active["threads"].as_array().cloned().unwrap_or_default();
        for (i, room) in rooms.iter().filter(|r| r.channel["type"] != CATEGORY).enumerate() {
            self.step(&format!("Copying #{}", str_of(&room.channel, "name")));
            let mut state = "done";
            if mode != "none" {
                self.status(|s| s.channels[i].state = "copying".into());
                match self.copy_history(room, &names, &active, mode == "skip", i).await? {
                    Outcome::Paused => return Ok(()),
                    Outcome::NoAccess => state = "bot has no access",
                    Outcome::Done => {}
                }
            }
            // Only now lock the room down to what the roles say, and let everyone else in.
            roles::sync_room(&self.mx, &roles, &self.imported()?, &space, &room.room, &self.admin).await?;
            let topic = json!({"topic": str_of(&room.channel, "topic")});
            self.mx.set_state(&room.room, "m.room.topic", "", &topic).await?;
            self.status(|s| { s.channels[i].state = state.into(); s.channels[i].percent = 100; });
        }
        self.store.set("phase", "done")?;
        self.step("Done");
        Ok(())
    }

    async fn create_space(&self, guild: &Value) -> Result<String> {
        if let Some(space) = self.store.get("space")? {
            return Ok(space);
        }
        let mut state = vec![
            json!({"type": roles::SERVER, "state_key": "", "content": {"id": guild["id"], "owner_id": guild["owner_id"]}}),
        ];
        if let Some(icon) = guild["icon"].as_str() {
            let url = format!("{}/icons/{}/{icon}.png?size=512", self.cdn, self.guild);
            match self.copy_media(&url, "icon.png", "image/png").await {
                Ok(mxc) => state.push(json!({"type": "m.room.avatar", "state_key": "", "content": {"url": mxc}})),
                Err(e) => self.warn(format!("Server icon: {e}")),
            }
        }
        let space = self.mx.create_room(json!({
            "name": guild["name"], "topic": guild["description"].as_str().unwrap_or_default(),
            "preset": "private_chat", "creation_content": {"type": "m.space"}, "initial_state": state,
        })).await?;
        self.store.set("space", &space)?;
        Ok(space)
    }

    /// Copied once. Later changes are made on Matrix, so repeating an import must not undo them;
    /// it only adds roles and members that are new.
    async fn copy_roles(&self, guild: &Value, space: &str) -> Result<()> {
        let existing = Roles::from_state(&self.mx.state(space).await?);
        for r in guild["roles"].as_array().into_iter().flatten() {
            if !existing.roles.contains_key(&id(&r["id"])) {
                let body = json!({"name": r["name"], "color": r["color"], "position": r["position"], "permissions": r["permissions"]});
                self.mx.set_state(space, roles::ROLE, str_of(r, "id"), &body).await?;
            }
        }
        for m in self.discord.members(self.guild).await? {
            if m["user"]["bot"] != true {
                self.copy_member(&m, space, &existing).await?;
            }
        }
        Ok(())
    }

    pub async fn copy_member(&self, m: &Value, space: &str, existing: &Roles) -> Result<()> {
        let mxid = self.ensure_user(&m["user"], m).await?;
        if !existing.members.contains_key(&mxid) {
            let body = json!({"roles": m["roles"], "discord_id": m["user"]["id"]});
            self.mx.set_state(space, roles::MEMBER, roles::member_key(&mxid), &body).await?;
        }
        Ok(())
    }

    /// Custom emojis become image packs (MSC2545), split so that no event exceeds Matrix's 64 KiB limit.
    async fn copy_emojis(&self, guild: &Value, space: &str) -> Result<()> {
        let emojis = guild["emojis"].as_array().cloned().unwrap_or_default();
        self.status(|s| s.emojis = emojis.len());
        for (i, chunk) in emojis.chunks(100).enumerate() {
            let mut images = serde_json::Map::new();
            for e in chunk {
                match self.emoji(str_of(e, "id"), e["animated"] == true).await {
                    Ok(mxc) => drop(images.insert(str_of(e, "name").to_owned(), json!({"url": mxc, "usage": ["emoticon"]}))),
                    Err(err) => self.warn(format!("Emoji :{}:: {err}", str_of(e, "name"))),
                }
            }
            let pack = json!({"images": images, "pack": {"display_name": guild["name"], "usage": ["emoticon"]}});
            self.mx.set_state(space, "im.ponies.room_emotes", &format!("discord{i}"), &pack).await?;
        }
        Ok(())
    }

    async fn create_channel(&self, channel: Value, space: &str) -> Result<Room> {
        let cid = id(&channel["id"]);
        let key = format!("room:{cid}");
        if let Some(room) = self.store.get(&key)? {
            return Ok(Room { channel, id: cid, room });
        }
        let category = channel["type"] == CATEGORY;
        let overwrites = channel["permission_overwrites"].as_array().cloned().unwrap_or_default();
        let mut body = json!({
            "name": channel["name"], "preset": "private_chat",
            "initial_state": [
                {"type": roles::OVERWRITES, "state_key": "", "content": {"overwrites": overwrites}},
                {"type": "m.room.history_visibility", "state_key": "", "content": {"history_visibility": "shared"}},
            ],
            "power_level_content_override": roles::import_power_levels(),
        });
        if category {
            body["creation_content"] = json!({"type": "m.space"});
        } else {
            body["topic"] = "⏳ Copying history from Discord. Please wait before writing here.".into();
        }
        let room = self.mx.create_room(body).await?;
        let parent = match channel["parent_id"].as_str() {
            Some(p) => self.store.get(&format!("room:{p}"))?.unwrap_or(space.to_owned()),
            None => space.to_owned(),
        };
        let voice = matches!(channel["type"].as_u64(), Some(2 | 13)); // Discord lists voice channels below text
        let order = format!("{}{:05}", u8::from(voice), channel["position"].as_i64().unwrap_or(0));
        let via = [&self.mx.server_name];
        self.mx.set_state(&parent, "m.space.child", &room, &json!({"via": via, "order": order})).await?;
        self.mx.set_state(&room, "m.space.parent", &parent, &json!({"via": via, "canonical": true})).await?;
        self.store.set(&key, &room)?;
        Ok(Room { channel, id: cid, room })
    }

    /// The channel, then each of its threads (as Matrix threads in the same room), oldest first.
    async fn copy_history(&self, room: &Room, names: &Lookup<'_>, active: &[Value], joined_only: bool, i: usize) -> Result<Outcome> {
        let kind = room.channel["type"].as_u64().unwrap_or(0);
        let mut sources = Vec::new();
        if kind != 15 && kind != 16 {
            sources.push((room.id, None)); // forums have no messages of their own
        }
        if THREADED.contains(&kind) {
            let mut threads = self.discord.archived_threads(room.id).await?;
            threads.extend(active.iter().filter(|t| id(&t["parent_id"]) == room.id).cloned());
            // Private threads (type 12) have their own member list; the channel's members must not see them.
            let private = threads.iter().filter(|t| t["type"] == 12).count();
            if private > 0 {
                self.warn(format!("#{}: {private} private thread(s) not copied", str_of(&room.channel, "name")));
            }
            threads.retain(|t| t["type"] != 12);
            threads.sort_by_key(|t| id(&t["id"]));
            threads.dedup_by_key(|t| id(&t["id"]));
            sources.extend(threads.into_iter().map(|t| (id(&t["id"]), Some(t))));
        }

        let first_run = self.store.get(&format!("copied:{}", room.id))?.is_none();
        let mut joined: HashSet<String> = HashSet::new();
        let mut last_event = None;
        let total = sources.len();
        for (n, (source, thread)) in sources.iter().enumerate() {
            let cursor = format!("cursor:{source}");
            let info = thread.as_ref().unwrap_or(&room.channel);
            let (start, end) = (timestamp(*source), timestamp(id(&info["last_message_id"])));
            loop {
                let after = self.store.num(&cursor)?;
                let Some(messages) = self.discord.messages(*source, after).await? else { return Ok(Outcome::NoAccess) };
                if messages.is_empty() {
                    break;
                }
                if joined.is_empty() {
                    // Authors must be able to post even where they may only read, or have since left.
                    self.mx.set_state(&room.room, "m.room.power_levels", "", &roles::import_power_levels()).await?;
                }
                for m in &messages {
                    if self.paused() {
                        return Ok(Outcome::Paused);
                    }
                    let mid = id(&m["id"]);
                    let has_joined = self.store.get(&format!("joined:{}", id(&m["author"]["id"])))?.is_some();
                    if joined_only && !has_joined {
                        self.status(|s| s.left_out += 1);
                    } else {
                        match self.copy_message(room, thread.as_ref(), m, names, &mut joined).await {
                            Ok(Some(event)) => {
                                last_event = Some(event);
                                let count = self.store.num(&format!("count:{}", room.id))? + 1;
                                self.store.set(&format!("count:{}", room.id), &count.to_string())?;
                                self.status(|s| s.copied += 1);
                            }
                            Ok(None) => {}
                            // One bad message shouldn't stop the import, an unreachable server should.
                            Err(e) if e.is::<crate::matrix::Refused>() => {
                                self.warn(format!("#{} message {mid}: {e}", str_of(&room.channel, "name")));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    self.store.set(&cursor, &mid.to_string())?;
                    let done = timestamp(mid).saturating_sub(start) * 100 / end.saturating_sub(start).max(1);
                    let count = self.store.num(&format!("count:{}", room.id))?;
                    self.status(|s| {
                        s.channels[i].messages = count;
                        s.channels[i].percent = ((n as u64 * 100 + done.min(100)) / total as u64).min(99);
                        s.channels[i].reached = text::utc(timestamp(mid) as i64 / 1000);
                    });
                }
            }
        }
        // Nobody should be greeted by thousands of unread messages.
        if let (true, Some(event)) = (first_run, last_event) {
            for user in &joined {
                let path = format!("/rooms/{}/receipt/m.read/{}", enc(&room.room), enc(&event));
                self.mx.call(Method::POST, user, &path, Some(&json!({}))).await?;
            }
        }
        self.store.set(&format!("copied:{}", room.id), "1")?;
        Ok(Outcome::Done)
    }

    async fn copy_message(&self, room: &Room, thread: Option<&Value>, m: &Value, names: &Lookup<'_>, joined: &mut HashSet<String>) -> Result<Option<String>> {
        // Ordinary messages, replies and bot command answers; the rest is "X joined" and the like.
        if !matches!(m["type"].as_u64(), Some(0 | 19 | 20 | 23)) {
            return Ok(None);
        }
        let mid = id(&m["id"]);
        let mut parts = vec![str_of(m, "content").to_owned()];
        let mut files: Vec<Value> = m["attachments"].as_array().cloned().unwrap_or_default();
        for forwarded in m["message_snapshots"].as_array().into_iter().flatten() {
            parts.push(format!("*Forwarded:*\n{}", str_of(&forwarded["message"], "content")));
            files.extend(forwarded["message"]["attachments"].as_array().cloned().unwrap_or_default());
        }
        for e in m["embeds"].as_array().into_iter().flatten().filter(|e| e["type"] == "rich") {
            let fields = e["fields"].as_array().into_iter().flatten()
                .map(|f| format!("**{}**\n{}", str_of(f, "name"), str_of(f, "value")));
            let title = Some(str_of(e, "title")).filter(|t| !t.is_empty()).map(|t| format!("**{t}**"));
            parts.extend(title.into_iter().chain([str_of(e, "description").to_owned()]).chain(fields));
        }
        if m["poll"].is_object() {
            parts.push(format!("📊 **{}**", str_of(&m["poll"]["question"], "text")));
            parts.extend(m["poll"]["answers"].as_array().into_iter().flatten()
                .map(|a| format!("- {}", str_of(&a["poll_media"], "text"))));
        }
        for s in m["sticker_items"].as_array().into_iter().flatten() {
            let (sid, name) = (str_of(s, "id"), str_of(s, "name"));
            match s["format_type"].as_u64() {
                Some(1 | 2) => files.push(json!({"url": format!("{}/stickers/{sid}.png", self.cdn), "filename": format!("{name}.png"), "content_type": "image/png"})),
                Some(4) => files.push(json!({"url": format!("{}/stickers/{sid}.gif", self.media), "filename": format!("{name}.gif"), "content_type": "image/gif"})),
                _ => parts.push(format!("[sticker: {name}]")), // Lottie animations have no image form
            }
        }
        parts.retain(|p| !p.is_empty());

        // A thread hangs off the message it was started from, which has the thread's own ID.
        // Forum posts and stand-alone threads start with their first message instead.
        let thread_root = thread.map(|t| format!("event:{}", str_of(t, "id")));
        let root = thread_root.as_ref().map(|k| self.store.get(k)).transpose()?.flatten();
        if let (Some(t), None) = (thread, &root) {
            parts.insert(0, format!("**{}**", str_of(t, "name")));
        }
        let text = parts.join("\n");
        if text.is_empty() && files.is_empty() {
            return Ok(None);
        }

        for c in EMOJI.captures_iter(&text) {
            if let Err(e) = self.emoji(&c[2], !c[1].is_empty()).await {
                self.warn(format!("Emoji {}: {e}", &c[0]));
            }
        }
        for user in m["mentions"].as_array().into_iter().flatten() {
            self.ensure_user(user, &user["member"]).await?;
        }
        let author = self.ensure_user(&m["author"], &Value::Null).await?;
        if !joined.contains(&author) {
            // Already being in the room is fine; anything else surfaces when the message is sent.
            let _ = self.mx.join(&room.room, &author).await;
            joined.insert(author.clone());
        }

        let mut events = Vec::new();
        if !text.is_empty() {
            let (body, html) = text::convert(&text, names);
            let mut event = json!({"msgtype": "m.text", "body": body});
            if html != escape(&body) {
                event["format"] = "org.matrix.custom.html".into();
                event["formatted_body"] = html.into();
            }
            events.push(event);
        }
        for f in &files {
            events.push(self.copy_file(f).await);
        }

        let reply = match m["type"].as_u64() {
            Some(19) => self.store.get(&format!("event:{}", str_of(&m["message_reference"], "message_id")))?,
            _ => None,
        };
        let mut first = None;
        for (n, mut event) in events.into_iter().enumerate() {
            let reply = reply.as_ref().filter(|_| n == 0);
            if let Some(root) = root.as_ref().or(first.as_ref().filter(|_| thread.is_some())) {
                event["m.relates_to"] = json!({"rel_type": "m.thread", "event_id": root,
                    "is_falling_back": reply.is_none(), "m.in_reply_to": {"event_id": reply.unwrap_or(root)}});
            } else if let Some(to) = reply {
                event["m.relates_to"] = json!({"m.in_reply_to": {"event_id": to}});
            }
            event["m.mentions"] = json!({}); // old mentions must not ping anyone
            let sent = self.mx.send(&room.room, &author, &format!("discord-{mid}-{n}"), timestamp(mid), &event).await?;
            first.get_or_insert(sent);
        }
        if let Some(event) = &first {
            self.store.set(&format!("event:{mid}"), event)?;
            if let (Some(key), None) = (&thread_root, &root) {
                self.store.set(key, event)?;
            }
        }
        Ok(first)
    }

    /// The attachment as a Matrix message, or a note saying why it is missing.
    async fn copy_file(&self, f: &Value) -> Value {
        let (name, size) = (str_of(f, "filename"), f["size"].as_u64().unwrap_or(0));
        let mime = f["content_type"].as_str().unwrap_or("application/octet-stream");
        let copied = if size > self.max_upload {
            Err(anyhow::anyhow!("{} MB is over the upload limit", size >> 20))
        } else {
            self.copy_media(str_of(f, "url"), name, mime).await
        };
        match copied {
            Ok(mxc) => {
                let msgtype = match mime.split('/').next() {
                    Some("image") => "m.image",
                    Some("video") => "m.video",
                    Some("audio") => "m.audio",
                    _ => "m.file",
                };
                let mut info = json!({"mimetype": mime});
                for (from, to) in [("size", "size"), ("width", "w"), ("height", "h")] {
                    if f[from].is_u64() {
                        info[to] = f[from].clone();
                    }
                }
                json!({"msgtype": msgtype, "body": name, "filename": name, "url": mxc, "info": info})
            }
            Err(e) => {
                self.warn(format!("File {name}: {e}"));
                json!({"msgtype": "m.notice", "body": format!("📎 {name} could not be copied from Discord")})
            }
        }
    }

    fn imported(&self) -> Result<HashSet<String>> {
        Ok(self.store.values("user:")?.into_iter().collect())
    }

    /// Re-apply the roles everywhere, after someone changed them on Matrix.
    pub async fn sync_roles(&self) -> Result<()> {
        let Some(space) = self.store.get("space")? else { return Ok(()) };
        let roles = Roles::from_state(&self.mx.state(&space).await?);
        roles::sync_room(&self.mx, &roles, &self.imported()?, &space, &space, &self.admin).await?;
        for room in self.store.values("room:")? {
            roles::sync_room(&self.mx, &roles, &self.imported()?, &space, &room, &self.admin).await?;
        }
        Ok(())
    }
}

enum Outcome {
    Done,
    Paused,
    NoAccess,
}
