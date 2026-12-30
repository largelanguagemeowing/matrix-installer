//! Discord-style roles on Matrix.
//!
//! Matrix only has one number per user and room, so the roles themselves are kept as state events and
//! translated into memberships and power levels whenever they change:
//!   in the space:  chat.discord.server (owner), chat.discord.role (one per role), chat.discord.member (one per user)
//!   in each room:  chat.discord.overwrites (the channel's per-role and per-user exceptions)
//! The importer writes them once; after that they are the source of truth and Discord is not consulted.

use crate::discord::id;
use crate::matrix::Matrix;
use anyhow::Result;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

pub const SERVER: &str = "chat.discord.server";
pub const ROLE: &str = "chat.discord.role";
pub const MEMBER: &str = "chat.discord.member";
pub const OVERWRITES: &str = "chat.discord.overwrites";

const KICK: u64 = 1 << 1;
const BAN: u64 = 1 << 2;
const ADMINISTRATOR: u64 = 1 << 3;
const MANAGE_CHANNELS: u64 = 1 << 4;
const MANAGE_SERVER: u64 = 1 << 5;
const VIEW: u64 = 1 << 10;
const SEND: u64 = 1 << 11;
const MANAGE_MESSAGES: u64 = 1 << 13;
const TIMEOUT: u64 = 1 << 40;

#[derive(Default)]
pub struct Roles {
    /// Discord's @everyone role has the server's own ID.
    everyone: u64,
    owner: u64,
    pub roles: HashMap<u64, Value>,
    /// Matrix user ID -> role IDs
    pub members: HashMap<String, Vec<u64>>,
    /// Matrix user ID -> Discord ID, for people who came from there
    pub discord_ids: HashMap<String, u64>,
}

/// State keys starting with `@` may only be written by that user, so drop it.
pub fn member_key(mxid: &str) -> &str {
    mxid.trim_start_matches('@')
}

impl Roles {
    pub fn from_state(state: &[Value]) -> Self {
        let mut r = Self::default();
        for e in state {
            let (key, content) = (e["state_key"].as_str().unwrap_or_default(), &e["content"]);
            match e["type"].as_str() {
                Some(SERVER) => (r.everyone, r.owner) = (id(&content["id"]), id(&content["owner_id"])),
                Some(ROLE) if content["name"].is_string() => {
                    r.roles.insert(key.parse().unwrap_or(0), content.clone());
                }
                Some(MEMBER) if content["roles"].is_array() => {
                    let roles = content["roles"].as_array().unwrap().iter().map(id).collect();
                    r.members.insert(format!("@{key}"), roles);
                    r.discord_ids.insert(format!("@{key}"), id(&content["discord_id"]));
                }
                _ => {}
            }
        }
        r
    }

    /// Discord's documented algorithm: base permissions, then @everyone, role and member overwrites.
    fn permissions(&self, user: &str, overwrites: &[Value]) -> u64 {
        let Some(mine) = self.members.get(user) else { return 0 };
        let discord_id = self.discord_ids.get(user).copied().unwrap_or(0);
        let of = |role: &u64| self.roles.get(role).map_or(0, |r| id(&r["permissions"]));
        let mut p = mine.iter().map(of).fold(of(&self.everyone), |a, b| a | b);
        if p & ADMINISTRATOR != 0 || (discord_id != 0 && discord_id == self.owner) {
            return u64::MAX;
        }
        let mut apply = |matches: &dyn Fn(u64, bool) -> bool| {
            let (mut allow, mut deny) = (0, 0);
            for o in overwrites.iter().filter(|o| matches(id(&o["id"]), o["type"] == 1)) {
                allow |= id(&o["allow"]);
                deny |= id(&o["deny"]);
            }
            p = p & !deny | allow;
        };
        apply(&|i, is_member| !is_member && i == self.everyone);
        apply(&|i, is_member| !is_member && i != self.everyone && mine.contains(&i));
        apply(&|i, is_member| is_member && i == discord_id);
        p
    }

    /// `None`: may not see the room. Otherwise 0 read-only, 1 may talk, 50 moderator, 100 administrator.
    pub fn level(&self, user: &str, overwrites: &[Value]) -> Option<i64> {
        let p = self.permissions(user, overwrites);
        let moderator = KICK | BAN | MANAGE_CHANNELS | MANAGE_SERVER | MANAGE_MESSAGES | TIMEOUT;
        match p {
            _ if p & VIEW == 0 => None,
            _ if p & ADMINISTRATOR != 0 => Some(100),
            _ if p & moderator != 0 => Some(50),
            _ => Some(i64::from(p & SEND != 0)),
        }
    }

    /// What someone with no role beyond @everyone gets.
    pub fn default_level(&self, overwrites: &[Value]) -> Option<i64> {
        let nobody = Self {
            members: HashMap::from([(String::new(), vec![])]),
            roles: self.roles.clone(),
            ..Self { everyone: self.everyone, owner: self.owner, ..Self::default() }
        };
        nobody.level("", overwrites)
    }
}

/// While history is imported everyone may post, because messages are sent as their authors.
pub fn import_power_levels() -> Value {
    json!({"users": {}, "users_default": 0, "events_default": 0, "state_default": 50,
           "invite": 50, "kick": 50, "ban": 50, "redact": 50})
}

pub fn power_levels(roles: &Roles, overwrites: &[Value], admin: &str) -> Value {
    let default = roles.default_level(overwrites).unwrap_or(0);
    let mut users: Map<String, Value> = roles.members.keys()
        .filter_map(|u| Some((u, roles.level(u, overwrites)?)))
        .filter(|(_, level)| *level != default)
        .map(|(u, level)| (u.clone(), level.into()))
        .collect();
    users.insert(admin.into(), 100.into());
    json!({
        "users": users, "users_default": default, "events_default": 1, "state_default": 50,
        "invite": 50, "kick": 50, "ban": 50, "redact": 50,
        // Only administrators may change who can do what.
        "events": {"m.room.power_levels": 100, "m.room.join_rules": 100, "m.room.history_visibility": 100,
                   "m.room.server_acl": 100, "m.room.tombstone": 100, "m.room.encryption": 100,
                   SERVER: 100, ROLE: 100, MEMBER: 100, OVERWRITES: 100},
    })
}

/// Make one room's members and power levels match the roles.
/// `imported` holds everyone who came from Discord, including people who have since left.
pub async fn sync_room(mx: &Matrix, roles: &Roles, imported: &HashSet<String>, space: &str, room: &str, admin: &str) -> Result<()> {
    let state = mx.state(room).await?;
    let find = |kind: &str| state.iter().find(|e| e["type"] == kind && e["state_key"] == "").map(|e| &e["content"]);
    let overwrites = find(OVERWRITES).and_then(|c| c["overwrites"].as_array()).cloned().unwrap_or_default();
    let is_space = space == room;

    // Tighten first: join rule, then removals, then power levels, and only then let people in.
    let public = !is_space && roles.default_level(&overwrites).is_some();
    let rule = if public {
        json!({"join_rule": "restricted", "allow": [{"type": "m.room_membership", "room_id": space}]})
    } else {
        json!({"join_rule": "invite"})
    };
    if find("m.room.join_rules") != Some(&rule) {
        mx.set_state(room, "m.room.join_rules", "", &rule).await?;
    }

    let memberships: HashMap<&str, (&str, &str)> = state.iter()
        .filter(|e| e["type"] == "m.room.member")
        .filter_map(|e| Some((e["state_key"].as_str()?, (e["content"]["membership"].as_str()?, e["sender"].as_str()?))))
        .collect();
    let allowed = |user: &str| is_space && roles.members.contains_key(user) || roles.level(user, &overwrites).is_some();
    for (user, (membership, _)) in &memberships {
        // Accounts without roles that didn't come from Discord are guests someone invited: leave them alone.
        let managed = imported.contains(*user) || roles.members.contains_key(*user);
        if managed && matches!(*membership, "join" | "invite") && !allowed(user) && *user != admin {
            mx.kick(room, user).await?;
        }
    }

    let levels = power_levels(roles, &overwrites, admin);
    if find("m.room.power_levels") != Some(&levels) {
        mx.set_state(room, "m.room.power_levels", "", &levels).await?;
    }

    for user in roles.members.keys().filter(|u| allowed(u)) {
        match memberships.get(user.as_str()) {
            Some(("join" | "invite" | "ban", _)) => {}
            Some(("leave", by)) if by == user => {} // left on their own; don't drag them back
            _ if imported.contains(user) => mx.join(room, user).await?,
            _ => mx.invite(room, user).await?,
        }
    }
    if !memberships.contains_key(admin) {
        mx.invite(room, admin).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles() -> Roles {
        let p = |bits: u64| json!({"name": "r", "permissions": bits.to_string()});
        Roles {
            everyone: 1,
            owner: 99,
            roles: HashMap::from([(1, p(VIEW | SEND)), (2, p(MANAGE_MESSAGES)), (3, p(ADMINISTRATOR)), (4, p(0))]),
            members: [("@10:x", vec![]), ("@20:x", vec![2]), ("@30:x", vec![3]), ("@40:x", vec![4]), ("@99:x", vec![])]
                .map(|(u, r)| (u.to_owned(), r)).into(),
            discord_ids: HashMap::from([("@10:x".to_owned(), 10), ("@99:x".to_owned(), 99)]),
        }
    }

    fn over(id: u64, kind: u8, allow: u64, deny: u64) -> Value {
        json!({"id": id.to_string(), "type": kind, "allow": allow.to_string(), "deny": deny.to_string()})
    }

    #[test]
    fn open_channel() {
        let r = roles();
        let levels = ["@10:x", "@20:x", "@30:x", "@99:x", "@77:x"].map(|u| r.level(u, &[]));
        assert_eq!(levels, [Some(1), Some(50), Some(100), Some(100), None]); // 77 is not a member
        let users = power_levels(&r, &[], "@boss:x")["users"].clone();
        assert_eq!(users, json!({"@20:x": 50, "@30:x": 100, "@99:x": 100, "@boss:x": 100}));
    }

    #[test]
    fn private_channel_is_only_for_the_role_it_allows() {
        let r = roles();
        let o = [over(1, 0, 0, VIEW), over(4, 0, VIEW, 0)];
        assert_eq!(r.default_level(&o), None);
        assert_eq!(r.level("@10:x", &o), None);
        assert_eq!(r.level("@40:x", &o), Some(1));
        assert_eq!(r.level("@30:x", &o), Some(100));
    }

    #[test]
    fn read_only_channel_with_a_member_exception() {
        let r = roles();
        let o = [over(1, 0, 0, SEND), over(10, 1, SEND, 0)];
        assert_eq!(r.default_level(&o), Some(0));
        assert_eq!(r.level("@40:x", &o), Some(0));
        assert_eq!(r.level("@10:x", &o), Some(1));
        assert_eq!(power_levels(&r, &o, "@b:x")["users"]["@10:x"], 1);
    }
}
