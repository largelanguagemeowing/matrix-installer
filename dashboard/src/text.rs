//! Discord markdown to Matrix plain text + HTML.

use pulldown_cmark::{Event, Options, Parser, Tag, html};
use regex::{Captures, Regex};
use std::sync::LazyLock;

/// Names and media the text refers to by ID. Emoji media is an `mxc://` URI.
pub trait Names {
    /// (display name, Matrix user ID)
    fn user(&self, id: &str) -> Option<(String, String)>;
    fn role(&self, id: &str) -> Option<String>;
    fn channel(&self, id: &str) -> Option<(String, String)>;
    fn emoji(&self, id: &str) -> Option<String>;
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

// Code and URLs come first so nothing inside them is rewritten.
static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?s)```.*?```|`[^`\n]+`|<https?://[^\s>]+>|https?://[^\s<>)]+",
        r"|<(?<kind>@!|@&|@|\#)(?<id>\d+)>",
        r"|<a?:(?<emoji>\w+):(?<eid>\d+)>",
        r"|<t:(?<time>-?\d+)(?::\w)?>",
        r"|\|\|(?<spoiler>.+?)\|\|",
        r"|__(?<under>.+?)__",
        r"|(?<literal>!\[|<)", // no inline images and no HTML in Discord messages
    )).unwrap()
});

/// HTML that must survive the markdown pass travels as private-use markers: U+E000 index U+E001.
fn rewrite(text: &str, names: &dyn Names, plain: bool, held: &mut Vec<String>) -> String {
    TOKENS.replace_all(text, |c: &Captures| {
        let mut put = |shown: String, html: String| {
            if plain {
                return shown;
            }
            held.push(html);
            format!("\u{E000}{}\u{E001}", held.len() - 1)
        };
        if let (Some(kind), Some(id)) = (c.name("kind"), c.name("id")) {
            let id = id.as_str();
            match kind.as_str() {
                "@&" => {
                    let name = format!("@{}", names.role(id).unwrap_or_else(|| "deleted-role".into()));
                    put(name.clone(), escape(&name))
                }
                "#" => match names.channel(id) {
                    Some((name, room)) => put(
                        format!("#{name}"),
                        format!("<a href=\"https://matrix.to/#/{room}\">#{}</a>", escape(&name)),
                    ),
                    None => put("#deleted-channel".into(), "#deleted-channel".into()),
                },
                _ => match names.user(id) {
                    Some((name, mxid)) => put(
                        format!("@{name}"),
                        format!("<a href=\"https://matrix.to/#/{mxid}\">{}</a>", escape(&name)),
                    ),
                    None => put("@unknown-user".into(), "@unknown-user".into()),
                },
            }
        } else if let (Some(name), Some(id)) = (c.name("emoji"), c.name("eid")) {
            let code = format!(":{}:", name.as_str());
            let html = names.emoji(id.as_str()).map_or(code.clone(), |mxc| format!(
                "<img data-mx-emoticon src=\"{}\" alt=\"{code}\" title=\"{code}\" height=\"32\">", escape(&mxc)
            ));
            put(code, html)
        } else if let Some(time) = c.name("time") {
            let shown = utc(time.as_str().parse().unwrap_or(0));
            put(shown.clone(), shown)
        } else if let Some(literal) = c.name("literal") {
            put(literal.as_str().into(), escape(literal.as_str()))
        } else if let Some(inner) = c.name("spoiler") {
            let open = put("||".into(), "<span data-mx-spoiler>".into());
            let close = put("||".into(), "</span>".into());
            format!("{open}{}{close}", rewrite(inner.as_str(), names, plain, held))
        } else if let Some(inner) = c.name("under") {
            let open = put("__".into(), "<u>".into());
            let close = put("__".into(), "</u>".into());
            format!("{open}{}{close}", rewrite(inner.as_str(), names, plain, held))
        } else {
            c[0].to_owned()
        }
    }).into_owned()
}

/// `YYYY-MM-DD HH:MM UTC` (days-to-civil algorithm by Howard Hinnant).
pub fn utc(secs: i64) -> String {
    let (days, rest) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{:02} {:02}:{:02} UTC", doy - (153 * mp + 2) / 5 + 1, rest / 3600, rest % 3600 / 60)
}

/// (plain body, HTML body)
pub fn convert(text: &str, names: &dyn Names) -> (String, String) {
    let text = text.replace(['\u{E000}', '\u{E001}'], "");
    let body = rewrite(&text, names, true, &mut Vec::new());
    let mut held = Vec::new();
    let marked = rewrite(&text, names, false, &mut held);
    let events = Parser::new_ext(&marked, Options::ENABLE_STRIKETHROUGH).map(|e| match e {
        Event::Html(s) | Event::InlineHtml(s) => Event::Text(s), // typed by a user: show it, don't run it
        Event::SoftBreak => Event::HardBreak,
        Event::Start(Tag::Link { link_type, dest_url, title, id }) => {
            let ok = ["http://", "https://", "mailto:"].iter().any(|p| dest_url.starts_with(p));
            Event::Start(Tag::Link { link_type, dest_url: if ok { dest_url } else { "".into() }, title, id })
        }
        other => other,
    });
    let mut out = String::new();
    html::push_html(&mut out, events);
    for (i, h) in held.iter().enumerate() {
        out = out.replace(&format!("\u{E000}{i}\u{E001}"), h);
    }
    let out = out.trim();
    // A single paragraph needs no wrapper.
    let inner = out.strip_prefix("<p>").and_then(|s| s.strip_suffix("</p>")).filter(|s| !s.contains("<p>"));
    (body, inner.unwrap_or(out).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct N;
    impl Names for N {
        fn user(&self, id: &str) -> Option<(String, String)> { (id == "1").then(|| ("A<b>".into(), "@a:x".into())) }
        fn role(&self, _: &str) -> Option<String> { Some("Mods".into()) }
        fn channel(&self, _: &str) -> Option<(String, String)> { Some(("general".into(), "!r:x".into())) }
        fn emoji(&self, _: &str) -> Option<String> { Some("mxc://x/y".into()) }
    }

    #[test]
    fn formatting_mentions_and_emoji() {
        let (body, html) = convert("**hi** <@1> in <#5> <:cat:9>\n||<@&3>|| __u__ ~~s~~", &N);
        assert_eq!(body, "**hi** @A<b> in #general :cat:\n||@Mods|| __u__ ~~s~~");
        assert!(html.starts_with("<strong>hi</strong> <a href=\"https://matrix.to/#/@a:x\">A&lt;b&gt;</a> in "), "{html}");
        assert!(html.contains("<img data-mx-emoticon src=\"mxc://x/y\" alt=\":cat:\""));
        assert!(html.contains("<br />\n<span data-mx-spoiler>@Mods</span> <u>u</u> <del>s</del>"), "{html}");
    }

    #[test]
    fn code_and_urls_are_left_alone() {
        assert_eq!(convert("`__init__ <@1>`", &N).1, "<code>__init__ &lt;@1&gt;</code>");
        assert_eq!(convert("https://x.y/__a__", &N).0, "https://x.y/__a__");
    }

    #[test]
    fn hostile_input_is_inert() {
        let (_, html) = convert("<script>x</script> [a](javascript:x) ![i](https://evil/i.png) \u{E000}0\u{E001}", &N);
        assert!(!html.contains("<script") && !html.contains("javascript:") && !html.contains("<img"), "{html}");
        assert!(html.starts_with("&lt;script&gt;x&lt;/script&gt; "), "{html}");
    }

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_709_210_096), "2024-02-29 12:34 UTC");
    }
}
