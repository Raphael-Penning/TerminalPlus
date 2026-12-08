//! Minimal parser for OpenSSH client config files (`~/.ssh/config`).
//! Produces one entry per concrete `Host` alias for import into the host list.

use serde_json::{json, Value};

#[derive(Default)]
struct Block {
    alias: String,
    values: Vec<(String, String)>,
}

impl Block {
    /// First value wins per key (OpenSSH semantics).
    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

fn is_pattern(s: &str) -> bool {
    s.contains(['*', '?', '!'])
}

fn unquote(v: &str) -> String {
    let t = v.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Splits a config line into (keyword, value). Accepts `Key value` and `Key=value`.
fn split_directive(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = &line[..idx];
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    if key.is_empty() {
        None
    } else {
        Some((key, rest))
    }
}

fn expand_home(path: &str) -> String {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return path.to_string(),
    };
    if path == "~" {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home.join(rest).to_string_lossy().into_owned();
    }
    path.to_string()
}

fn to_entry(b: &Block) -> Value {
    let address = b
        .get("HostName")
        .map(unquote)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| b.alias.clone());
    let port = b
        .get("Port")
        .and_then(|p| unquote(p).trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .unwrap_or(22);
    let username = b.get("User").map(unquote).unwrap_or_default();
    let identity = b
        .get("IdentityFile")
        .map(unquote)
        .filter(|s| !s.is_empty())
        .map(|s| expand_home(&s))
        .map(Value::String)
        .unwrap_or(Value::Null);
    let proxy_jump = b
        .get("ProxyJump")
        .map(unquote)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(Value::String)
        .unwrap_or(Value::Null);
    let agent_forwarding = b
        .get("ForwardAgent")
        .map(|v| unquote(v).eq_ignore_ascii_case("yes"))
        .unwrap_or(false);
    json!({
        "label": b.alias,
        "address": address,
        "port": port,
        "username": username,
        "identityFile": identity,
        "proxyJump": proxy_jump,
        "agentForwarding": agent_forwarding,
    })
}

/// Parses OpenSSH config text. `Host` blocks without a concrete (wildcard-free)
/// alias and `Match` blocks are ignored.
pub fn parse(text: &str) -> Vec<Value> {
    let mut blocks: Vec<Block> = Vec::new();
    // None = no active block (global section, Match block or pattern-only Host).
    let mut current: Option<usize> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = split_directive(line) else { continue };
        let key_lc = key.to_ascii_lowercase();
        match key_lc.as_str() {
            "host" => {
                let alias = value.split_whitespace().map(unquote).find(|a| !a.is_empty() && !is_pattern(a));
                current = alias.map(|alias| {
                    blocks.push(Block { alias, values: Vec::new() });
                    blocks.len() - 1
                });
            }
            "match" => current = None,
            _ => {
                if let Some(i) = current {
                    blocks[i].values.push((key.to_string(), value.to_string()));
                }
            }
        }
    }

    blocks.iter().map(to_entry).collect()
}

/// Returns the content of `~/.ssh/config`, or an empty string if it does not exist.
pub fn read_default() -> String {
    dirs::home_dir()
        .map(|h| h.join(".ssh").join("config"))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(entries: &'a [Value], label: &str) -> &'a Value {
        entries.iter().find(|e| e["label"] == label).expect("entry")
    }

    #[test]
    fn basic_block() {
        let cfg = "Host web\n  HostName 10.0.0.5\n  User deploy\n  Port 2222\n  IdentityFile ~/.ssh/id_web\n  ForwardAgent yes\n";
        let entries = parse(cfg);
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e["label"], "web");
        assert_eq!(e["address"], "10.0.0.5");
        assert_eq!(e["port"], 2222);
        assert_eq!(e["username"], "deploy");
        assert_eq!(e["agentForwarding"], true);
        assert!(e["identityFile"].as_str().unwrap().ends_with("id_web"));
        assert!(!e["identityFile"].as_str().unwrap().starts_with('~'));
        assert!(e["proxyJump"].is_null());
    }

    #[test]
    fn defaults_and_equals_syntax() {
        let cfg = "Host=plain\nHostName=example.com\n";
        let entries = parse(cfg);
        let e = &entries[0];
        assert_eq!(e["label"], "plain");
        assert_eq!(e["address"], "example.com");
        assert_eq!(e["port"], 22);
        assert_eq!(e["username"], "");
        assert_eq!(e["agentForwarding"], false);
        assert!(e["identityFile"].is_null());
    }

    #[test]
    fn alias_used_when_no_hostname() {
        let entries = parse("Host myalias\n");
        assert_eq!(entries[0]["address"], "myalias");
    }

    #[test]
    fn first_value_wins() {
        let cfg = "Host x\n User first\n User second\n Port 2200\n Port 2300\n";
        let e = &parse(cfg)[0];
        assert_eq!(e["username"], "first");
        assert_eq!(e["port"], 2200);
    }

    #[test]
    fn wildcard_and_match_blocks_ignored() {
        let cfg = "Host *\n User everyone\nHost *.internal\n User x\nMatch host foo\n User y\nHost real\n HostName r.example\n";
        let entries = parse(cfg);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["label"], "real");
        assert_eq!(entries[0]["username"], "");
    }

    #[test]
    fn multiple_aliases_take_first_concrete() {
        let entries = parse("Host *.dev alpha beta\n HostName a.example\n");
        assert_eq!(entries[0]["label"], "alpha");
    }

    #[test]
    fn quotes_comments_and_proxyjump() {
        let cfg = "# comment\nHost q\n  HostName \"quoted.example\"\n  ProxyJump bastion\n  IdentityFile \"/keys/id\"\n";
        let e = &parse(cfg)[0];
        assert_eq!(e["address"], "quoted.example");
        assert_eq!(e["proxyJump"], "bastion");
        assert_eq!(e["identityFile"], "/keys/id");
    }

    #[test]
    fn multiple_blocks_kept_separate() {
        let cfg = "Host a\n User ua\nHost b\n User ub\n";
        let entries = parse(cfg);
        assert_eq!(find(&entries, "a")["username"], "ua");
        assert_eq!(find(&entries, "b")["username"], "ub");
    }

    #[test]
    fn empty_input() {
        assert!(parse("").is_empty());
    }
}
