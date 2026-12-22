use std::fs;

use anyhow::{Context, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUser {
    pub name: String,
    pub uid: u32,
    pub shell: String,
}

pub fn resolve_user(value: &str) -> Result<LocalUser> {
    let passwd = fs::read_to_string("/etc/passwd").context("failed to read /etc/passwd")?;
    parse_passwd(&passwd, value).with_context(|| format!("Linux user {value} was not found"))
}

pub fn list_users() -> Result<Vec<LocalUser>> {
    let passwd = fs::read_to_string("/etc/passwd").context("failed to read /etc/passwd")?;
    Ok(parse_passwd_all(&passwd))
}

pub fn is_login_shell(shell: &str) -> bool {
    !(shell.ends_with("/nologin") || shell.ends_with("/false"))
}

fn parse_passwd(content: &str, value: &str) -> Option<LocalUser> {
    for line in content.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        if fields[0] == value || fields[2] == value {
            return Some(LocalUser {
                name: fields[0].to_string(),
                uid,
                shell: fields[6].to_string(),
            });
        }
    }
    None
}

fn parse_passwd_all(content: &str) -> Vec<LocalUser> {
    content
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                return None;
            }
            let uid = fields[2].parse::<u32>().ok()?;
            Some(LocalUser {
                name: fields[0].to_string(),
                uid,
                shell: fields[6].to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nreizon:x:1000:1000:Reizon:/home/reizon:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

    #[test]
    fn resolves_by_name_and_uid() {
        assert_eq!(parse_passwd(PASSWD, "reizon").unwrap().uid, 1000);
        assert_eq!(parse_passwd(PASSWD, "1000").unwrap().name, "reizon");
        assert!(parse_passwd(PASSWD, "missing").is_none());
    }

    #[test]
    fn detects_non_login_shell() {
        assert!(is_login_shell("/bin/bash"));
        assert!(!is_login_shell("/usr/sbin/nologin"));
        assert!(!is_login_shell("/bin/false"));
    }
}
