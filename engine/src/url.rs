//! Minimal absolute-URL handling for M0 adapters.
//!
//! Accepts `http(s)://host[:port]/path` with no userinfo, query or fragment. Live adapters
//! will replace this with a full WHATWG parser behind the same functions.

use crate::error::{Result, fail};

pub const MAX_URL_BYTES: usize = 2048;

/// A parsed absolute URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub origin: String,
    pub path: String,
}

/// Parse and normalize. Rejects anything this M0 parser does not fully understand.
pub fn parse(raw: &str) -> Result<Url> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES {
        return fail("url_invalid", "empty or oversize url");
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return fail("url_invalid", raw);
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return fail("url_invalid", raw);
    }
    let (host, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let bad = |c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if host.is_empty() || host.chars().any(bad) {
        return fail("url_invalid", raw);
    }
    if path.contains(['?', '#', '@', ' ']) {
        return fail("url_invalid", raw);
    }
    let host = host.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let host = host.strip_suffix(default_port).unwrap_or(&host);
    let origin = format!("{scheme}://{host}");
    Ok(Url {
        origin,
        path: path.to_owned(),
    })
}

impl Url {
    pub fn render(&self) -> String {
        format!("{}{}", self.origin, self.path)
    }

    /// Whether the scheme is `https`.
    pub fn is_tls(&self) -> bool {
        self.origin.starts_with("https://")
    }

    /// Host and port to connect to, the default port filled in.
    pub fn host_port(&self) -> Result<(String, u16)> {
        let authority = self.origin.split_once("://").map_or("", |(_, rest)| rest);
        let default = if self.is_tls() { 443 } else { 80 };
        match authority.rsplit_once(':') {
            None => Ok((authority.to_owned(), default)),
            Some((host, port)) => {
                let port: u16 = port.parse().or_else(|_| fail("url_invalid", authority))?;
                Ok((host.to_owned(), port))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes() {
        let url = parse("HTTPS://City.Tern.Example/a/b").unwrap();
        assert_eq!(url.origin, "https://city.tern.example");
        assert_eq!(url.path, "/a/b");
        assert_eq!(parse("https://x.example").unwrap().path, "/");
        let port = parse("https://CITY.tern.example:443/effective-policy").unwrap();
        assert_eq!(port.render(), "https://city.tern.example/effective-policy");
        assert_eq!(
            parse("http://x.example:80/").unwrap().origin,
            "http://x.example"
        );
        assert_eq!(
            parse("https://x.example:8443/").unwrap().origin,
            "https://x.example:8443"
        );
    }

    #[test]
    fn rejects_what_it_cannot_normalize() {
        for raw in [
            "ftp://x.example/",
            "https://u@x.example/",
            "https://x.example/?q",
            "x",
        ] {
            assert!(parse(raw).is_err(), "{raw}");
        }
    }
}
