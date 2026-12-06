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
    let origin = format!("{scheme}://{}", host.to_ascii_lowercase());
    Ok(Url {
        origin,
        path: path.to_owned(),
    })
}

impl Url {
    pub fn render(&self) -> String {
        format!("{}{}", self.origin, self.path)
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
