use psl::{List, Psl};
use regex::Regex;
use std::net::Ipv4Addr;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    Hxxp,
    Nsfw,
    Meow,
    Evil,
}

impl Mask {
    fn as_str(&self) -> &'static str {
        match self {
            Mask::Hxxp => "hxxp",
            Mask::Nsfw => "nsfw",
            Mask::Meow => "meow",
            Mask::Evil => "evil",
        }
    }
}

pub fn defang_ipv4(ip: &str) -> Result<String, String> {
    if ip.parse::<Ipv4Addr>().is_ok() {
        let re = Regex::new(r"(\d{1,3}\.\d{1,3}\.\d{1,3})(\.)(\d{1,3})").unwrap();
        Ok(re.replace_all(ip, "${1}[.]${3}").to_string())
    } else {
        Err("unknown type or invalid IPv4".to_string())
    }
}

pub fn defang_url(raw_url: &str, mask: Option<Mask>) -> Result<String, String> {
    let mut input = raw_url.to_string();
    let mut input_without_scheme = false;

    if !input.starts_with("http://") && !input.starts_with("https://") {
        input = format!("http://{}", input);
        input_without_scheme = true;
    }

    let parsed_url = Url::parse(&input).map_err(|e| format!("error parsing URL: {}", e))?;

    let defanged_scheme = if parsed_url.scheme() == "http" || parsed_url.scheme() == "https" {
        let scheme = match mask {
            Some(m) => m.as_str(),
            None => "hxxp",
        };
        if parsed_url.scheme() == "https" {
            format!("{}s", scheme)
        } else {
            scheme.to_string()
        }
    } else {
        String::new()
    };

    let host = parsed_url.host_str().unwrap_or("");
    let mut defanged_host;

    if host.parse::<Ipv4Addr>().is_ok() {
        defanged_host = defang_ipv4(host)?;
    } else {
        let suffix = List.domain(host.as_bytes());
        match suffix {
            Some(domain) => {
                let suffix_str = std::str::from_utf8(domain.suffix().as_bytes()).unwrap_or("");
                let tld_with_brackets = suffix_str.replace(".", "[.]");

                let root_bytes = domain.as_bytes();
                let root_str = std::str::from_utf8(root_bytes).unwrap_or("");
                // Actually the domain length contains suffix as well. We need just the root before suffix.
                // So if domain is "example.com" and suffix is "com", root is "example".
                // If there's a subdomain "www.example.com", domain.as_bytes() is "example.com".
                // Wait, psl gives us the domain (e.g. "example.com"). Let's parse subdomain.
                let domain_str = root_str; // e.g. "example.com"

                // If the original host has subdomains:
                let subdomains = if host.ends_with(domain_str) && host.len() > domain_str.len() {
                    let sub_len = host.len() - domain_str.len() - 1; // -1 for the dot
                    format!("{}.", &host[..sub_len])
                } else {
                    String::new()
                };

                let root =
                    if domain_str.ends_with(suffix_str) && domain_str.len() > suffix_str.len() {
                        let root_len = domain_str.len() - suffix_str.len() - 1; // -1 for the dot
                        &domain_str[..root_len]
                    } else {
                        domain_str
                    };

                defanged_host = format!("{}{}[.]{}", subdomains, root, tld_with_brackets);
            }
            None => {
                // Not a valid TLD
                defanged_host = host.to_string();
            }
        }
    }

    if let Some(port) = parsed_url.port() {
        defanged_host.push_str(&format!(":{}", port));
    }

    let mut output = String::new();
    if !defanged_scheme.is_empty() && !input_without_scheme {
        output.push_str(&format!("{}://{}", defanged_scheme, defanged_host));
    } else {
        output.push_str(&defanged_host);
    }

    if !parsed_url.path().is_empty() && parsed_url.path() != "/" {
        output.push_str(parsed_url.path());
    } else if parsed_url.path() == "/" && raw_url.contains('/') {
        // be careful with trailing slash
        let has_trailing_slash = raw_url.ends_with('/')
            || (parsed_url.query().is_some() && raw_url.split('?').next().unwrap().ends_with('/'));
        // In Go url.Parse, a trailing slash is kept.
        if has_trailing_slash {
            output.push('/');
        }
    }

    if let Some(query) = parsed_url.query() {
        output.push('?');
        output.push_str(query);
    }

    if let Some(fragment) = parsed_url.fragment() {
        output.push('#');
        output.push_str(fragment);
    }

    Ok(output)
}
