use arboard::Clipboard;
use clap::Parser;
use defang::{defang_ipv4, defang_url, refang, Mask};
use regex::Regex;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::Path;

#[derive(Parser)]
#[command(name = "defang")]
#[command(about = "Defangs and refangs malicious IOCs", long_about = None)]
#[command(version)]
struct Cli {
    /// refang IOCs
    #[arg(short, long)]
    refang: bool,

    /// extract IOCs without defanging
    #[arg(short, long)]
    extract: bool,

    /// defang the URL scheme with nsfw
    #[arg(short, long)]
    nsfw: bool,

    /// defang the URL scheme with evil
    #[arg(long)]
    evil: bool,

    /// kitty!
    #[arg(short, long)]
    meow: bool,

    /// Input string or file. If empty, reads from STDIN.
    #[arg(value_name = "FILE_OR_STRING")]
    input: Vec<String>,
}

fn main() {
    let cli = Cli::parse();

    let mut input_text = String::new();

    if cli.input.is_empty() {
        if io::stdin().is_terminal() {
            use clap::CommandFactory;
            let mut cmd = Cli::command();
            cmd.print_help().unwrap();
            return;
        }
        let mut stdin = io::stdin();
        let _ = stdin.read_to_string(&mut input_text);
    } else {
        let first_arg = &cli.input[0];
        if Path::new(first_arg).exists() {
            if let Ok(content) = fs::read_to_string(first_arg) {
                input_text = content;
            }
        } else {
            input_text = cli.input.join("\n");
        }
    }

    let mut output = String::new();

    if cli.refang {
        for line in input_text.lines() {
            if let Ok(refanged) = refang(line) {
                output.push_str(&refanged);
                output.push('\n');
            } else {
                output.push_str(line);
                output.push('\n');
            }
        }
    } else {
        let mask = if cli.meow {
            Some(Mask::Meow)
        } else if cli.nsfw {
            Some(Mask::Nsfw)
        } else if cli.evil {
            Some(Mask::Evil)
        } else {
            Some(Mask::Hxxp)
        };

        // Simplified extraction for emails, links, ips.
        // We will just process line by line, split by space or just use regex to find them.
        let ipv4_re = Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap();
        let email_re = Regex::new(r"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})").unwrap();
        let link_re =
            Regex::new(r"(?i)\b(?:https?://|www\.)[^\s()<>]+(?:\([\w\d]+\)|([^[:punct:]\s]|/))")
                .unwrap();

        for line in input_text.lines() {
            let mut line_output = line.to_string();

            // Very naive replacement logic:
            // Since this could be complex, we just apply naive defanging line by line as if the line is an IOC
            // This is a simplified version of the Go code which uses commonregex
            if email_re.is_match(&line_output) {
                line_output = email_re
                    .replace_all(&line_output, |caps: &regex::Captures| {
                        let email = &caps[1];
                        let parts: Vec<&str> = email.split('@').collect();
                        if cli.extract {
                            return email.to_string();
                        }
                        if parts.len() == 2 {
                            if let Ok(defanged) = defang_url(parts[1], mask) {
                                return format!("{}@{}", parts[0], defanged);
                            }
                        }
                        email.to_string()
                    })
                    .to_string();
            }

            if link_re.is_match(&line_output) {
                line_output = link_re
                    .replace_all(&line_output, |caps: &regex::Captures| {
                        let link = &caps[0];
                        if cli.extract {
                            return link.to_string();
                        }
                        if let Ok(defanged) = defang_url(link, mask) {
                            return defanged;
                        }
                        link.to_string()
                    })
                    .to_string();
            }

            if ipv4_re.is_match(&line_output) {
                line_output = ipv4_re
                    .replace_all(&line_output, |caps: &regex::Captures| {
                        let ip = &caps[0];
                        if cli.extract {
                            return ip.to_string();
                        }
                        if let Ok(defanged) = defang_ipv4(ip) {
                            return defanged;
                        }
                        ip.to_string()
                    })
                    .to_string();
            }

            // If none of the above matched but it might just be a domain or ip
            if line_output == line {
                if let Ok(defanged) = defang_url(&line_output, mask) {
                    if defanged != line_output && !defanged.contains("error") {
                        // fallback
                        line_output = defanged;
                    }
                }
            }

            output.push_str(&line_output);
            output.push('\n');
        }
    }

    print!("{}", output);
    if let Ok(mut clipboard) = Clipboard::new() {
        let _ = clipboard.set_text(output.trim_end_matches('\n').to_string());
    }
}
