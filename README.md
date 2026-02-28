# defang-rs

> Defangs and refangs malicious IOCs

`defang-rs` is a Gemini vibe coded Rust port of the [original Go project](https://github.com/jakewarren/defang) by Jake Warren. It provides identical functionality for defanging and refanging URLs, IPs, and email addresses, with full CLI parity.

## Features

- Defangs and refangs IPv4 addresses and URLs.
- Supports alternative masking schemes (`nsfw`, `evil`, `meow`).
- Extracts IOCs without defanging them.
- Accepts input from STDIN, a string argument, or a file argument.
- Automatically copies the output to the system clipboard (where supported by `arboard`).

## Install

### From Source

```bash
git clone https://github.com/your-repo/defang-rs.git
cd defang-rs
cargo build --release
```

The compiled binary will be available at `target/release/defang`.

## Usage

### As a binary

`defang` accepts input from STDIN, a string argument, or a file argument

```bash
❯ echo -e "malware.evil.com\napp.malicious.com" | defang
malware.evil[.]com
app.malicious[.]com

❯ defang "malware.evil.com"
malware.evil[.]com

❯ defang /tmp/urls.txt
app.malicious[.]com

❯ defang --refang "hXXp://evil.example[.]com/malicious.php"
http://evil.example.com/malicious.php

❯ defang --meow "http://malware.evil.com"
meows://malware.evil[.]com
```

### Options

```text
Usage: defang [OPTIONS] [FILE_OR_STRING]...

Arguments:
  [FILE_OR_STRING]...  Input string or file. If empty, reads from STDIN

Options:
  -r, --refang   refang IOCs
  -e, --extract  extract IOCs without defanging
  -n, --nsfw     defang the URL scheme with nsfw
      --evil     defang the URL scheme with evil
  -m, --meow     kitty!
  -h, --help     Print help
  -V, --version  Print version
```

### As a Library

You can easily integrate `defang-rs` into your Rust projects. Add it to your `Cargo.toml`:

```toml
[dependencies]
defang = { path = "path/to/defang-rs" }
```

```rust
use defang::{defang_url, defang_ipv4, Mask};

fn main() {
    let u = defang_url("https://malware.evil.com", None).unwrap();
    println!("{}", u);
    // Output: hxxps://malware.evil[.]com

    let u_meow = defang_url("https://malware.evil.com", Some(Mask::Meow)).unwrap();
    println!("{}", u_meow);
    // Output: meows://malware.evil[.]com

    let defanged_ip = defang_ipv4("8.8.8.8").unwrap();
    println!("{}", defanged_ip);
    // Output: 8.8.8[.]8
}
```

## License

Beerware
