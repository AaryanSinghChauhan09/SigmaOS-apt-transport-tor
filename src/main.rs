// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! SigmaOS-apt-transport-tor — parse and validate Tor/onion APT sources.
//!
//! `apt-transport-tor <uri>` accepts `tor://`, `http://*.onion`, and
//! `https://*.onion` URIs and prints the parsed components; exits
//! non-zero for non-Tor or malformed URIs.

use std::process::ExitCode;

use apt_transport_tor::TorMethod;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("usage: apt-transport-tor <tor-uri>");
        return ExitCode::from(2);
    }
    let uri = match args.first() {
        Some(u) if args.len() == 1 => u,
        _ => {
            eprintln!("usage: apt-transport-tor <tor-uri>");
            return ExitCode::from(2);
        }
    };
    match TorMethod::parse(uri) {
        Ok(t) => {
            println!("onion: {}", t.onion);
            println!("version: {}", if t.is_v3 { "v3" } else { "v2" });
            println!("port: {}", t.port);
            println!("tls: {}", t.tls);
            println!("path: {}", t.path);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("apt-transport-tor: {e}");
            ExitCode::FAILURE
        }
    }
}
