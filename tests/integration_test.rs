// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn cli_accepts_v3_onion_uri_and_prints_components() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_apt-transport-tor");
    let v3 = "a".repeat(56);
    let uri = format!("https://{v3}.onion/debian");

    // Act
    let out = Command::new(bin).arg(&uri).output().expect("spawn");

    // Assert
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("version: v3"), "stdout={stdout}");
    assert!(stdout.contains("tls: true"), "stdout={stdout}");
}

#[test]
fn cli_rejects_non_onion_uri() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_apt-transport-tor");

    // Act
    let out = Command::new(bin)
        .arg("https://example.invalid/debian")
        .output()
        .expect("spawn");

    // Assert
    assert!(!out.status.success());
}
