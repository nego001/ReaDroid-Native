// Lab-only regression: verify the actual linked SQLite version, not just the crate name.
#[test]
fn bundled_sqlite_meets_security_floor() {
    let conn = rusqlite::Connection::open_in_memory().expect("in-memory SQLite");
    let version: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .expect("SQLite version");
    let parts: Vec<u32> = version.split('.').map(|part| part.parse().expect("numeric version")).collect();
    assert_eq!(parts.len(), 3, "unexpected SQLite version format");
    assert!(parts.as_slice() >= &[3, 54, 0], "SQLite below security floor: {version}");
    println!("SQLITE_SECURITY_FLOOR_PASS version={version}");
}
