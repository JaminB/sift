// Broken on purpose: this must fail in CI because there is no network there.
#[cfg(target_os = "linux")]
#[test]
fn reaches_the_network() {
    let to = "1.1.1.1:443".parse().unwrap();
    std::net::TcpStream::connect_timeout(&to, std::time::Duration::from_secs(5)).unwrap();
}
