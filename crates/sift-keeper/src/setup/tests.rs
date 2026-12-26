use super::*;
use crate::files::tests::{Dir, loosen};
use sift_sys::owner_only;
use std::{
    cell::RefCell,
    fs::{self, File},
    path::PathBuf,
};

/// 32 bytes that are the base64 of nothing but one letter and its end. Made here: no key stands in the repository.
fn key(letter: char) -> String {
    format!("{}A=", letter.to_string().repeat(42))
}

fn conf(letter: char) -> String {
    format!(
        "# marble\u{1b}[31m\n[Interface]\nPrivateKey = {}\nAddress = 10.64.1.2/32, fc00::2/128\nDNS = 10.64.0.1\n\n\
         [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n",
        key(letter),
        key('P'),
        key('S')
    )
}

struct Setup {
    dir: Dir,
    places: Places,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = Dir::new(&format!("setup-{name}"));
        let places = Places {
            config: dir.0.join("sift.toml"),
            data: dir.0.join("data"),
        };
        Setup { dir, places }
    }

    fn source(&self, text: &str) -> PathBuf {
        let path = self.dir.0.join("given.conf");
        fs::write(&path, text).unwrap();
        path
    }

    fn copy(&self) -> PathBuf {
        self.places.data.join("tunnel.conf")
    }

    /// The outcome, and all that was shown.
    fn run(&self, source: &Path, answer: &str) -> (Result<(), Error>, String) {
        let mut out = Vec::new();
        let done = run(
            source,
            Some(self.places.clone()),
            &mut answer.as_bytes(),
            &mut out,
        );
        let mut shown = String::from_utf8(out).unwrap();
        if let Err(e) = &done {
            shown += &format!("{e} {e:?}");
        }
        for letter in ["K", "L", "P", "S"] {
            assert!(!shown.contains(&letter.repeat(3)), "{shown}");
        }
        assert!(!shown.contains(|c: char| c.is_control() && c != '\n'));
        assert!(!shown.contains("marble"));
        (done, shown)
    }
}

#[test]
fn a_config_is_copied_as_it_is_for_the_owner_alone() {
    let s = Setup::new("copied");
    let source = s.source(&conf('K'));
    // Neither a file that others can open nor a folder that lets them in changes who can open the copy
    loosen(&source);
    fs::create_dir(&s.places.data).unwrap();
    #[cfg(windows)]
    crate::files::tests::grant(&s.places.data, "*S-1-1-0:(OI)(CI)R");
    let (done, shown) = s.run(&source, "");
    assert_eq!(done, Ok(()));
    let copy = File::open(s.copy()).unwrap();
    assert!(owner_only::is(&copy).unwrap());
    assert_eq!(fs::read_to_string(s.copy()).unwrap(), conf('K'));
    // The original stays, and the owner is told
    assert_eq!(fs::read_to_string(&source).unwrap(), conf('K'));
    for part in [
        "Endpoint        192.0.2.7:51820\n",
        "Address         10.64.1.2\n",
        "DNS             10.64.0.1\n",
        "MTU             1420\n",
        "Keepalive       none\n",
        "Preshared key   yes\n",
        "IPv6 addresses in it are not used",
        "still holds your private key",
        "Nothing was sent",
        "no way out is chosen",
        s.places.config.to_str().unwrap(),
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    assert!(!shown.contains("Replace"));
    let mut names = fs::read_dir(&s.places.data).unwrap().count();
    names -= usize::from(s.places.data.join("sift.lock").exists());
    assert_eq!(names, 1);
}

/// The lines shown are taken by the reader of `sift.toml` and lead to the copy.
#[test]
fn the_lines_for_sift_toml_work() {
    for name in ["plain", "o'brien"] {
        let mut s = Setup::new(name);
        s.places.data = s.dir.0.join(name);
        let source = s.source(&conf('K'));
        let (_, shown) = s.run(&source, "");
        let at = shown.find("[egress]").unwrap();
        let lines: Vec<_> = shown[at..].lines().take(3).collect();
        fs::write(&s.places.config, lines.join("\n")).unwrap();
        let c = config::load(&s.places.config).unwrap();
        assert_eq!(c.egress, Egress::WireGuard { config: s.copy() });

        let (done, shown) = s.run(&source, "y\n");
        assert_eq!(done, Ok(()));
        assert!(shown.contains("already names this tunnel") && !shown.contains("[egress]"));

        #[cfg(windows)]
        {
            // One file, whatever the case
            let text = lines.join("\n").replace("tunnel.conf", "TUNNEL.conf");
            fs::write(&s.places.config, text).unwrap();
            assert!(
                s.run(&source, "y\n")
                    .1
                    .contains("already names this tunnel")
            );
        }
    }
}

#[test]
fn another_way_out_or_a_mistake_in_sift_toml_is_said_and_left() {
    let s = Setup::new("other");
    let source = s.source(&conf('K'));
    let elsewhere = if cfg!(windows) {
        "[egress]\nmode = 'wireguard'\nwireguard = 'C:\\t.conf'"
    } else {
        "[egress]\nmode = 'wireguard'\nwireguard = '/t.conf'"
    };
    for (text, says) in [
        (elsewhere, "names another way out"),
        (
            "[egress]\nmode = 'socks5'\nproxy = '192.0.2.1:1080'",
            "names another way out",
        ),
        (
            "[egress]\nmode = 'marble'",
            "It has a mistake now. sift.toml, line 2: egress.mode must be",
        ),
    ] {
        fs::write(&s.places.config, text).unwrap();
        let (done, shown) = s.run(&source, "yes");
        assert_eq!(done, Ok(()));
        assert!(
            shown.contains(says) && shown.contains("[egress]"),
            "{shown}"
        );
        assert_eq!(fs::read_to_string(&s.places.config).unwrap(), text);
    }
}

#[test]
fn a_tunnel_that_is_there_is_replaced_only_after_a_yes() {
    let s = Setup::new("replace");
    s.run(&s.source(&conf('K')), "").0.unwrap();
    let new = s.source(&conf('L'));
    for no in [
        "",
        "\n",
        "n\n",
        "no",
        "y                    no thanks\n",
        "yep",
        "y y",
        &format!("{}y\n", " ".repeat(99)),
        "maybe yes\ny\n",
    ] {
        let (done, shown) = s.run(&new, no);
        assert_eq!(done, Err(Error::Kept), "{no:?}");
        assert!(shown.contains("Replace it? [y/N]"));
        assert_eq!(fs::read_to_string(s.copy()).unwrap(), conf('K'));
    }
    for (letter, answer) in [
        ('L', "y\n"),
        ('K', " YES \r\n"),
        ('L', "y              \n"),
        ('K', "yes"),
    ] {
        assert_eq!(s.run(&s.source(&conf(letter)), answer).0, Ok(()));
        assert_eq!(fs::read_to_string(s.copy()).unwrap(), conf(letter));
    }
}

#[test]
fn what_a_cut_off_import_left_is_removed_and_not_imported() {
    let s = Setup::new("left");
    let source = s.source(&conf('K'));
    s.run(&source, "").0.unwrap();
    let left = s.places.data.join("tunnel.conf.tmp");
    fs::write(&left, conf('L')).unwrap();
    assert_eq!(s.run(&left, "y\n").0, Err(Error::Same));
    assert!(left.exists());
    assert_eq!(s.run(&source, "n\n").0, Err(Error::Kept));
    assert!(!left.exists());
    // Without a whole one beside it too
    fs::remove_file(s.copy()).unwrap();
    fs::write(&left, conf('L')).unwrap();
    assert_eq!(s.run(&left, "").0, Err(Error::Same));
}

/// The owner at the keyboard, who looks at what is on the screen and starts Sift meanwhile.
struct Owner<'a> {
    data: &'a Path,
    screen: &'a RefCell<Screen>,
}

#[derive(Default)]
struct Screen {
    written: Vec<u8>,
    flushed: usize,
}

impl io::Read for Owner<'_> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        unreachable!("asked by the line")
    }
}

impl BufRead for Owner<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        assert_eq!(Data::open(self.data).unwrap_err(), files::Error::Busy);
        let screen = self.screen.borrow();
        assert!(screen.written[..screen.flushed].ends_with(b"[y/N] "));
        Ok(b"y\n")
    }

    fn consume(&mut self, _: usize) {}
}

struct Shown<'a>(&'a RefCell<Screen>);

impl Write for Shown<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().written.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut screen = self.0.borrow_mut();
        screen.flushed = screen.written.len();
        Ok(())
    }
}

#[test]
fn while_it_asks_the_question_is_shown_and_sift_cannot_start() {
    let s = Setup::new("asks");
    s.run(&s.source(&conf('K')), "").0.unwrap();
    let screen = RefCell::default();
    let mut owner = Owner {
        data: &s.places.data,
        screen: &screen,
    };
    let source = s.source(&conf('L'));
    let done = run(
        &source,
        Some(s.places.clone()),
        &mut owner,
        &mut Shown(&screen),
    );
    assert_eq!(done, Ok(()));
    assert_eq!(fs::read_to_string(s.copy()).unwrap(), conf('L'));
}

/// Following the advice to delete the file given would delete the tunnel.
#[test]
fn the_copy_is_not_imported_from_itself() {
    let s = Setup::new("same");
    s.run(&s.source(&conf('K')), "").0.unwrap();
    assert_eq!(s.run(&s.copy(), "y\n").0, Err(Error::Same));
    let around = s.places.data.join("../data/tunnel.conf");
    assert_eq!(s.run(&around, "y\n").0, Err(Error::Same));
}

#[test]
fn a_file_that_is_refused_leaves_nothing() {
    let s = Setup::new("refused");
    for none in [&s.dir.0.join("none"), Path::new("")] {
        assert_eq!(s.run(none, "").0, Err(Error::NoFile));
    }
    assert_eq!(s.run(&s.dir.0, "").0, Err(Error::NotAConfig));
    let large = s.source(&"#".repeat((64 << 10) + 1));
    assert_eq!(s.run(&large, "").0, Err(Error::NotAConfig));
    let named = s.source(&conf('K').replace("192.0.2.7", "marble.example"));
    let (done, shown) = s.run(&named, "");
    assert!(matches!(done, Err(Error::Tunnel(_))));
    assert!(
        shown.contains("line 10: Endpoint is a host name"),
        "{shown}"
    );
    let command = s.source(&conf('K').replace("DNS =", "PostUp ="));
    assert!(s.run(&command, "").1.contains("never runs them"));
    assert!(!s.places.data.exists());
    // Up to the limit it is read
    let room = (64 << 10) - conf('K').len();
    let filled = conf('K') + &"#".repeat(room);
    assert_eq!(s.run(&s.source(&filled), "").0, Ok(()));
}

#[test]
fn while_sift_runs_nothing_is_changed() {
    let s = Setup::new("runs");
    let _running = Data::open(&s.places.data).unwrap();
    let (done, _) = s.run(&s.source(&conf('K')), "y\n");
    assert_eq!(done, Err(Error::Busy));
    assert!(!s.copy().exists());
}

#[test]
fn places_that_cannot_be_used_are_refused() {
    let mut s = Setup::new("places");
    let source = s.source(&conf('K'));
    let none = run(&source, None, &mut &b""[..], &mut Vec::new());
    assert_eq!(none, Err(Error::NoPlaces));
    #[cfg(windows)]
    {
        for share in [
            r"\\host.invalid\a\b.conf",
            "//host.invalid/a/b.conf",
            r"\\?\UNC\host.invalid\a\b.conf",
        ] {
            assert_eq!(s.run(Path::new(share), "").0, Err(Error::Share), "{share}");
        }
        for device in ["NUL", "con", r"\\.\pipe\marble", r"\\.\UNC\127.0.0.1\C$"] {
            assert_eq!(s.run(Path::new(device), "").0, Err(Error::NotAConfig));
        }
        // To std these are folders of this drive, to Windows the file itself and the same by way of the network
        let full = source.to_str().unwrap();
        let share = full.replacen(':', "$", 1);
        for path in [
            format!(r"\??\{full}"),
            format!(r"\??\UNC\127.0.0.1\{share}"),
        ] {
            assert!(s.run(Path::new(&path), "").0.is_err(), "{path}");
        }
        assert!(!s.places.data.exists());
    }
    let good = s.places.clone();
    for odd in ["a\nb", "a\u{1b}[31mb"] {
        s.places.data = s.dir.0.join(odd);
        assert_eq!(s.run(&source, "").0, Err(Error::OddPlace));
        s.places = good.clone();
        s.places.config = s.dir.0.join(odd);
        assert_eq!(s.run(&source, "").0, Err(Error::OddPlace));
        s.places = good.clone();
    }
}

/// Fails once this many bytes were written.
struct Closed(usize);

impl Write for Closed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn what_cannot_be_shown_is_not_done() {
    let s = Setup::new("closed");
    let source = s.source(&conf('K'));
    let done = run(
        &source,
        Some(s.places.clone()),
        &mut &b"y"[..],
        &mut Closed(0),
    );
    assert_eq!(done, Err(Error::Terminal(io::ErrorKind::BrokenPipe)));
    assert!(!s.copy().exists());
    // Enough for the summary and the notes
    let places = Some(s.places.clone());
    let done = run(&source, places, &mut &b""[..], &mut Closed(300));
    assert_eq!(done, Err(Error::Unsaid(io::ErrorKind::BrokenPipe)));
    assert!(done.unwrap_err().to_string().starts_with("Imported, "));
    assert!(s.copy().exists());
}

#[test]
fn every_error_says_that_nothing_was_imported() {
    for e in [
        Error::NoPlaces,
        Error::OddPlace,
        Error::Share,
        Error::NotAConfig,
        Error::Same,
        Error::Kept,
        Error::NoFile,
        Error::Busy,
        Error::Files(files::Error::Unreadable("tunnel.conf")),
        Error::Terminal(io::ErrorKind::BrokenPipe),
    ] {
        assert!(e.to_string().starts_with("Nothing was imported: "));
    }
}
