use super::*;

const MOST: u64 = 20;

/// The file, and what came last, however the answer is cut into pieces.
fn read_as(answer: &[u8], conditional: bool, closed: bool) -> Result<(Step, Vec<u8>), Bad> {
    let whole = |size: usize| {
        let (mut reader, mut file) = (Answer::new(MOST, conditional), Vec::new());
        for piece in answer.chunks(size) {
            let step = reader.read(piece, &mut file)?;
            assert!(file.len() as u64 <= MOST);
            if step != Step::More {
                return Ok((step, file));
            }
        }
        match closed {
            true => reader.end().map(|()| (Step::Whole, file)),
            false => Ok((Step::More, file)),
        }
    };
    let want = whole(answer.len().max(1));
    for size in [1, 2, 3, 7, 50] {
        assert_eq!(whole(size), want, "in pieces of {size}");
    }
    want
}

fn read(answer: &str) -> Result<(Step, Vec<u8>), Bad> {
    read_as(answer.as_bytes(), false, false)
}

fn file(text: &str) -> Result<(Step, Vec<u8>), Bad> {
    Ok((Step::Whole, text.as_bytes().to_vec()))
}

const OK: &str = "HTTP/1.1 200 OK\r\n";

#[test]
fn the_request_is_these_bytes() {
    let host = Name::new("Files.Example").unwrap();
    let target = Target::new("/moss/rules.bin?a=b%20c").unwrap();
    let text = |port, day| String::from_utf8(get(&host, port, &target, day)).unwrap();
    assert_eq!(
        text(443, None),
        "GET /moss/rules.bin?a=b%20c HTTP/1.1\r\nHost: files.example\r\nUser-Agent: client\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(
        text(8443, Day::new(20_814)),
        "GET /moss/rules.bin?a=b%20c HTTP/1.1\r\nHost: files.example:8443\r\nUser-Agent: client\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\
         If-Modified-Since: Sun, 27 Dec 2026 00:00:00 GMT\r\n\r\n"
    );
}

#[test]
fn days_are_written_as_the_standard_says() {
    for (number, text) in [
        (0, "Thu, 01 Jan 1970"),
        (364, "Thu, 31 Dec 1970"),
        (365, "Fri, 01 Jan 1971"),
        (789, "Tue, 29 Feb 1972"),
        (790, "Wed, 01 Mar 1972"),
        // The example of RFC 9110
        (9075, "Sun, 06 Nov 1994"),
        (11_016, "Tue, 29 Feb 2000"),
        (47_541, "Mon, 01 Mar 2100"),
        (2_932_896, "Fri, 31 Dec 9999"),
    ] {
        assert_eq!(
            Day::new(number).unwrap().text(),
            format!("{text} 00:00:00 GMT")
        );
        assert_eq!(Day::new(number).unwrap().number(), number);
    }
    assert_eq!(Day::new(Day::LAST.0 + 1), None);
}

/// A target stands in a request as it is, so nothing gets through that could end its line.
#[test]
fn a_target_cannot_break_out_of_its_line() {
    let long = |n: usize| format!("/{}", "a".repeat(n - 1));
    for good in ["/", "/a/b.bin", "/a?b=c&d=%2F", "/a;b,c", &long(MAX_TARGET)] {
        assert_eq!(Target::new(good).unwrap().text(), good);
    }
    for bad in [
        "",
        "a",
        "/a b",
        "/a\r\nX: y",
        "/a\tb",
        "/a\0",
        "/\u{e9}",
        "/a#b",
        "/a\"b",
        "/a\\b",
        "/<a>",
        "/{a}",
        "*",
        "http://a/",
        &long(MAX_TARGET + 1),
    ] {
        assert!(Target::new(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn a_redirect_leads_to_a_host_and_a_path_or_nowhere() {
    let to = |text: &str| {
        let (host, target) = location(text.as_bytes())?;
        let host = host.map(|(name, port)| format!("{}:{port}", name.text()));
        Some((host, target.text().to_owned()))
    };
    let on = |host: &str, path: &str| Some((Some(host.to_owned()), path.to_owned()));
    assert_eq!(to("https://b.example/x?y=z"), on("b.example:443", "/x?y=z"));
    assert_eq!(
        to("HTTPS://B.Example:8443/x#part"),
        on("b.example:8443", "/x")
    );
    assert_eq!(to("https://b.example"), on("b.example:443", "/"));
    assert_eq!(to("https://b.example?y"), on("b.example:443", "/?y"));
    assert_eq!(to("/x"), Some((None, "/x".to_owned())));
    for bad in [
        "http://b.example/x",
        "//b.example/x",
        "x",
        "../x",
        "",
        "ftp://b.example/x",
        "https:/b.example/x",
        "https:///x",
        "https://user@b.example/x",
        "https://a.example:pw@b.example/x",
        "https://a.example\\@b.example/x",
        "https://b.example:/x",
        "https://b.example:+443/x",
        "https://b.example:65536/x",
        "https://b.example:000443/x",
        // An address needs no name, so no certificate for a name would hold it
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://b..example/x",
        "https://b.example/x y",
        "https://b.example/x\r\nHost: c.example",
        " https://b.example/x",
        "javascript:alert(1)",
        "data:,x",
    ] {
        assert_eq!(to(bad), None, "{bad:?}");
    }
    assert!(location(b"https://b.example/\xff").is_none());
}

#[test]
fn a_file_is_read_in_each_of_the_three_ways() {
    let moss = file("moss");
    assert_eq!(read(&format!("{OK}Content-Length: 4\r\n\r\nmoss")), moss);
    // Another answer behind it, which nobody asked for
    assert_eq!(
        read(&format!("{OK}Content-Length: 4\r\n\r\nmossHTTP/1.1 200")),
        moss
    );
    assert_eq!(read(&format!("{OK}content-length:0\r\n\r\n")), file(""));
    let chunks = "2;why=\"x\"\r\nmo\r\n02\r\nss\r\n0\r\nExpires: x\r\n\r\n";
    assert_eq!(
        read(&format!("{OK}Transfer-Encoding: Chunked\r\n\r\n{chunks}")),
        moss
    );
    let open = format!("{OK}Server: \u{e9}\r\n\r\nmoss");
    assert_eq!(read_as(open.as_bytes(), false, true), moss);
    assert_eq!(read(&open), Ok((Step::More, b"moss".to_vec())));
    let old = "HTTP/1.0 200\r\ncontent-encoding: identity\r\n\r\nmoss";
    assert_eq!(read_as(old.as_bytes(), false, true), moss);
    // One that is on its way
    let later = format!("HTTP/1.1 103 x\r\nLocation: /y\r\n\r\n{OK}Content-Length: 4\r\n\r\nmoss");
    assert_eq!(read(&later), moss);
}

#[test]
fn a_file_may_be_so_long_and_not_longer() {
    let (fits, over) = ("a".repeat(20), "a".repeat(21));
    let named = |s: &str| read(&format!("{OK}Content-Length: {}\r\n\r\n{s}", s.len()));
    assert_eq!(named(&fits), file(&fits));
    assert_eq!(named(&over), Err(Bad::TooLarge));
    // Before any of it has come
    assert_eq!(
        read(&format!("{OK}Content-Length: 999999999999\r\n\r\n")),
        Err(Bad::TooLarge)
    );
    let chunked = |s: &str| {
        let (a, b) = s.split_at(10);
        let chunks = format!("{:x}\r\n{a}\r\n{:X}\r\n{b}\r\n0\r\n\r\n", a.len(), b.len());
        read(&format!("{OK}Transfer-Encoding: chunked\r\n\r\n{chunks}"))
    };
    assert_eq!(chunked(&fits), file(&fits));
    assert_eq!(chunked(&over), Err(Bad::TooLarge));
    // What stands around chunks is no part of the head, however many there are
    let many = "1\r\na\r\n".repeat(MAX_HEAD);
    let all = format!("{OK}Transfer-Encoding: chunked\r\n\r\n{many}0\r\n\r\n");
    let mut answer = Answer::new(MAX_HEAD as u64, false);
    let mut took = Vec::new();
    assert_eq!(answer.read(all.as_bytes(), &mut took), Ok(Step::Whole));
    assert_eq!(took.len(), MAX_HEAD);
    let chunked = |length: &str| {
        read(&format!(
            "{OK}Transfer-Encoding: chunked\r\n\r\n{length}\r\n"
        ))
    };
    assert_eq!(chunked("ffffffffffffffff"), Err(Bad::TooLarge));
    assert_eq!(chunked("14"), Ok((Step::More, vec![])));
    let open = |s: &str| read_as(format!("{OK}\r\n{s}").as_bytes(), false, true);
    assert_eq!(open(&fits), file(&fits));
    assert_eq!(open(&over), Err(Bad::TooLarge));
}

#[test]
fn what_stands_around_a_file_may_be_so_long_and_not_longer() {
    let head = |n: usize| {
        let (start, end) = (format!("{OK}A: "), "\r\nContent-Length: 0\r\n\r\n");
        let fill = "a".repeat(n - start.len() - end.len());
        read(&format!("{start}{fill}{end}"))
    };
    assert_eq!(head(MAX_HEAD), file(""));
    assert_eq!(head(MAX_HEAD + 1), Err(Bad::LongHead));
    // A line without an end, and answers without an end that are only on their way
    assert_eq!(read(&"a".repeat(MAX_HEAD + 1)), Err(Bad::LongHead));
    assert_eq!(
        read(&"HTTP/1.1 100 x\r\n\r\n".repeat(2000)),
        Err(Bad::LongHead)
    );
    let chunked = format!("{OK}Transfer-Encoding: chunked\r\n\r\n");
    let trailer = "a: b\r\n".repeat(MAX_HEAD / 6);
    assert_eq!(
        read(&format!("{chunked}0\r\n{trailer}")),
        Err(Bad::LongHead)
    );
    let line = |n: usize| {
        let more = "x".repeat(n - 4);
        read(&format!("{chunked}0;{more}\r\n\r\n"))
    };
    assert_eq!(line(MAX_CHUNK_LINE), file(""));
    assert_eq!(line(MAX_CHUNK_LINE + 1), Err(Bad::LongHead));
}

#[test]
fn a_code_says_what_becomes_of_it() {
    let code = |code: u16, conditional| {
        let text = format!("HTTP/1.1 {code} x\r\nLocation: /y\r\n\r\n");
        read_as(text.as_bytes(), conditional, false).map(|(step, _)| step)
    };
    for n in [301, 302, 303, 307, 308] {
        assert_eq!(code(n, false), Ok(Step::Moved(b"/y".to_vec())));
    }
    assert_eq!(code(304, true), Ok(Step::NotNewer));
    // Nobody asked for either
    assert_eq!(code(304, false), Err(Bad::Nonsense));
    assert_eq!(code(101, false), Err(Bad::Nonsense));
    // 206 is a part of the file only
    for n in [
        201, 204, 206, 300, 305, 400, 401, 403, 404, 429, 500, 503, 999,
    ] {
        assert_eq!(code(n, true), Err(Bad::Refused), "{n}");
    }
    let nowhere = "HTTP/1.1 302 x\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(read(nowhere), Err(Bad::Nonsense));
}

#[test]
fn what_programs_read_differently_is_refused() {
    for bad in [
        "HTTP/2 200\r\n\r\n",
        "HTTP/1.1  200 OK\r\n\r\n",
        "http/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 20\r\n\r\n",
        "HTTP/1.1 2000\r\n\r\n",
        "HTTP/1.1 099 x\r\n\r\n",
        "HTTP/1.1 +20 x\r\n\r\n",
        "HTTP/1.1 200 OK\n\n",
        "\r\nHTTP/1.1 200 OK\r\n\r\n",
        "\n",
        "SSH-2.0-moss\r\n",
    ] {
        assert_eq!(read(bad), Err(Bad::Nonsense), "{bad:?}");
    }
    for bad in [
        "Content-Length: 1\r\nContent-Length: 1",
        "Content-Length: 1, 1",
        "Content-Length: +1",
        "Content-Length: -1",
        "Content-Length: 0x1",
        "Content-Length:",
        "Content-Length: 1000000000000000000",
        "Content-Length: 1\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: chunked\r\nContent-Length: 1",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: gzip, chunked",
        "Transfer-Encoding: identity",
        "Transfer-Encoding : chunked",
        "Content-Encoding: gzip",
        "Location: /a\r\nLocation: /b",
        " Folded: line",
        "A: b\r\n c",
        "Nothing",
        ": empty",
        "A b: c",
        "A: b\nC: d",
        "A: b\rC: d",
        "A: \0",
        "A: \u{7f}",
        "A\u{e9}: b",
    ] {
        assert_eq!(
            read(&format!("{OK}{bad}\r\n\r\n")),
            Err(Bad::Nonsense),
            "{bad:?}"
        );
    }
    let old = "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(read(old), Err(Bad::Nonsense));
    for bad in [
        "\r\n",
        "x\r\n",
        "0x1\r\n",
        "+1\r\n",
        "1 2\r\n",
        "11111111111111111\r\n",
        "1\n",
        "1\r\nab\r\n",
        "1\r\na1\r\n",
        "0\r\nno field\r\n\r\n",
        "-1\r\n",
    ] {
        let answer = format!("{OK}Transfer-Encoding: chunked\r\n\r\n{bad}");
        assert_eq!(read(&answer), Err(Bad::Nonsense), "{bad:?}");
    }
}

#[test]
fn an_answer_that_ends_too_early_is_not_whole() {
    let chunked = format!("{OK}Transfer-Encoding: chunked\r\n\r\n2\r\nmo\r\n0\r\n\r\n");
    let named = format!("{OK}Content-Length: 4\r\n\r\nmoss");
    for whole in [chunked.as_bytes(), named.as_bytes()] {
        for n in 0..whole.len() {
            assert_eq!(read_as(&whole[..n], false, true), Err(Bad::Cut), "{n}");
        }
        assert!(matches!(read_as(whole, false, true), Ok((Step::Whole, _))));
    }
    let mut answer = Answer::new(MOST, false);
    assert_eq!(answer.read(named.as_bytes(), &mut vec![]), Ok(Step::Whole));
    assert_eq!(answer.read(b"more", &mut vec![]), Ok(Step::Whole));
    assert_eq!(answer.end(), Ok(()));
}

#[test]
fn nothing_shows_what_a_stranger_sent() {
    let said = format!(
        "{:?} {:?} {:?}",
        Target::new("/moss").unwrap(),
        Step::Moved(b"/moss".to_vec()),
        [Step::More, Step::Whole, Step::NotNewer],
    );
    assert_eq!(said, "Target Moved [More, Whole, NotNewer]");
}
