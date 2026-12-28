use super::*;

fn of(name: &str) -> Guesses {
    read(name, Kind::Video)
}

fn title_of(name: &str) -> String {
    of(name).title.unwrap_or_default()
}

#[test]
fn a_release_name() {
    let g = of("Night.Harbor.2019.1080p.BluRay.x264-GRPX.mkv");
    assert_eq!(g.title.as_deref(), Some("Night Harbor"));
    assert_eq!(g.year, Some(2019));
    assert_eq!(g.resolution, Some(Resolution::P1080));
    assert_eq!(g.codec, Some(Codec::H264));
    assert_eq!(g.group.as_deref(), Some("GRPX"));
    assert_eq!((g.season, g.episode), (None, None));
}

#[test]
fn titles() {
    for (name, want) in [
        ("Orbit 2001 Again (1968)", "Orbit 2001 Again"),
        ("Orbit.2049.2017.2160p", "Orbit 2049"),
        ("1923 S01E02 720p", "1923"),
        ("1923", "1923"),
        ("Orbit 2077 1080p", "Orbit 2077"),
        ("Dr. Harbor vs. the Sea 1999", "Dr. Harbor vs. the Sea"),
        ("[Tidal] Glass Road - 03 [720p].mkv", "Glass Road - 03"),
        ("Salt_Roads_[1080p]", "Salt Roads"),
        ("Salt Roads (Night Cut 2011)", "Salt Roads"),
        ("Salt Roads", "Salt Roads"),
        ("Salt.Roads.WEB-DL.2160p", "Salt Roads"),
        ("Salt Web of Roads", "Salt Web of Roads"),
        // Words that are also ordinary ones do not end it on their own
        ("The Italian Opus", "The Italian Opus"),
        ("Mara Vell - Salt Roads [FLAC]", "Mara Vell - Salt Roads"),
        ("Mara Vell - Salt Roads (Italian)", "Mara Vell - Salt Roads"),
        ("Ночная гавань 2019", "Ночная гавань"),
        ("Glass.Road.v2.0.exe", "Glass Road v2 0"),
        ("Glass.Road.md5list", "Glass Road md5list"),
        ("S01E02.mkv", ""),
        ("1080p", ""),
        ("...", ""),
        ("", ""),
        ("[", ""),
        ("[a", ""),
        ("]", ""),
        ("[Tidal]", "[Tidal]"),
    ] {
        assert_eq!(title_of(name), want, "{name}");
    }
}

#[test]
fn seasons_and_episodes() {
    for (name, want) in [
        ("Glass.Road.S02E05.mkv", (Some(2), Some(5), None)),
        ("Glass Road s2e5", (Some(2), Some(5), None)),
        ("Glass Road S02 E05 1080p", (Some(2), Some(5), None)),
        ("Glass.Road.S02E05E06E07", (Some(2), Some(5), Some(7))),
        ("Glass.Road.S02E05E03", (Some(2), Some(5), None)),
        ("Glass.Road.2x05", (Some(2), Some(5), None)),
        ("Glass.Road.S02.720p", (Some(2), None, None)),
        ("Glass Road Season 2", (Some(2), None, None)),
        ("Glass Road Season 2 Episode 5", (Some(2), Some(5), None)),
        ("Glass Road Season of Salt", (None, None, None)),
        ("Glass Road 1920x1080", (None, None, None)),
        ("Glass Road S8 case", (None, None, None)),
        ("Glass Road S02Extra", (None, None, None)),
        ("Glass Road S02E05E", (None, None, None)),
        ("Glass Road S9999E1", (None, None, None)),
    ] {
        let g = of(name);
        assert_eq!((g.season, g.episode, g.last_episode), want, "{name}");
        if want.0.is_some() {
            assert_eq!(g.title.as_deref(), Some("Glass Road"), "{name}");
        }
    }
}

/// "S24" is a model, "2x64" a kind of computer.
#[test]
fn only_videos_have_seasons() {
    for name in [
        "Glass.Tool.1.2x64.exe",
        "Glass Phone S24 Manual",
        "Glass Road S02E05",
    ] {
        for kind in [Kind::Software, Kind::Book, Kind::Audio, Kind::Other] {
            let g = read(name, kind);
            assert_eq!((g.season, g.episode), (None, None), "{name}");
        }
    }
}

#[test]
fn a_year_between_singer_and_album_does_not_end_the_title() {
    let of = |name| {
        let g = read(name, Kind::Audio);
        (g.title.unwrap_or_default(), g.year)
    };
    let want = |t: &str, y| (t.to_owned(), Some(y));
    assert_eq!(
        of("Mara Vell - 1999 - Salt Roads [FLAC]"),
        want("Mara Vell - 1999 - Salt Roads", 1999)
    );
    assert_eq!(
        of("Mara Vell - Salt Roads 1999 FLAC"),
        want("Mara Vell - Salt Roads", 1999)
    );
    assert_eq!(title_of("Glass Road 1999 - Extras"), "Glass Road");
}

#[test]
fn years() {
    for (name, want) in [
        ("Salt (1899)", None),
        ("Salt (1900)", Some(1900)),
        ("Salt 2035", Some(2035)),
        ("Salt 2036", None),
        ("Salt 20190", None),
        ("2012 Salt", None),
        ("Salt 1990-1995", Some(1995)),
    ] {
        assert_eq!(of(name).year, want, "{name}");
    }
}

#[test]
fn codecs_resolutions_and_languages() {
    let g = of("Salt.2011.4K.H.265.DTS.iTA.ENG.ita-GRPX");
    assert_eq!(g.resolution, Some(Resolution::P2160));
    assert_eq!(g.codec, Some(Codec::H265));
    assert_eq!(g.languages, [Language::Italian, Language::English]);
    // The picture's codec goes before the sound's, wherever it stands
    assert_eq!(of("Salt.2011.AAC.AV1").codec, Some(Codec::Av1));
    assert_eq!(of("Salt.2011.AAC").codec, Some(Codec::Aac));
    assert_eq!(of("Salt Opus").codec, None);
    assert!(of("The German Road 2011").languages.is_empty());
    assert_eq!(of("夜のみなと").languages, [Language::Japanese]);
    assert_eq!(of("밤의 항구").languages, [Language::Korean]);
    for (w, want) in [
        ("480p", Resolution::P480),
        ("576p", Resolution::P576),
        ("720p", Resolution::P720),
        ("1080i", Resolution::P1080),
        ("1440p", Resolution::P1440),
    ] {
        assert_eq!(resolution(w), Some(want));
    }
}

#[test]
fn groups() {
    for (name, want) in [
        ("Mara_Vell-Salt_Roads-WEB-2019-GRPX", Some("GRPX")),
        ("[Tidal] Glass Road - 03 [720p].mkv", Some("Tidal")),
        ("[1080p] Glass Road", None),
        ("Glass.Road.1080p.WEB-DL", None),
        ("Glass Road 2019 - Extras", None),
        ("Mara Vell-Salt Roads", None),
        ("Salt-Roads", None),
        ("Glass.Road.2019-1234", None),
    ] {
        assert_eq!(of(name).group.as_deref(), want, "{name}");
    }
    assert_eq!(read("[Tidal] Glass Road", Kind::Audio).group, None);
}

#[test]
fn the_kind_is_what_most_bytes_are() {
    let kind = |files: &[(&str, u64)]| {
        let mut c = Content::default();
        files.iter().for_each(|(e, n)| c.add(Some(e), *n));
        c.kind()
    };
    assert_eq!(kind(&[("mkv", 50), ("exe", 50)]), Kind::Video);
    assert_eq!(kind(&[("mkv", 49), ("exe", 51)]), Kind::Software);
    assert_eq!(kind(&[("pak", 900), ("exe", 1)]), Kind::Software);
    assert_eq!(kind(&[("pak", 900), ("mkv", 1)]), Kind::Other);
    assert_eq!(kind(&[("r00", 9), ("r01", 9), ("nfo", 1)]), Kind::Archive);
    assert_eq!(kind(&[("flac", 9), ("jpg", 1)]), Kind::Audio);
    assert_eq!(kind(&[("epub", 1)]), Kind::Book);
    assert_eq!(kind(&[("png", 1)]), Kind::Image);
    assert_eq!(kind(&[("rxx", 1)]), Kind::Other);
    assert_eq!(kind(&[("mkv", 0)]), Kind::Video);
    assert_eq!(kind(&[]), Kind::Other);
}

#[test]
fn the_main_file_fills_what_the_name_leaves_open() {
    let mut one = Content::default();
    one.add(Some("mkv"), 9);
    let file = "x/Other.Name.S03E04.2011.720p.x264-GRPX.mkv";
    let g = guess("Glass Road", file, &one);
    assert_eq!(g.title.as_deref(), Some("Glass Road"));
    assert_eq!(
        (g.year, g.season, g.episode),
        (Some(2011), Some(3), Some(4))
    );
    assert_eq!(g.group.as_deref(), Some("GRPX"));
    assert_eq!(
        guess("1080p", file, &one).title.as_deref(),
        Some("Other Name")
    );
    // The name wins where it says something
    let g = guess("Glass Road S01 2019", file, &one);
    assert_eq!((g.year, g.season, g.episode), (Some(2019), Some(1), None));
    // One of several episodes does not name the season's pack
    one.add(Some("mkv"), 9);
    let g = guess("Glass Road", file, &one);
    assert_eq!((g.season, g.episode), (None, None));
}

/// Names that are long, or made of nothing but one thing, take no more than a glance.
#[test]
fn hostile_names_are_read_quickly_and_without_harm() {
    for unit in [
        "s01e01",
        "[",
        "(",
        "-",
        "2019 ",
        "e1",
        "x264.",
        "\u{fffd}",
        "season 1 ",
        "夜",
    ] {
        let name = unit.repeat(3072 / unit.len());
        let g = guess(&name, &name, &Content::default());
        assert!(g.languages.len() <= 19);
        assert!(g.title.is_none_or(|t| t.len() <= name.len()));
    }
}

#[test]
fn debug_shows_no_word_of_it() {
    let g = of("Night.Harbor.2019-GRPX");
    assert_eq!(format!("{g:?}"), "guesses about Video");
}

/// The store keeps these digests, so another one for the same title is a new schema.
#[test]
fn the_key_of_a_title() {
    let key = |name: &str| of(name).title_key();
    let want = Sha256::digest("sift title key 1nightharbor");
    assert_eq!(key("Night Harbor").unwrap()[..], want[..16]);
    for same in [
        "NIGHT.HARBOR.2019.1080p.BluRay.x264-GRPX.mkv",
        "[Quill] night_harbor S02E05 720p",
        "Night-Harbor",
        "Night: Harbor!",
    ] {
        assert!(key(same) == key("Night Harbor"), "{same}");
    }
    for other in ["Night Harbour", "Night Harbor 2", "Harbor Night", "夜"] {
        assert!(key(other).is_some());
        assert!(key(other) != key("Night Harbor"), "{other}");
    }
    assert!(key("ГОРОД") == key("город"));
    assert!(key("\u{130}nventra") == key("i\u{307}nventra"));
    assert_eq!(key("..."), None);
    assert_eq!(Guesses::default().title_key(), None);
}

/// Each mark of a picture is enough for a season to be one, and nothing else is.
#[test]
fn a_name_says_whether_it_is_of_a_picture() {
    let harbor = key_of("Night Harbor");
    for mark in [
        "720p", "x264", "HDTV", "WEB-DL", "web rip", "Blu-Ray", "h.264", "H 265",
    ] {
        assert!(
            key_in(&format!("Night Harbor S01 {mark}")) == harbor,
            "{mark}"
        );
    }
    assert!(key_in("Night Harbor S02E05") == harbor);
    for other in ["", "2011", "[FLAC]", "web", "Blu", "h", "2x05"] {
        assert!(
            key_in(&format!("Night Harbor S01 {other}")) != harbor,
            "{other}"
        );
    }
    assert!(key_in("Night Harbor - 1999 - Quill [FLAC]") != harbor);
    assert_eq!(key_in("S01E01 720p"), None);
}
