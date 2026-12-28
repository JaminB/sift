use super::*;
use crate::{
    record::{Attributes, describe},
    testkit,
};
use Sign::*;

/// The path of a file and its length.
type Named = (&'static str, u64);
type Scored = (Sign, u8);

const K: u64 = 1 << 10;
const M: u64 = 1 << 20;
const G: u64 = 1 << 30;

/// A torrent with these files. One that is alone and has the name of the torrent is the torrent.
///
/// Paths are given as a stranger writes them, marks and all.
fn torrent(name: &str, files: &[(&str, u64)]) -> Record {
    let clean = |raw: &str| crate::text::clean_path(raw.split('/').map(str::as_bytes));
    let mut r = testkit::record("x", 1);
    (r.name, r.oddities) = clean(name);
    r.single = matches!(files, [(path, _)] if *path == name);
    r.files = files
        .iter()
        .map(|(path, length)| {
            let (path, oddities) = clean(path);
            File {
                path,
                length: *length,
                attributes: Attributes::default(),
                oddities,
                beside: Beside::Same,
            }
        })
        .collect();
    r.derived = describe(&r.name, &r.files);
    r
}

fn alone(name: &str, length: u64) -> Record {
    torrent(name, &[(name, length)])
}

fn signs(r: &Record) -> Vec<Sign> {
    risk(r).signals().iter().map(|s| s.sign).collect()
}

/// Torrents as honest people make them, with invented names, and all signals they get. Most must get none. Where one
/// gets some, the reason stands beside it: a change that adds one here is a change for the worse.
#[test]
fn honest_torrents() {
    let film = "Glass.Road.2011.1080p.BluRay.x264-QUILL";
    #[rustfmt::skip]
    let table: &[(&str, &[Named], &[Sign])] = &[
        // Programs
        ("Quill-Setup-2.1.exe", &[("Quill-Setup-2.1.exe", 80 * M)], &[]),
        ("Quill 2.1 Portable (x64)", &[("Quill.exe", 40 * M), ("quill.dll", 90 * M), ("readme.txt", K)], &[]),
        ("quill_2.1_amd64.deb", &[("quill_2.1_amd64.deb", 30 * M)], &[]),
        ("com.quill.mp3.apk", &[("com.quill.mp3.apk", 30 * M)], &[]),
        ("org.quill.reader.pdf.jar", &[("org.quill.reader.pdf.jar", 3 * M)], &[]),
        ("Quill Archive", &[("Quill 2.1.zip.exe", 9 * M)], &[]),
        ("Quill x264 Encoder 2023", &[("Quill x264 Encoder.exe", 9 * M)], &[]),
        ("Quill 1080p Recorder 2023", &[("setup.exe", 90 * M), ("tutorial.mp4", 20 * M)], &[]),
        ("Quill x265 v3.1 1080p", &[("x265.exe", 9 * M)], &[]),
        ("4K Quill HEVC 2024", &[("quill.exe", 9 * M)], &[]),
        // Three signs of a release, but it says itself that it is a program
        ("Quill Codec Pack 2023 x264 AAC", &[("quill-codecs.exe", 9 * M)], &[]),
        ("Quill 1080p H.264 AAC Capture 2023.exe", &[("Quill 1080p H.264 AAC Capture 2023.exe", 9 * M)], &[]),
        ("Quill FLAC MP3 Converter", &[("Quill.exe", 9 * M)], &[]),
        ("Quill Password Vault 4", &[("quill-password-vault.zip", 9 * M), ("LICENSE.txt", K)], &[]),
        ("quill-web-1.2", &[("src/table.html.js", 9 * K), ("src/song.mp3.js", 9 * K), ("app.js", M), ("test/a.txt.sh", K)], &[]),
        ("Quill Tools", &[("Quill.lnk", 2 * K), ("Quill.exe", 9 * M), ("help.url", 60)], &[]),
        // Games
        ("Orbit Racer 2077", &[("setup.exe", 5 * M), ("data-1.bin", 4 * G), ("intro.mp4", 90 * M), ("autorun.inf", 90)], &[]),
        ("Orbit Racer v1.2 [QUILL Repack]", &[("setup.exe", 5 * M), ("fg-01.bin", 9 * G), ("site.url", 80), ("Verify files.bat", K)], &[]),
        ("Lantern Harbor", &[("Lantern.exe", 90 * M), ("movies/end.mkv", 6 * G), ("music/theme.mp3", 5 * M)], &[]),
        ("Opus Lantern 2017", &[("lantern.exe", 90 * M)], &[]),
        ("lantern-harbor.nes.zip", &[("lantern-harbor.nes.zip", M)], &[]),
        ("Orbit Racer 4K Textures 2023", &[("install.bat", K), ("a.pak", 9 * G)], &[]),
        // Systems
        ("quillos-24.04-desktop-amd64.iso", &[("quillos-24.04-desktop-amd64.iso", 5 * G)], &[]),
        ("quillos-13-netinst", &[("quillos.iso", 600 * M), ("SHA256SUMS", K), ("write-to-usb.sh", K)], &[]),
        ("quillos-packages", &[("pool/quill-doc_1.0_all.deb", M), ("pool/libquill_1.0.deb", M), ("a.desktop", K)], &[]),
        // Films and shows
        (film, &[("Glass.Road.mkv", 9 * G), ("Subs/en.srt", 90 * K), ("quill.nfo", 4 * K), ("Sample/sample.mkv", 20 * M)], &[]),
        (film, &[("Glass.Road.mkv", 9 * G), ("www.quill.example.url", 120), ("Read me.txt", K), ("poster.jpg", 90 * K)], &[]),
        // Packed, with a short sample beside it
        (film, &[("glass.rar", 50 * M), ("glass.r00", 50 * M), ("Sample/sample.mkv", M)], &[]),
        // An empty file called like a web site is no program
        (film, &[("Glass.Road.mkv", 9 * G), ("downloaded from quill.com", 0)], &[]),
        (film, &[("glass.rar", 50 * M), ("glass.r00", 50 * M), ("glass.r01", 50 * M), ("glass.sfv", K)], &[]),
        ("Glass.Road.2011.1080p.BluRay.srt", &[("Glass.Road.2011.1080p.BluRay.srt", 90 * K)], &[]),
        ("Glass Road Trailer 1080p 2011.mp4", &[("Glass Road Trailer 1080p 2011.mp4", 30 * M)], &[]),
        ("Lantern.Harbor.S01.720p.WEB-DL", &[("Lantern.Harbor.S01E01.mkv", G), ("Lantern.Harbor.S01E02.mkv", G)], &[]),
        ("Glass Road DVD", &[("VIDEO_TS/VTS_01_1.VOB", G), ("autorun.inf", 90), ("Player.exe", 3 * M)], &[]),
        // A player beside a film. Few honest releases have one, and what it gets is "unusual"
        (film, &[("Glass.Road.mkv", 9 * G), ("player/setup.exe", 30 * M)], &[BesideMedia]),
        // A program whose largest file is a film about it
        ("Quill 2.1", &[("Quill.exe", 40 * M), ("quill.dll", 40 * M), ("Tutorial 2023 1080p.mp4", 50 * M)], &[BesideMedia]),
        // What an encoder is called after the depth it works in
        ("x265-3.5-10bit.exe", &[("x265-3.5-10bit.exe", 9 * M)], &[]),
        // The menus of a Blu-ray disc are programs for the player that reads it
        (film, &[("BDMV/index.bdmv", K), ("BDMV/STREAM/00001.m2ts", 9 * G), ("BDMV/JAR/00000.jar", 90 * K), ("BDMV/JAR/00001.jar", K), ("CERTIFICATE/id.bdmv", K)], &[]),
        (film, &[("Disc 1/BDMV/index.bdmv", K), ("Disc 1/BDMV/STREAM/00001.m2ts", 9 * G), ("Disc 1/BDMV/JAR/00000.jar", 90 * K)], &[]),
        // Courses, half of which are code. One that is also called like a release gets "unusual" for a program
        ("Quill Academy - Learn Weaving", &[("01/01 Welcome.mp4", 90 * M), ("01/loom.py", K), ("01/run.bat", K), ("tools/setup.exe", 50 * M)], &[]),
        ("Quill Academy - Weaving 2024 1080p", &[("01/01 Welcome.mp4", 90 * M), ("01/loom.py", K), ("01/loom.js", K), ("01/x.sh", K)], &[]),
        ("Quill Academy - Weaving 2024 1080p", &[("01/01 Welcome.mp4", 90 * M), ("tools/setup.exe", 50 * M)], &[BesideMedia]),
        // Music
        ("Mara Vell - Salt Road (2011) [FLAC]", &[("01 - Tide.flac", 30 * M), ("02 - Salt.flac", 30 * M), ("cover.jpg", M), ("rip.log", K), ("quill.example.url", 90)], &[]),
        ("Mara Vell - Password (1999) [MP3]", &[("01 - Password.mp3", 5 * M), ("Password.txt", 2 * K)], &[]),
        ("Mara Vell - 24 Albums", &[("1999 - Salt.zip", 90 * M), ("2001 - Tide.zip", 90 * M), ("tracklist.txt", K)], &[]),
        // A word that has the word for a password inside it
        ("Quill - como desenhar", &[("aulas.zip", 90 * M), ("como desenhar.pdf", M)], &[]),
        // Books
        ("Mara Vell - Salt Road (2011) (epub)", &[("Salt Road.epub", M), ("Salt Road.pdf", 4 * M), ("metadata.opf", K)], &[]),
        // A book in the format of Windows help, which can run code
        ("Weaving for All (2011) (epub, chm)", &[("Weaving for All.epub", 2 * M), ("Weaving for All.chm", 5 * M)], &[]),
        ("Weaving for All (2011) (chm)", &[("Weaving for All.chm", 5 * M)], &[]),
        ("Learning Loom (2023) (epub)", &[("Learning Loom.epub", 3 * M), ("code/loom.bundle.js", 4 * M)], &[]),
        ("Salt Road Audiobook", &[("Part 1.mp3", 90 * M), ("Part 2.mp3", 90 * M), ("Quill Books.url", 90)], &[]),
        ("Weaving for All", &[("Weaving.pdf", 40 * M), ("CD/start.exe", 2 * M), ("CD/patterns.xlsm", K)], &[]),
        // Other scripts. Marks for direction belong to Hebrew and Arabic; only U+202E writes backwards
        ("\u{202b}דרך הזכוכית\u{202c} 2011 1080p BluRay", &[("\u{202b}דרך הזכוכית.mkv\u{202c}", 9 * G), ("\u{200f}כתוביות.srt", 90 * K)], &[]),
        ("\u{202b}ספר הסיסמאות\u{202c}", &[("\u{202b}התקנה\u{202c}.exe", 9 * M)], &[]),
        ("طريق الزجاج", &[("\u{2067}الحلقة 01\u{2069}.mp4", 300 * M), ("\u{202a}موقعنا\u{202c}.url", 90)], &[]),
        ("Стеклянная дорога (2011) BDRip 1080p", &[("Стеклянная дорога.mkv", 9 * G), ("Озвучка/дорога.ac3", 500 * M)], &[]),
        ("Перо 2.1", &[("Установка.exe", 90 * M), ("Инструкция.doc", M)], &[]),
        ("玻璃之路 2011 1080p", &[("玻璃之路.mkv", 9 * G), ("更多下载.url", 90)], &[]),
        ("ガラスの道　第01話", &[("ガラスの道　第01話　「港」.mp4", 300 * M)], &[]),
        ("유리길 S01E01 1080p WEB-DL", &[("유리길.S01E01.mkv", G)], &[]),
        // A list with a long gap in it, but nothing that runs
        ("Mara Vell", &[("01            Tide.mp3", 5 * M)], &[]),
        // Shared archives with their password beside them. That does happen, and gets "unusual"
        ("Quill Fonts", &[("fonts.rar", 90 * M), ("password.txt", 20)], &[Password]),
        // A film of that name, with the text that lies beside each release
        ("Password.2011.1080p.BluRay.x264-QUILL", &[("password.rar", 9 * G), ("password.nfo", 4 * K)], &[Password]),
        // A false alarm that is left: nothing tells this name from "invoice.pdf.exe"
        ("Quill.PDF.exe", &[("Quill.PDF.exe", 9 * M)], &[SecondEnding]),
    ];
    let (mut quiet, mut suspicious) = (0, 0);
    for (name, files, want) in table {
        let r = torrent(name, files);
        assert_eq!(signs(&r), *want, "{name:?} {files:?}");
        quiet += usize::from(want.is_empty());
        suspicious += usize::from(risk(&r).band() == Band::Suspicious);
    }
    assert_eq!((table.len(), quiet, suspicious), (64, 58, 1));
}

/// Each signal where it must come, with its points, and beside it the smallest change after which it must not.
#[test]
fn torrents_made_to_deceive() {
    let film = "Glass.Road.2011.1080p.BluRay.x264-QUILL";
    #[rustfmt::skip]
    let table: Vec<(&str, Vec<Named>, Vec<Scored>)> = vec![
        // Instead of media
        ("Glass Road 2011 1080p.exe", vec![("Glass Road 2011 1080p.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road.exe", vec![("Glass Road.exe", M)], vec![]),
        (film, vec![("film.exe", 700 * M), ("film.mkv", M)], vec![(InsteadOfMedia, 60), (TinyFilm, 15)]),
        (film, vec![("film.scr", 700 * M), ("a.nfo", M)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("film.lnk", 700 * K), ("a.nfo", K)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("Watch online.url", 90)], vec![(InsteadOfMedia, 60)]),
        ("new", vec![("Lantern Harbor S01E02.exe", 5 * M), ("a.txt", 1)], vec![(InsteadOfMedia, 60)]),
        ("Mara Vell - Salt Road (2011) [FLAC]", vec![("play.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Mara Vell - Salt Road (2011) (epub)", vec![("read.docm", M)], vec![(InsteadOfMedia, 60)]),
        // The name of the file is enough, however much lies beside it
        ("new", vec![("new.exe", 9 * M), ("Lantern Harbor S01E02.exe", M), ("new.mkv", G)], vec![(InsteadOfMedia, 60)]),
        ("new", vec![("Lantern Harbor S01E02.url", M), ("Lantern Harbor S01E02.py", M), ("new.mkv", G)], vec![]),
        // The largest is enough, with less than half
        (film, vec![("a.exe", 4 * M), ("a.mkv", 3 * M), ("b.mkv", 3 * M)], vec![(InsteadOfMedia, 60)]),
        // Half of the bytes is enough, one less is not
        (film, vec![("a.mkv", 6 * M), ("a.exe", 3 * M), ("b.exe", 3 * M)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("a.mkv", 6 * M), ("a.exe", 3 * M), ("b.exe", 3 * M - 1)], vec![(BesideMedia, 25)]),
        // With something large in it that is no media
        (film, vec![("data.bin", 4 * G), ("play.exe", M)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("data.bin", 4 * G), ("quill.dll", M)], vec![]),
        (film, vec![("film.iso", 4 * G), ("play.exe", M)], vec![(BesideMedia, 25)]),
        // Words of programs do not help a name that has all signs of a release, and are words of titles too
        ("The Game 2011 1080p BluRay x264", vec![("play.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road 2011 1080p BluRay x264 Player.exe", vec![("Glass Road 2011 1080p BluRay x264 Player.exe", M)], vec![(InsteadOfMedia, 60)]),
        // A year that begins a name is its title, and "Opus" a word like others: one sign is left
        ("1923 1080p", vec![("Quill.exe", M)], vec![]),
        ("Opus Lantern 1080p", vec![("Quill.exe", M)], vec![]),
        ("Quill BluRay Ripper 2011 x264", vec![("Quill.exe", M)], vec![]),
        ("Quill 1080p x264 AAC Capture 2011", vec![("Quill.exe", M)], vec![]),
        // Only the largest file has such a name: it has to be the one that runs, or to be no media
        ("a", vec![("Glass Road 2011 1080p.mkv", 5 * M), ("a.exe", 3 * M), ("b.exe", 3 * M)], vec![(BesideMedia, 25)]),
        ("a", vec![("Glass Road 2011 1080p.py", 5 * M), ("a.mkv", 3 * M)], vec![]),
        ("a", vec![("Glass Road 2011 1080p.py", 5 * M), ("a.txt", 3 * M)], vec![(InsteadOfMedia, 60)]),
        // Windows starts these when they are opened, and a web site is full of them
        ("a", vec![("Glass Road 2011 1080p.js", 5 * M), ("a.mkv", 9 * M)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("film.js", 5 * M), ("a.nfo", M)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("film.js", 5 * M), ("a.mkv", 3 * M)], vec![]),
        (film, vec![("data.bin", 4 * M), ("a.js", 2 * M), ("b.js", 2 * M)], vec![(InsteadOfMedia, 60)]),
        // A book of Windows help is media, however small
        (film, vec![("a.chm", M), ("a.exe", K), ("a.txt", 1)], vec![(BesideMedia, 25)]),
        (film, vec![("a.chm", K)], vec![]),
        (film, vec![("film.vbs", 5 * M), ("a.mkv", 3 * M)], vec![(InsteadOfMedia, 60)]),
        // Not where a disc has them, or no disc at all, or larger than the film
        (film, vec![("BDMV/STREAM/00001.m2ts", 9 * G), ("BDMV/JAR/00000.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/a.txt", K), ("a.mkv", G), ("BDMV/JAR/00000.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/00001.m2ts", G), ("BDMV/JAR/codec.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/00001.m2ts", G), ("a/BDMV/JAR/00000.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/00001.m2ts", 3 * M), ("BDMV/JAR/00000.jar", 5 * M)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/00001.m2ts", G), ("BDMV/JAR/123456.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/00001.m2ts", 2 * M - 1), ("a.mkv", G), ("BDMV/JAR/00000.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("BDMV/index.bdmv", K), ("BDMV/STREAM/a.txt", 2 * M), ("a.mkv", G), ("BDMV/JAR/00000.jar", K)], vec![(BesideMedia, 25)]),
        (film, vec![("xBDMV/index.bdmv", K), ("xBDMV/STREAM/00001.m2ts", G), ("xBDMV/JAR/00000.jar", K)], vec![(BesideMedia, 25)]),
        // What is empty or next to it is no media
        (film, vec![("data.bin", 4 * G), ("play.exe", M), ("a.mp3", 0)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("data.bin", 4 * G), ("play.exe", M), ("a.mp3", 16 * K - 1)], vec![(InsteadOfMedia, 60)]),
        (film, vec![("data.bin", 4 * G), ("play.exe", M), ("a.mp3", 16 * K)], vec![(BesideMedia, 25)]),
        (film, vec![("data.bin", 4 * G), ("play.exe", M), ("a.pdf", 16 * K)], vec![(BesideMedia, 25)]),
        (film, vec![("data.bin", 4 * G), ("play.exe", M), ("a.zip", 16 * K)], vec![(BesideMedia, 25)]),
        // Names that look like those of releases, in other letters, digits and brackets
        ("a", vec![("Glass Road 2011 1080р.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("a", vec![("Glass Road ２０１１ １０８０ｐ.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("a", vec![("玻璃之路【2011】【1080p】.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("a", vec![("Glass Road 2011 1080p\u{200d}.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("a", vec![("Glass Road 2011 10\u{200c}80p.exe", M)], vec![(InsteadOfMedia, 60)]),
        // Each sign of a release that needs a second word, or stands apart
        ("Glass Road 2011 WEB-Rip", vec![("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road 2011 WEB-DL", vec![("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road 2011 Blu-ray", vec![("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road 2011 Web", vec![("a.exe", M)], vec![]),
        ("Glass Road 2011 [MP3]", vec![("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road 2011 MP3", vec![("a.exe", M)], vec![]),
        ("Glass Road 2011 (Audiobook)", vec![("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        ("Glass Road 1080p H.264", vec![("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        // A name of a program that plays films
        ("DivX 1080p", vec![("a.exe", M)], vec![]),
        ("a", vec![("Glass Road 2011 1080p.bin", 5 * M), ("a.exe", M)], vec![(InsteadOfMedia, 60)]),
        // Beside media
        (film, vec![("a.mkv", 9 * G), ("codec.exe", M), ("b/codec.msi", M)], vec![(BesideMedia, 25)]),
        (film, vec![("a.mkv", 9 * G), ("subs.lnk", K)], vec![(BesideMedia, 25)]),
        (film, vec![("a.mkv", 9 * G), ("subs.VBS", K)], vec![(BesideMedia, 25)]),
        (film, vec![("a.mkv", 9 * G), ("subs.py", K), ("a.inf", K), ("a.xlsm", K)], vec![]),
        ("Glass Road", vec![("a.mkv", 9 * G), ("codec.exe", M)], vec![]),
        ("a", vec![("Glass Road 2011 1080p.mkv", 9 * G), ("codec.exe", M)], vec![(BesideMedia, 25)]),
        // A second ending
        ("Tide.mp3.exe", vec![("Tide.mp3.exe", 5 * M)], vec![(SecondEnding, 40)]),
        ("Tides", vec![("a.txt", M), ("Tide.TXT.vbs", K)], vec![(SecondEnding, 40)]),
        ("Tides", vec![("a.txt", M), ("Tide.jpg.lnk", K)], vec![(SecondEnding, 40)]),
        ("Tides", vec![("a.txt", M), ("Tide.pdf.docm", K)], vec![(SecondEnding, 15)]),
        ("Tides", vec![("a.txt", K), ("Tide.pdf.js", M)], vec![(SecondEnding, 40)]),
        ("Tides", vec![("a.txt", M), ("Tide.pdf.js", K)], vec![]),
        ("Tides", vec![("a.txt", M), ("Tide.mp3.url", K), ("Tide.mp3.dll", K)], vec![]),
        ("com.tide.mp3.exe", vec![("com.tide.mp3.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide.mp33.exe", vec![("Tide.mp33.exe", M)], vec![]),
        ("Tide.jpegs.exe", vec![("Tide.jpegs.exe", M)], vec![]),
        ("Tide mp3.exe", vec![("Tide mp3.exe", M)], vec![]),
        ("mp3.exe", vec![("mp3.exe", M)], vec![]),
        ("_.mp3.exe", vec![("_.mp3.exe", M)], vec![]),
        ("Tide.mp3.url", vec![("Tide.mp3.url", K)], vec![]),
        // Behind what shows nothing, and in letters that only look right: full width, Cyrillic, another dot
        ("Tide.mp3 _ .exe. .", vec![("Tide.mp3 _ .exe. .", M)], vec![(SecondEnding, 40)]),
        ("Tide.mp3\0.exe", vec![("Tide.mp3\0.exe", M)], vec![(SecondEnding, 40), (Unreadable, 10)]),
        ("Tide.mp3\u{3164}.exe", vec![("Tide.mp3\u{3164}.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide．ｍｐ３.exe", vec![("Tide．ｍｐ３.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide.мр3.exe", vec![("Tide.мр3.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide\u{2024}рdf.exe", vec![("Tide\u{2024}рdf.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide\u{3002}mp3.exe", vec![("Tide\u{3002}mp3.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide\u{ff61}mp3.exe", vec![("Tide\u{ff61}mp3.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide\u{fe52}mp3.exe", vec![("Tide\u{fe52}mp3.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide\u{a4f8}mp3.exe", vec![("Tide\u{a4f8}mp3.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide.mp3\u{200d}.exe", vec![("Tide.mp3\u{200d}.exe", M)], vec![(SecondEnding, 40)]),
        ("Tide.m\u{200c}p3.exe", vec![("Tide.m\u{200c}p3.exe", M)], vec![(SecondEnding, 40)]),
        // Windows does not run these: the ending only looks like one that runs
        ("Tide.mp3.ехе", vec![("Tide.mp3.ехе", M)], vec![]),
        ("Tide.mp3．exe", vec![("Tide.mp3．exe", M)], vec![]),
        // Backwards. "Tide exe.mp3" on a screen
        ("Tide \u{202e}3pm.exe", vec![("Tide \u{202e}3pm.exe", M)], vec![(Backwards, 60)]),
        ("Tide \u{202b}3pm.exe", vec![("Tide \u{202b}3pm.exe", M)], vec![]),
        ("Tide", vec![("\u{202e}ediT/a.exe", M)], vec![(Backwards, 60)]),
        ("Tide", vec![("\u{202e}ediT.url", K), ("a", M)], vec![(Backwards, 60)]),
        ("Tide", vec![("\u{202e}ediT.docm", K), ("a", M)], vec![(Backwards, 60)]),
        // "Tide exe.mp3" as well, by other marks and without a letter that is written so
        ("Tide \u{202b}mp3\u{200f}.exe", vec![("Tide \u{202b}mp3\u{200f}.exe", M)], vec![(Backwards, 60)]),
        ("Tide \u{2067}mp3\u{200f}.exe", vec![("Tide \u{2067}mp3\u{200f}.exe", M)], vec![(Backwards, 60)]),
        ("Tide \u{202b}mp3 \u{200f}.exe", vec![("Tide \u{202b}mp3 \u{200f}.exe", M)], vec![(Backwards, 60)]),
        // Its folder has Hebrew letters and it has none
        ("Tide", vec![("סרט/Tide \u{202b}mp3\u{200f}.exe", M)], vec![(Backwards, 60)]),
        // Honest names: a word changes places with the ending, or a dot in front does
        ("\u{202b}Tide.דרך.exe", vec![("\u{202b}Tide.דרך.exe", M)], vec![]),
        ("\u{202b}.Tide.exe", vec![("\u{202b}.Tide.exe", M)], vec![]),
        ("Tide", vec![("\u{2067}a.b/mp3\u{200f}.exe", M)], vec![]),
        // Only behind its folder is the name shown so
        ("Tide", vec![("\u{2067}a/Tide.mp3\u{200f}.exe", M)], vec![(Backwards, 60), (SecondEnding, 40)]),
        ("Tide \u{202b}мр3\u{200f}.exe", vec![("Tide \u{202b}мр3\u{200f}.exe", M)], vec![(Backwards, 60)]),
        // A name in Latin letters as somebody writes it who writes Hebrew. Only the brackets change places
        ("\u{202b}[QUILL] Tide 2.1.exe\u{202c}", vec![("\u{202b}[QUILL] Tide 2.1.exe\u{202c}", M)], vec![]),
        // Marks that turn nothing: a path copied out of a window of Windows has the first
        ("\u{202a}Tide.exe", vec![("\u{202a}Tide.exe", M)], vec![]),
        ("Tide \u{202d}3pm.exe", vec![("Tide \u{202d}3pm.exe", M)], vec![]),
        ("Tide", vec![("\u{202e}ediT.mp3", M)], vec![(Backwards, 10)]),
        ("Tide", vec![("\u{202e}ediT.dll", M)], vec![(Backwards, 10)]),
        ("\u{202e}ediT", vec![("a.mp3", M)], vec![(Backwards, 10)]),
        // Control characters
        ("Ti\x07de.exe", vec![("Ti\x07de.exe", M)], vec![(Unreadable, 10)]),
        ("Ti\x07de.mp3", vec![("Ti\x07de.mp3", M)], vec![]),
        // Too large for a shortcut
        ("Tide", vec![("Tide.lnk", M + 1)], vec![(HugeShortcut, 45)]),
        ("Tide", vec![("Tide.url", M + 1)], vec![(HugeShortcut, 45)]),
        ("Tide", vec![("Tide.lnk", M)], vec![]),
        // Too small for a film
        ("Glass Road 2011 720p.mkv", vec![("Glass Road 2011 720p.mkv", 2 * M - 1)], vec![(TinyFilm, 15)]),
        ("Glass Road 2011 720p.mkv", vec![("Glass Road 2011 720p.mkv", 2 * M)], vec![]),
        ("Glass Road 2011 576p.mkv", vec![("Glass Road 2011 576p.mkv", M)], vec![]),
        ("Glass Road 720p.mkv", vec![("Glass Road 720p.mkv", M)], vec![]),
        (film, vec![("a.mkv", M), ("a.zip", 2 * M)], vec![]),
        (film, vec![("a.mkv", M), ("a.zip", 2 * M - 1)], vec![(TinyFilm, 15)]),
        (film, vec![("a.mkv", M), ("a.zip", 0)], vec![(TinyFilm, 15)]),
        (film, vec![("a.mkv", 0), ("a.txt", K)], vec![]),
        // Passwords
        (film, vec![("a.rar", G), ("Password.txt", K)], vec![(Password, 45)]),
        ("Tide", vec![("a.7z.001", G), ("a.7z.002", G), ("ПАРОЛЬ.txt", K)], vec![(Password, 20)]),
        ("Tide", vec![("a.zip", G), ("解压密码.url", K)], vec![(Password, 20)]),
        ("Tide", vec![("a.zip", G), ("readme.txt", K)], vec![]),
        ("Password 2011 1080p", vec![("a.zip", G), ("password.txt", K)], vec![(Password, 20)]),
        ("Tide", vec![("a.zip", G), ("password.txt", M + 1)], vec![]),
        ("Tide", vec![("a.zip", G), ("password.txt", M)], vec![(Password, 20)]),
        ("Tide", vec![("a.zip", G), ("password.txt", 1)], vec![(Password, 20)]),
        ("Tide", vec![("a.zip.", G), ("password.txt. ", 1)], vec![(Password, 20)]),
        ("Tide", vec![("a.r00", G), ("a.r01", G), ("password.txt", K)], vec![(Password, 20)]),
        ("Tide", vec![("a.zip", M), ("a.mkv", M + 1), ("password.txt", 0)], vec![]),
        ("Tide", vec![("a.iso", G), ("password.txt", K)], vec![]),
        ("Tide", vec![("password.txt", 0)], vec![]),
        // An empty file runs nothing
        ("Tide.mp3.exe", vec![("Tide.mp3.exe", 0)], vec![]),
    ];
    for (name, files, want) in &table {
        let r = torrent(name, files);
        let risk = risk(&r);
        let found: Vec<_> = risk.signals().iter().map(|s| (s.sign, s.points)).collect();
        assert_eq!(found, *want, "{name:?} {files:?}");
        let sum: u8 = want.iter().map(|(_, points)| points).sum();
        let sum = sum.min(99);
        assert_eq!(risk.score(), sum);
    }
}

#[test]
fn a_password_in_many_words() {
    let marked = |name: &str| signs(&torrent("Tide", &[("a.zip", G), (name, K)])) == [Password];
    for name in [
        "Password.txt",
        "passwords.txt",
        "RARpassword123.txt",
        "ＰＡＳＳＷＯＲＤ.txt",
        "Passwort_lesen.txt",
        "mot_de_passe.txt",
        "MotDePasse.txt",
        "contraseña.txt",
        "contrasen\u{303}a.txt",
        "CONTRASEÑA.txt",
        "senha.txt",
        "a_senha.txt",
        "hasło.txt",
        "HASŁO.txt",
        "ŞİFRE.txt",
        "s\u{327}ifre.txt",
        "S\u{327}I\u{307}FRE.txt",
        "ПАРОЛЬ.txt",
        "הסיסמה.txt",
        "كلمة السر.txt",
        "كلمة المرور.txt",
        "密码.txt",
        "解壓密碼.txt",
        "パスワード.txt",
        "ハ\u{309a}スワート\u{3099}.txt",
        "비밀번호.txt",
        "\u{1107}\u{1175}\u{1106}\u{1175}\u{11af}\u{1107}\u{1165}\u{11ab}\u{1112}\u{1169}.txt",
    ] {
        assert!(marked(name), "{name}");
    }
    for name in ["como desenhar.pdf", "resenha.txt", "readme.txt", "pass.txt"] {
        assert!(!marked(name), "{name}");
    }
}

#[test]
fn a_gap_counts_from_ten_on() {
    for (n, c, end, want) in [
        (10, " ", ".exe", true),
        // The dot shows nothing either
        (9, " ", ".exe", true),
        (8, " ", ".exe", false),
        (10, "\u{3000}", "a.exe", true),
        (9, "\u{3000}", "a.exe", false),
        (300, "\u{2800}", "a.exe", true),
        (300, "_", "a.pdf", false),
        // A joiner shows nothing, and breaks no gap
        (5, " \u{200c}", "a.exe", true),
        (4, " \u{200d}", "a.exe", false),
    ] {
        let r = alone(&format!("Tide{}{end}", c.repeat(n)), M);
        assert_eq!(signs(&r) == [Gap], want, "{n} {c:?}");
        assert_eq!(risk(&r).score(), if want { 40 } else { 0 });
    }
}

/// The file that is named is the one that shows it, and all are counted.
#[test]
fn what_a_signal_rests_on() {
    let r = torrent(
        "Glass.Road.2011.1080p.BluRay",
        &[
            ("a.mkv", G),
            ("Tide.pdf.docm", M),
            ("Tide.pdf.exe", M),
            ("quill.msi", 2 * M),
            ("Tide.mp3.scr", M),
        ],
    );
    let of = |sign| {
        let risk = risk(&r);
        let mut all = risk.signals().iter().filter(|s| s.sign == sign);
        let s = *all.next().unwrap();
        (s.code, s.file, s.files)
    };
    assert_eq!(of(SecondEnding), (Some(Code::Program), Some(2), 3));
    assert_eq!(of(BesideMedia), (Some(Code::Installer), Some(3), 3));
    let mut r = torrent("\u{202e}x", &[("a.mkv", 5), ("b.mkv", G)]);
    r.halves_differ = true;
    let signals = risk(&r).signals().to_vec();
    assert_eq!((signals[0].sign, signals[0].points), (HalvesDiffer, 40));
    assert!(signals.iter().all(|s| (s.file, s.files) == (None, 0)));
    let r = torrent(
        "Glass Road 2011 1080p",
        &[("a.nfo", 9), ("b.mkv", 3), ("c.mkv", 4), ("d.txt", 9 * M)],
    );
    assert_eq!(risk(&r).signals()[0].file, Some(2));
    let r = torrent(
        "x",
        &[("a.zip", M), ("passwort.txt", 1), ("b/PASSWORD.nfo", 1)],
    );
    let s = risk(&r).signals()[0];
    assert_eq!((s.file, s.files), (Some(1), 2));
}

#[test]
fn bands() {
    let with = |points: &[u8]| Risk {
        signals: points
            .iter()
            .map(|points| Signal {
                sign: Gap,
                points: *points,
                code: None,
                file: None,
                files: 0,
            })
            .collect(),
    };
    for (points, score, band) in [
        (&[][..], 0, Band::None),
        (&[1], 1, Band::Unusual),
        (&[20, 19], 39, Band::Unusual),
        (&[25, 15], 40, Band::Suspicious),
        (&[60, 60, 60, 60, 60], 99, Band::Suspicious),
    ] {
        assert_eq!((with(points).score(), with(points).band()), (score, band));
    }
}

/// A label is a fact and adds nothing: a torrent full of programs under its own name has no score.
#[test]
fn what_can_run_code_adds_nothing_by_itself() {
    for ending in ["exe", "msi", "dll", "sh", "docm", "lnk", "url", "apk", "js"] {
        let r = alone(&format!("Quill 2.1.{ending}"), M);
        assert_eq!(crate::code::kinds(&r.files).len(), 1, "{ending}");
        assert_eq!(risk(&r), Risk::default(), "{ending}");
    }
}

const SIGNS: [Sign; 14] = [
    InsteadOfMedia,
    BesideMedia,
    SecondEnding,
    Gap,
    Backwards,
    Unreadable,
    Password,
    HugeShortcut,
    TinyFilm,
    TwoNames,
    HalvesDiffer,
    Campaign,
    Elsewhere,
    OddOneOut,
];
const CODES: [Code; 7] = [
    Code::Program,
    Code::Installer,
    Code::Shortcut,
    Code::Script,
    Code::Macros,
    Code::Library,
    Code::Link,
];

/// Everything this module, and the labels, can ever say.
fn all_words() -> Vec<String> {
    // Breaks the build when one is added, and with it the lists above have to grow
    let _ = |s: Sign, c: Code, b: Band| {
        match s {
            InsteadOfMedia | BesideMedia | SecondEnding | Gap | Backwards | Unreadable
            | Password | HugeShortcut | TinyFilm | TwoNames | HalvesDiffer | Campaign
            | Elsewhere | OddOneOut => {}
        }
        match c {
            Code::Program
            | Code::Installer
            | Code::Shortcut
            | Code::Script
            | Code::Macros
            | Code::Library
            | Code::Link => {}
        }
        match b {
            Band::None | Band::Unusual | Band::Suspicious => {}
        }
    };
    let bands = [Band::None, Band::Unusual, Band::Suspicious].map(|b| b.words().to_owned());
    let mut all = Vec::from(bands);
    all.push(LIMIT.to_owned());
    all.extend(SIGNS.map(|s| s.name().to_owned()));
    all.extend(CODES.map(|c| c.words().to_owned()));
    all.extend(CODES.map(|c| c.label().words().to_owned()));
    for sign in SIGNS {
        for code in CODES.map(Some).into_iter().chain([None]) {
            for (file, files) in [(None, 0), (Some(0), 1), (Some(1), 100_000)] {
                let signal = Signal {
                    sign,
                    points: 1,
                    code,
                    file,
                    files,
                };
                all.push(signal.says());
            }
        }
    }
    all
}

/// Words of a verdict in anyone's favour (SPEC 5).
fn promises(text: &str) -> bool {
    let promises = [
        "safe",
        "clean",
        "verified",
        "harmless",
        "trust",
        "secure",
        "genuine",
        "virus-free",
        "no virus",
        "no risk",
        "malware-free",
    ];
    let text = text.to_lowercase();
    promises.iter().any(|p| text.contains(p))
}

#[test]
fn no_word_promises_anything() {
    let all = all_words();
    assert!(all.len() > 200);
    for text in &all {
        assert!(!promises(text), "{text}");
    }
    assert!(promises("This looks Safe."));
    // Nor does the source hold one that this test does not reach
    let sources = [
        include_str!("../risk.rs"),
        include_str!("../code.rs"),
        include_str!("../crowd.rs"),
    ];
    let lines = sources.iter().flat_map(|s| s.lines());
    for line in lines.filter(|l| !l.trim_start().starts_with("//")) {
        assert!(!promises(line), "{line}");
    }
}

#[test]
fn sentences_are_whole() {
    for text in all_words().iter().filter(|t| t.ends_with('.')) {
        assert!(text.starts_with(|c: char| c.is_ascii_uppercase()), "{text}");
        assert!(!text.contains("  "), "{text}");
    }
    let shortcut = Signal {
        sign: HugeShortcut,
        points: 45,
        code: Some(Code::Shortcut),
        file: Some(3),
        files: 2,
    };
    assert_eq!(
        shortcut.says(),
        "A shortcut that can start a program is over 1 MiB large. An ordinary one has a few KiB. This was seen in 2 files."
    );
}

/// A small generator that repeats itself.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as usize % n
    }
}

/// Some programs write the file under one name, and others under the other.
#[test]
fn two_names_that_disagree() {
    let of = |name: &str, path: &str, beside| {
        let mut r = torrent(name, &[(path, M), ("a.txt", K)]);
        r.files[0].beside = beside;
        let all = risk(&r)
            .signals()
            .iter()
            .map(|s| (s.sign, s.points))
            .collect::<Vec<_>>();
        (all, crate::code::kinds(&r.files).len())
    };
    let runs = Beside::Runs;
    assert_eq!(of("Tide", "a.mkv", Beside::Same), (vec![], 0));
    assert_eq!(
        of("Tide", "a.mkv", runs(Code::Program)),
        (vec![(TwoNames, 60)], 1)
    );
    assert_eq!(
        of("Tide", "a.exe", Beside::Nothing),
        (vec![(TwoNames, 60)], 1)
    );
    assert_eq!(
        of("Tide", "a.dll", Beside::Nothing),
        (vec![(TwoNames, 10)], 1)
    );
    assert_eq!(
        of("Tide", "a.mkv", runs(Code::Link)),
        (vec![(TwoNames, 10)], 1)
    );
    // The worse of the two counts, and the labels have both
    assert_eq!(
        of("Tide", "a.url", runs(Code::Program)),
        (vec![(TwoNames, 60)], 2)
    );
    // An empty file runs by neither name
    let mut r = torrent("Tide", &[("a.mkv", 0), ("a.txt", K)]);
    r.files[0].beside = runs(Code::Program);
    assert_eq!(signs(&r), []);
    let film = "Glass Road 2011 1080p BluRay";
    let (found, _) = of(film, "a.mkv", runs(Code::Program));
    assert_eq!(found, [(InsteadOfMedia, 60), (TwoNames, 60)]);
}

/// Names put together from what the rules look at, by chance: no panic, nothing twice, every file there is, and the order
/// of the files changes no sign and no score.
#[test]
fn any_names_at_all() {
    #[rustfmt::skip]
    const PARTS: [&str; 34] = [
        "Glass", " ", "_", "/", "1080p", " 2011 ", "S01E02", ".mkv", ".mkv", ".exe", ".exe", ".mp3", ".lnk", ".lnk",
        ".url", ".js", ".rar", ".rar", ".r00", ".zip.001", "password.txt", "BluRay", "[", "FLAC", "\u{202e}",
        "\u{2800}", "\0", "е", "\u{ff0e}", "ש", "夜", "🎬", "           ", "v2",
    ];
    let mut rng = Rng(7);
    let mut seen = std::collections::BTreeSet::new();
    let name = |rng: &mut Rng| -> String {
        let n = rng.below(6);
        (0..n).map(|_| PARTS[rng.below(PARTS.len())]).collect()
    };
    for _ in 0..60_000 {
        let files: Vec<_> = (0..1 + rng.below(4))
            .map(|_| {
                let path = name(&mut rng);
                (path, [0, 1, M, 3 * M, G][rng.below(5)])
            })
            .collect();
        let files: Vec<_> = files.iter().map(|(p, l)| (p.as_str(), *l)).collect();
        let title = name(&mut rng).replace('/', "");
        let r = torrent(&title, &files);
        let found = risk(&r);
        for s in found.signals() {
            assert!(s.points > 0);
            assert!(s.file.is_none_or(|n| (n as usize) < files.len()));
            assert!(s.files as usize <= files.len());
        }
        let signs = signs(&r);
        let mut once = signs.clone();
        once.sort_unstable();
        once.dedup();
        assert_eq!(once.len(), signs.len());
        seen.extend(signs);
        // The first of several largest files counts, so only where there is one
        let most = files.iter().map(|f| f.1).max();
        if files.iter().filter(|f| Some(f.1) == most).count() == 1 {
            let turned: Vec<_> = files.iter().copied().rev().collect();
            let other = risk(&torrent(&title, &turned));
            assert_eq!(other.score(), found.score(), "{title:?} {files:?}");
        }
    }
    // All but the two that this makes no torrents for and the three that take others
    assert_eq!(seen.len(), SIGNS.len() - 5);
}

/// By hand, for the numbers in the issue:
/// `cargo test --release -p sift-core -- --ignored --nocapture time_of_signals`
#[test]
#[ignore = "prints times, checks nothing"]
fn time_of_signals() {
    let long = "Glass Harbour ".repeat(10);
    let blank = "\u{2800}".repeat(340);
    for (what, stem, end) in [
        ("tracks", "part 01/disc 001/Night Harbor Road ", ".flac"),
        (
            "programs",
            "part 01/disc 001/Night Harbor Road ",
            ".mp3.exe",
        ),
        ("scripts in long paths", &*long, ".js"),
        ("gaps of 1 KiB before an ending", &*blank, ".exe"),
        ("texts beside an archive", &*long, ".txt"),
        ("words of one letter", &*"a.".repeat(120), "exe"),
        ("many endings", &*".mp3".repeat(60), ".exe"),
        ("many numbers", &*".1".repeat(120), ""),
        ("dots that only look so", &*"\u{2024}".repeat(80), ".exe"),
        ("passwords, nearly", &*"passwor".repeat(34), ".txt"),
        ("letters that grow", &*"\u{130}".repeat(120), ".txt"),
        ("another script", &*"夜港".repeat(40), ".mp3.scr"),
    ] {
        let paths: Vec<_> = (0..crate::info::MAX_FILES)
            .map(|n| format!("{n:06}{stem}{end}"))
            .collect();
        let mut files: Vec<_> = paths.iter().map(|p| (p.as_str(), K)).collect();
        files[0] = ("a.rar", G);
        let r = torrent("Glass.Road.2011.1080p.BluRay", &files);
        let start = std::time::Instant::now();
        let found = std::hint::black_box(risk(&r));
        let signals = start.elapsed();
        let start = std::time::Instant::now();
        std::hint::black_box(describe(&r.name, &r.files));
        let derived = start.elapsed();
        println!(
            "{what}: {signals:?} for {} signals; {derived:?} for what is derived",
            found.signals().len()
        );
    }
    let r = torrent(&"1080p ".repeat(170), &[("a.exe", M)]);
    let start = std::time::Instant::now();
    std::hint::black_box(risk(&r));
    println!(
        "a small torrent with a name of 1 KiB: {:?}",
        start.elapsed()
    );
}
