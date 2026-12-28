//! A SOCKS5 proxy on 127.0.0.1 with a small DHT and some peers inside it. It opens no connection and hands nothing on: the
//! addresses in here are only written in what Sift and this proxy say to each other.

use sift_wire::{encode::Out, id::InfoHash, krpc};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    thread,
};

/// Of the bootstrap list.
pub const NAME: &str = "plum.invalid";
/// Of [`dict`] with these names.
pub const KEPT: InfoHash = InfoHash([
    0x6f, 0x94, 0xa8, 0xfe, 0x2c, 0x72, 0xa2, 0x65, 0x04, 0xae, 0x62, 0x80, 0x0c, 0x80, 0x99, 0x32,
    0xc4, 0xab, 0x7b, 0x82,
]);
pub const REFUSED: InfoHash = InfoHash([
    0x8f, 0xdc, 0x09, 0x87, 0x64, 0x97, 0x30, 0x60, 0x5f, 0x00, 0xfb, 0x1b, 0x1a, 0x03, 0xea, 0x28,
    0xd2, 0x0f, 0x21, 0x7a,
]);
const NODES: u8 = 60;

fn dict(hash: &InfoHash) -> Vec<u8> {
    let name = match *hash {
        KEPT => "plum marble",
        REFUSED => "quokkel marble",
        _ => panic!("nobody told of that one"),
    };
    let head = format!("d6:lengthi5e4:name{}:{name}", name.len());
    let tail = format!("12:piece lengthi16384e6:pieces20:{}e", "p".repeat(20));
    (head + &tail).into_bytes()
}

/// Each in a network of its own.
fn node(n: u8) -> [u8; 6] {
    [185, n, 0, 1, 26, 225]
}

pub fn peers() -> impl Iterator<Item = [u8; 6]> {
    (0..4).map(|n| [37, n, 9, 77, 71, 213])
}

/// The ids are spread evenly.
fn id(n: u8) -> [u8; 20] {
    let mut id = [n; 20];
    id[0] = (u16::from(n) * 256 / u16::from(NODES)) as u8;
    id
}

#[derive(Debug, Default, Clone)]
pub struct Told {
    /// Questions to the node with a name.
    pub named: u32,
    /// Questions for samples.
    pub samples: u32,
    /// Questions for peers.
    pub looked: u32,
    /// Which dicts were given out, and how often.
    pub gave: Vec<(InfoHash, u32)>,
}

pub struct World {
    pub address: String,
    told: Arc<Mutex<Told>>,
}

impl World {
    pub fn new() -> World {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let told = Arc::<Mutex<Told>>::default();
        let world = World {
            address,
            told: told.clone(),
        };
        thread::spawn(move || {
            for stream in listener.incoming() {
                let told = told.clone();
                // An error is a connection that Sift closed
                thread::spawn(move || drop(proxy(stream.unwrap(), &told)));
            }
        });
        world
    }

    pub fn told<T>(&self, look: impl FnOnce(&Told) -> T) -> T {
        look(&self.told.lock().unwrap())
    }
}

fn take<const N: usize>(from: &mut TcpStream) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn proxy(mut near: TcpStream, told: &Mutex<Told>) -> io::Result<()> {
    let [5, methods] = take(&mut near)? else {
        panic!("no SOCKS5")
    };
    near.read_exact(&mut vec![0; methods.into()])?;
    near.write_all(&[5, 0])?;
    let [5, what, 0, 1] = take(&mut near)? else {
        panic!("only the node of the list has a name")
    };
    let to: [u8; 6] = take(&mut near)?;
    if what == 1 {
        assert!(peers().any(|peer| peer == to), "{to:?}");
        near.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return peer(near, told);
    }
    assert_eq!(what, 3);
    let relay = UdpSocket::bind("127.0.0.1:0")?;
    let port = relay.local_addr()?.port().to_be_bytes();
    near.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])?;
    let answering = relay.try_clone()?;
    let own = near.local_addr()?;
    let mut buffer = [0; 2048];
    let ended = Arc::new(Mutex::new(false));
    let over = ended.clone();
    thread::spawn(move || {
        // Until Sift closes it. Then a datagram wakes the thread of the relay
        let _ = near.read(&mut [0]);
        *over.lock().unwrap() = true;
        let _ = UdpSocket::bind((own.ip(), 0)).and_then(|s| s.send_to(&[], relay.local_addr()?));
    });
    loop {
        // Windows tells here that an earlier answer found nobody
        let Ok((len, from)) = answering.recv_from(&mut buffer) else {
            continue;
        };
        if *ended.lock().unwrap() {
            return Ok(());
        }
        let packet = &buffer[..len];
        let (n, question) = match packet {
            [0, 0, 0, 1, at @ ..] => {
                let (to, question) = at.split_first_chunk::<6>().unwrap();
                let n = (0..NODES).find(|n| node(*n) == *to);
                (n.expect("nobody told of that node"), question)
            }
            [0, 0, 0, 3, at @ ..] => {
                let (to, question) = at.split_at(1 + NAME.len() + 2);
                assert_eq!(&to[1..=NAME.len()], NAME.as_bytes());
                told.lock().unwrap().named += 1;
                (0, question)
            }
            _ => panic!("no datagram of SOCKS5"),
        };
        let answer = answer(n, question, told);
        let packet = [&[0, 0, 0, 1][..], &node(n), &answer].concat();
        let _ = answering.send_to(&packet, from);
    }
}

fn answer(n: u8, question: &[u8], told: &Mutex<Told>) -> Vec<u8> {
    let has = |what: &[u8]| question.windows(what.len()).any(|w| w == what);
    let tx = krpc::asked(question).expect("a question").0;
    let nodes: Vec<u8> = (0..20)
        .map(|k| (n + k * 3 + 1) % NODES)
        .flat_map(|k| [&id(k)[..], &node(k)].concat())
        .collect();
    let id = id(n);
    let peers: Vec<_> = peers().collect();
    let samples = [KEPT.0, REFUSED.0].concat();
    let r = if has(b"17:sample_infohashes") {
        told.lock().unwrap().samples += 1;
        Out::dict([
            (&b"id"[..], Out::bytes(&id)),
            (b"interval", Out::Int(0)),
            (b"nodes", Out::bytes(&nodes)),
            (b"num", Out::Int(2)),
            (b"samples", Out::bytes(&samples)),
        ])
    } else if has(b"9:get_peers") {
        assert!(has(&KEPT.0) || has(&REFUSED.0));
        told.lock().unwrap().looked += 1;
        Out::dict([
            (&b"id"[..], Out::bytes(&id)),
            (b"token", Out::bytes(b"pear")),
            (
                b"values",
                Out::List(peers.iter().map(|p| Out::bytes(p)).collect()),
            ),
        ])
    } else {
        assert!(has(b"9:find_node"));
        Out::dict([
            (&b"id"[..], Out::bytes(&id)),
            (b"nodes", Out::bytes(&nodes)),
        ])
    };
    Out::dict([
        (&b"r"[..], r),
        (b"t", Out::bytes(&tx)),
        (b"y", Out::bytes(b"r")),
    ])
    .encode()
}

/// Gives a dict of one piece to whoever asks for it (BEP 9).
fn peer(mut near: TcpStream, told: &Mutex<Told>) -> io::Result<()> {
    let hello: [u8; 68] = take(&mut near)?;
    let hash = InfoHash(hello[28..48].try_into().unwrap());
    let dict = dict(&hash);
    near.write_all(&[&hello[..48], &[2; 20]].concat())?;
    let mut say = near.try_clone()?;
    let mut say = |kind: u8, head: &str, body: &[u8]| {
        let len = (head.len() + body.len() + 2) as u32;
        say.write_all(&[&len.to_be_bytes()[..], &[20, kind], head.as_bytes(), body].concat())
    };
    let size = dict.len();
    say(
        0,
        &format!("d1:md11:ut_metadatai3ee13:metadata_sizei{size}ee"),
        &[],
    )?;
    loop {
        let len = u32::from_be_bytes(take(&mut near)?);
        let mut message = vec![0; len as usize];
        near.read_exact(&mut message)?;
        if message.starts_with(&[20, 3]) {
            say(1, "d8:msg_typei1e5:piecei0ee", &dict)?;
            let mut told = told.lock().unwrap();
            match told.gave.iter_mut().find(|(h, _)| *h == hash) {
                Some((_, times)) => *times += 1,
                None => told.gave.push((hash, 1)),
            }
        }
    }
}
