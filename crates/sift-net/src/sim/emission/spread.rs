//! Whether what should be random looks it. No test can show that bytes cannot be guessed. This finds what a mistake
//! gives: a constant, a counter, a fixed part, few values, a name. Bytes that are random fail it less than once in a
//! thousand runs of a million packets.

use std::net::Ipv4Addr;

/// What is kept of all values of one field.
pub(super) struct Spread<const N: usize> {
    count: u64,
    last: [u8; N],
    /// The step from the value before, as a number written either way round.
    step: [u32; 2],
    /// Steps that were small, and steps taken twice in a row.
    small: u64,
    same: u64,
    /// How often each byte stood at each place.
    seen: Box<[[u32; 256]; N]>,
}

impl<const N: usize> Default for Spread<N> {
    fn default() -> Self {
        Self {
            count: 0,
            last: [0; N],
            step: [0; 2],
            small: 0,
            same: 0,
            seen: Box::new([[0; 256]; N]),
        }
    }
}

/// The first four bytes with the lowest first, and the last four with the lowest last: where a counter moves.
fn numbers(v: &[u8]) -> [u32; 2] {
    let last = v.len() - 4;
    [
        u32::from_le_bytes([v[0], v[1], v[2], v[3]]),
        u32::from_be_bytes([v[last], v[last + 1], v[last + 2], v[last + 3]]),
    ]
}

impl<const N: usize> Spread<N> {
    pub fn add(&mut self, v: &[u8; N]) {
        for (seen, byte) in self.seen.iter_mut().zip(v) {
            seen[usize::from(*byte)] += 1;
        }
        if self.count > 0 {
            let (now, before) = (numbers(v), numbers(&self.last));
            let step = [0, 1].map(|n| now[n].wrapping_sub(before[n]));
            let small = |s: u32| s.min(s.wrapping_neg()) < 1 << 16;
            self.small += u64::from(step.into_iter().any(small));
            let same = self.count > 1 && (step[0] == self.step[0] || step[1] == self.step[1]);
            self.same += u64::from(same || *v == self.last);
            self.step = step;
        }
        self.last = *v;
        self.count += 1;
    }

    pub fn random(&self) -> bool {
        // By chance one step in 16,384 is small and one in two thousand million is the same again
        if self.small > 2 + self.count / 256 || self.same > self.count >> 16 {
            return false;
        }
        // Eight standard deviations over the mean, and 8 for few values
        let mean = self.count as f64 / 256.0;
        let most = mean + 8.0 * mean.sqrt() + 8.0;
        self.seen.iter().flatten().all(|n| f64::from(*n) <= most)
    }
}

/// Whether one id alone shows that nobody drew it: few different bytes, text, or the marks programs sign with.
pub(super) fn plain(id: &[u8; 20]) -> bool {
    let mut seen = [false; 256];
    id.iter().for_each(|b| seen[usize::from(*b)] = true);
    if seen.iter().filter(|s| **s).count() < 10 {
        return true;
    }
    let text = |b: &u8| (b' '..=b'~').contains(b);
    if id.windows(16).any(|w| w.iter().all(text)) {
        return true;
    }
    // "-XX1234-", as most programs do
    id[0] == b'-' && id[7] == b'-' && id[1..7].iter().all(u8::is_ascii_alphanumeric)
}

/// Claims of this machine's address that are kept.
const CLAIMS: usize = 256;

/// Names that say who sends.
pub(super) struct Names {
    /// In small letters.
    names: Vec<Vec<u8>>,
    /// Bytes a name starts with, in either case.
    starts: [bool; 256],
    address: Option<[u8; 4]>,
    /// Every address claimed so far, as far as there is room.
    addresses: Vec<[u8; 4]>,
    looked: u64,
    /// Short names found. They come up in random bytes too: 4 letters once in 16 million ids.
    short: u64,
    /// The same, in what is sent once in a run: see [`Names::anywhere`].
    rare: u64,
}

impl Names {
    /// The program, its version, and the machine and the user as far as the environment names them: no crate of the crawler
    /// may read a file, also not for this.
    pub fn of_this_machine() -> Self {
        Self::of(|var| std::env::var(var).ok())
    }

    pub fn of(environment: impl Fn(&str) -> Option<String>) -> Self {
        let mut names = Names {
            names: Vec::new(),
            starts: [false; 256],
            address: None,
            addresses: Vec::new(),
            looked: 0,
            short: 0,
            rare: 0,
        };
        names.add(b"sift");
        names.add(env!("CARGO_PKG_VERSION").as_bytes());
        for var in ["USER", "USERNAME", "LOGNAME", "COMPUTERNAME", "HOSTNAME"] {
            if let Some(name) = environment(var) {
                names.add(name.as_bytes());
            }
        }
        names
    }

    /// Passes over what is under 4 bytes long. Of a name longer than an id its first 12 bytes are enough.
    pub fn add(&mut self, name: &[u8]) {
        let name = name[..name.len().min(12)].to_ascii_lowercase();
        if name.len() < 4 || self.names.contains(&name) {
            return;
        }
        for b in [name[0], name[0].to_ascii_uppercase()] {
            self.starts[usize::from(b)] = true;
        }
        self.names.push(name);
    }

    /// This machine's address as a node saw it: a claim, so what is sent often is held against the last one only.
    pub fn address(&mut self, own: Ipv4Addr) {
        let own = own.octets();
        if self.address.replace(own) != Some(own)
            && self.addresses.len() < CLAIMS
            && !self.addresses.contains(&own)
        {
            self.addresses.push(own);
        }
    }

    /// Whether any address claimed for this machine stands in there. For what is sent once, looked at again at the end.
    pub fn located(&self, id: &[u8; 20]) -> bool {
        let claimed = |four: &[u8]| self.addresses.iter().any(|a| a == four);
        id.windows(4).any(claimed)
    }

    /// The length of the longest name in there, 0 for none.
    fn find(&self, id: &[u8; 20]) -> usize {
        let mut longest = 0;
        for at in 0..=16 {
            let rest = &id[at..];
            if self.starts[usize::from(id[at])] {
                let here =
                    |n: &&Vec<u8>| rest.len() >= n.len() && rest[..n.len()].eq_ignore_ascii_case(n);
                let found = self.names.iter().filter(here).map(Vec::len).max();
                longest = longest.max(found.unwrap_or(0));
            }
        }
        longest
    }

    /// For values of 20 bytes or more, which the system's generator draws, so that a run cannot be repeated to look at it: a
    /// name of 6 bytes counts at once, and a shorter one when it comes a second time. Chance writes one of 4 letters into
    /// the values of a connection once in some millions, and two into a run hardly ever.
    pub fn anywhere(&mut self, bytes: &[u8]) -> bool {
        let parts = bytes
            .windows(20)
            .map(|part| part.try_into().expect("20 bytes"));
        match parts.map(|part| self.find(part)).max() {
            None | Some(0) => false,
            Some(1..6) => {
                self.rare += 1;
                self.rare > 1
            }
            Some(_) => true,
        }
    }

    /// For what is sent once in a run. An address is looked for at its end, by [`Names::located`].
    pub fn inside(&self, id: &[u8; 20]) -> bool {
        self.find(id) > 0
    }

    /// For what is sent often: a name of 6 bytes counts at once, a shorter one when it comes more often than by chance.
    pub fn told(&mut self, id: &[u8; 20]) -> bool {
        self.looked += 1;
        let here = self.address.is_some_and(|a| id.windows(4).any(|w| w == a));
        match self.find(id).max(4 * usize::from(here)) {
            0 => false,
            1..6 => {
                self.short += 1;
                self.short > 2 + (self.looked >> 16)
            }
            _ => true,
        }
    }
}
