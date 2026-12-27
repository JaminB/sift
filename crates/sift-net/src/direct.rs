//! The `direct` way out (SPEC 6.4): the system's sockets and its default route, so the owner's own address, or that of a
//! VPN the system runs.
//!
//! It does not fail closed. Sift asks the system every [`EVERY`], and when something could not be sent, which address its
//! packets would leave from. None is a loss, and so is another one than before: what was open is broken. Between two looks
//! packets go wherever the system sends them.
//!
//! Whether a VPN of the system is on only the keeper can see, since the sandbox shows this process no cards and routes. It
//! looks every second and says each time whether packets may leave. Without a yes that is fresh nothing does, and at another
//! address it takes the second yes from then on: the first can be older than the change.

use crate::{
    gate::{Lost, Outage, State},
    names::{Names, Question},
    system::{Look, Stream, System, look},
    transport::{Inspect, Transport},
};
use sift_wire::{
    addr::{Contact, Filter},
    dns::{Answer, Name},
    egress::{Resolver, Understood},
};
use std::{
    future::{Future, poll_fn},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

/// Until when packets may leave, by the last word of the keeper; none if it said no, or nothing yet. Each word counts, also
/// the same again.
pub type Leave = watch::Receiver<Option<Instant>>;

/// How often the system is asked for the way out, at least.
const EVERY: Duration = Duration::from_secs(2);
/// Between two looks, however much goes wrong: whoever names peers can make it go wrong.
const PAUSE: Duration = Duration::from_millis(100);

/// Dropping it ends everything.
pub struct Direct {
    system: Arc<System>,
    names: Names,
    own: watch::Receiver<Option<Ipv4Addr>>,
    looking: JoinHandle<()>,
}

impl Direct {
    /// Opens the socket for datagrams and sends nothing. Ready if the system has a way to the network and `leave` says that
    /// packets may take it, else as soon as both are so. Without `dns` no name can be looked up.
    pub async fn open(_: Understood, dns: Option<Resolver>, leave: Leave) -> io::Result<Self> {
        Self::over(look, dns.into_iter().collect(), leave).await
    }

    async fn over(
        mut look: impl FnMut() -> Look + Send + 'static,
        dns: Vec<Resolver>,
        leave: Leave,
    ) -> io::Result<Self> {
        let system = Arc::new(System::open().await?);
        let mut watch = Watch::new(system.clone(), leave);
        let own = watch.own.subscribe();
        watch.see(look(), true, Instant::now());
        let looking = tokio::spawn(watch.run(look));
        Ok(Self {
            system,
            names: Names::new(dns),
            own,
            looking,
        })
    }

    /// The address of this machine that packets leave from, by the last look; none while there is no way out. It is there
    /// before the state says `Ready`. The filter of addresses needs it (SPEC 12): on a machine with a public address a node
    /// could name Sift itself.
    pub fn own(&self) -> watch::Receiver<Option<Ipv4Addr>> {
        self.own.clone()
    }

    /// Asks the owner's name server, and nobody else, for the IPv4 addresses of a name: it has 2 s, twice. Each question
    /// has a socket of its own, never that of the DHT, and a loss closes it at once. The addresses are a stranger's claim:
    /// only those that `filter` lets through come back, with this port.
    pub async fn resolve(
        &self,
        name: &Name,
        port: u16,
        filter: &Filter,
    ) -> io::Result<Vec<Contact>> {
        let ask = |question| self.ask(question);
        self.names.look_up(name, port, filter, ask).await
    }

    async fn ask(&self, question: Question) -> io::Result<Answer> {
        let answer = |from, data: &[u8]| question.answer(from, data);
        let (server, packet) = (question.server(), question.packet());
        self.system.ask(server, &packet, answer).await
    }

    /// How long this way out has been lost, and what the system says of it. `None` while it is there. When the system says
    /// nothing, the keeper holds the packets back, or its word on a new address is still to come.
    pub fn outage(&self) -> Option<Outage> {
        self.system.outage()
    }
}

/// What a look can open and close. The simulator has it too, so that tests run the same loop over a network in memory.
pub(crate) trait Door: Send + Sync + 'static {
    fn ready(&self);
    fn lose(&self, why: Option<io::ErrorKind>);
    /// Something could not be sent.
    fn trouble(&self) -> impl Future<Output = ()> + Send;
}

impl Door for System {
    fn ready(&self) {
        System::ready(self);
    }

    fn lose(&self, why: Option<io::ErrorKind>) {
        System::lose(self, why);
    }

    fn trouble(&self) -> impl Future<Output = ()> + Send {
        System::trouble(self)
    }
}

/// Whether the keeper lets packets leave. Not before it said so, and not for longer than it said it.
#[derive(Default)]
struct Permit {
    until: Option<Instant>,
    /// The next yes does not count: it can come from a look that was made before the address changed.
    late: bool,
}

impl Permit {
    /// The word of the keeper.
    fn hear(&mut self, until: Option<Instant>) {
        self.until = until.filter(|_| !self.late);
        self.late = false;
    }

    /// Packets would leave from another address than before, as when a VPN is gone. What the keeper said is not about that.
    fn moved(&mut self) {
        *self = Self {
            until: None,
            late: true,
        };
    }

    fn holds(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }
}

struct Watch<D> {
    door: Arc<D>,
    /// The address that packets leave from; none while the way out is lost.
    own: watch::Sender<Option<Ipv4Addr>>,
    /// The last one the system named, also during a loss.
    last: Option<Ipv4Addr>,
    leave: Leave,
    permit: Permit,
}

impl<D: Door> Watch<D> {
    fn new(door: Arc<D>, leave: Leave) -> Self {
        Self {
            door,
            own: watch::Sender::new(None),
            last: None,
            leave,
            permit: Permit::default(),
        }
    }

    /// `news` says whether the keeper has said something since the last time.
    fn see(&mut self, seen: Look, news: bool, now: Instant) {
        if let Look::From(address) = seen
            && self.last.replace(address).is_some_and(|l| l != address)
        {
            self.permit.moved();
        }
        // After that: the look of the keeper can be the older one
        if news {
            self.permit.hear(*self.leave.borrow_and_update());
        }
        if self.permit.holds(now) {
            follow(&*self.door, &self.own, seen);
        } else {
            self.permit.until = None;
            let why = match seen {
                Look::Nowhere(why) => Some(why),
                Look::From(_) | Look::Unknown => None,
            };
            self.door.lose(why);
            tell(&self.own, None);
        }
    }

    async fn run(mut self, mut look: impl FnMut() -> Look) {
        loop {
            // Not beyond the end of the permit
            let left = self.permit.until.map(|until| until - Instant::now());
            sleep(left.map_or(PAUSE, |left| left.min(PAUSE))).await;
            // A word from before is found at once
            let news = self.wait().await;
            self.see(look(), news, Instant::now());
        }
    }

    /// Until it is time for a look. True if the keeper said something.
    async fn wait(&mut self) -> bool {
        let ends = self.permit.until.map(|until| until - Instant::now());
        let limit = ends.map_or(EVERY - PAUSE, |ends| ends.min(EVERY - PAUSE));
        let mut trouble = pin!(self.door.trouble());
        let mut said = pin!(self.leave.changed());
        // Whichever comes first. When the keeper is gone it says nothing any more, and may not be waited for again
        let mut gone = false;
        let first = poll_fn(|cx| {
            if !gone && let Poll::Ready(word) = said.as_mut().poll(cx) {
                if word.is_ok() {
                    return Poll::Ready(true);
                }
                gone = true;
            }
            trouble.as_mut().poll(cx).map(|()| false)
        });
        timeout(limit, first).await.unwrap_or(false)
    }
}

fn tell(own: &watch::Sender<Option<Ipv4Addr>>, now: Option<Ipv4Addr>) {
    own.send_if_modified(|own| std::mem::replace(own, now) != now);
}

/// `own` is the address that packets leave from; none while the way out is lost.
fn follow(door: &impl Door, own: &watch::Sender<Option<Ipv4Addr>>, seen: Look) {
    let before = *own.borrow();
    let now = after(before, seen);
    if let Look::Nowhere(why) = seen {
        door.lose(Some(why));
        tell(own, now);
    } else if now != before {
        if before.is_some() {
            door.lose(None);
        }
        tell(own, now);
        door.ready();
    }
}

fn after(own: Option<Ipv4Addr>, seen: Look) -> Option<Ipv4Addr> {
    match seen {
        Look::From(address) => Some(address),
        Look::Nowhere(_) => None,
        Look::Unknown => own,
    }
}

impl Transport for Direct {
    type Stream = Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.system.send(to.addr(), packet)
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        self.system.recv().await
    }

    async fn connect(&self, to: Contact) -> io::Result<Stream> {
        self.system.connect(to.addr()).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.system.state()
    }

    fn stop(&self) {
        self.system.stop();
    }

    fn inspect(&self, by: Inspect) {
        self.system.inspect(by);
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.looking.abort();
        self.system.stop();
    }
}

#[cfg(test)]
pub(crate) mod tests;
