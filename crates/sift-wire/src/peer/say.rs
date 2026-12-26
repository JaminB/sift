//! Everything Sift ever says to a peer (SPEC 6.2). A file of its own, so that the rest of `peer.rs` cannot make a
//! [`ToSend`] any other way.

use super::{EXTENDED, EXTENSIONS, OWN_ID, PROTOCOL, PeerId};
use crate::{encode::Out, id::InfoHash};
use std::{fmt, ops::Deref};

/// Bytes for a peer. Nothing but the encoder in this file makes one, so there is no way to send a peer anything else:
///
/// ```compile_fail
/// let hidden = sift_wire::peer::Step::Ask(vec![0, 0, 0, 1, 2]);
/// ```
#[derive(PartialEq, Eq)]
pub struct ToSend(Vec<u8>);

impl Deref for ToSend {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ToSend {
    /// Without the bytes: the info-hash is among them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes to send", self.0.len())
    }
}

pub(super) enum Say<'a> {
    /// The handshake and the extended handshake, which holds the one name `ut_metadata` and nothing else.
    Handshakes(&'a InfoHash, &'a PeerId),
    /// Under the number the peer gave `ut_metadata`, a request for each of these pieces.
    Requests(u8, &'a [u32]),
}

impl Say<'_> {
    /// Nothing else in this file may write (a scan in `workspace.rs` looks).
    pub(super) fn encode(&self) -> ToSend {
        let extended = |id: u8, body: Out| {
            let body = body.encode();
            let len = (2 + body.len() as u32).to_be_bytes();
            [&len[..], &[EXTENDED, id], &body].concat()
        };
        ToSend(match self {
            Say::Handshakes(want, own) => {
                let reserved = [0, 0, 0, 0, 0, EXTENSIONS, 0, 0];
                let names = Out::dict([(b"ut_metadata", Out::Int(OWN_ID.into()))]);
                let hello = extended(0, Out::dict([(b"m", names)]));
                [&PROTOCOL[..], &reserved, &want.0, &own.0, &hello].concat()
            }
            Say::Requests(theirs, pieces) => {
                let request = |piece: &u32| {
                    let piece = Out::Int((*piece).into());
                    extended(
                        *theirs,
                        Out::dict([(b"msg_type", Out::Int(0)), (b"piece", piece)]),
                    )
                };
                pieces.iter().flat_map(request).collect()
            }
        })
    }
}
