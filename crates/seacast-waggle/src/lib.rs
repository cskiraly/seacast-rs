//! # `seacast-waggle`
//!
//! The Waggle binding (`seacast-bindings.md` §3): SEACAST's messages, one per
//! `ObjectPieces`, on a stream per object type and peer. Waggle is libp2p's
//! working draft of a pubsub protocol for incrementally reconstructed objects
//! (`/waggle/1.0`): one stream per topic, opened with a `TopicSubscription`,
//! then length-prefixed `ObjectPieces{objectID, piecesMetadata, pieces}`.
//!
//! - [`message`]: SEACAST's message encoding (`seacast-bindings.md` §1): a kind
//!   byte, then the message's SSZ.
//! - [`wire`]: Waggle's framing and its two protobuf messages.
//! - [`frame`]: the messages in `ObjectPieces` (§3), the object types on the
//!   wire, a received message handed to the node, a queue entry written, and a
//!   chunk's id.
//!
//! The host owns the streams and the chunks' bytes: it writes a chunk's
//! `ObjectPieces` itself with [`encode_chunk`], as the gossipsub binding's host
//! writes its messages, and reads one's body with its codec.
//!
//! Only the payload's chunk kind (`0x06`) is read: cells (`0x07`) are skipped
//! as an unknown kind.

pub mod frame;
pub mod message;
pub mod wire;

pub use frame::{
    FrameOut, Inbound, Message, NO_GROUP, WireTypes, chunk_body_len, chunk_id, decode,
    encode_chunk, write_entry,
};
pub use message::{
    ControlMessage, GROUP_BYTES, KIND_CHUNK, KIND_GRAFT, KIND_HAVE, KIND_JOIN, KIND_PRUNE,
    KIND_WANT, MAX_CONTROL, Violation,
};
pub use wire::{
    ObjectPieces, PROTOCOL_ID, decode_object_pieces, decode_subscription, encode_object_pieces,
    encode_subscription, max_frame, split_frame,
};
