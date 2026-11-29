//! Waggle's framing (`/waggle/1.0`): a stream per topic and peer, whose first
//! message is a `TopicSubscription`, then `ObjectPieces`. Each message is its
//! protobuf after its length as an unsigned varint.
//!
//! ```protobuf
//! message TopicSubscription { required bytes topicID = 1; }
//! message ObjectPieces {
//!   required bytes objectID = 2;
//!   optional bytes piecesMetadata = 3;
//!   optional bytes pieces = 4;
//! }
//! ```

use crate::message::Violation;

pub const PROTOCOL_ID: &str = "/waggle/1.0";

const TOPIC_ID: u8 = 1 << 3 | 2;
const OBJECT_ID: u8 = 2 << 3 | 2;
const METADATA: u8 = 3 << 3 | 2;
const PIECES: u8 = 4 << 3 | 2;

/// An `ObjectPieces` read: its fields as received, unset ones empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectPieces<'a> {
    pub object_id: &'a [u8],
    pub metadata: &'a [u8],
    pub pieces: &'a [u8],
}

const fn uvarint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn write_uvarint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// The value at the start of `bytes` and its length. `None`: incomplete, or
/// longer than ten bytes.
fn read_uvarint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &b) in bytes.iter().take(10).enumerate() {
        v |= u64::from(b & 0x7f) << (7 * i);
        if b < 0x80 {
            return Some((v, i + 1));
        }
    }
    None
}

const fn field_len(len: usize) -> usize {
    1 + uvarint_len(len as u64) + len
}

/// A field of `len` bytes, or none if it is empty and optional.
const fn optional_len(len: usize) -> usize {
    if len == 0 { 0 } else { field_len(len) }
}

/// Writes into a slice the caller has sized. Writing past its end is a bug of
/// the caller's sizing, and panics.
struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, data: &[u8]) {
        self.out[self.at..self.at + data.len()].copy_from_slice(data);
        self.at += data.len();
    }

    fn uvarint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.out[self.at] = v as u8 | 0x80;
            self.at += 1;
            v >>= 7;
        }
        self.out[self.at] = v as u8;
        self.at += 1;
    }

    /// A length-delimited field whose bytes are `parts`, one after another.
    fn field(&mut self, tag: u8, len: usize, parts: &[&[u8]]) {
        self.out[self.at] = tag;
        self.at += 1;
        self.uvarint(len as u64);
        for part in parts {
            self.bytes(part);
        }
    }
}

/// Appends the framed `TopicSubscription` that opens a topic's stream.
pub fn encode_subscription(topic: &[u8], out: &mut Vec<u8>) {
    write_uvarint(field_len(topic.len()) as u64, out);
    out.push(TOPIC_ID);
    write_uvarint(topic.len() as u64, out);
    out.extend_from_slice(topic);
}

/// The bytes of a framed `ObjectPieces` whose fields are this long, its
/// length prefix included. An empty `metadata` or `pieces` is left unset.
pub const fn object_pieces_len(object_id: usize, metadata: usize, pieces: usize) -> usize {
    let len = field_len(object_id) + optional_len(metadata) + optional_len(pieces);
    uvarint_len(len as u64) + len
}

/// Writes a framed `ObjectPieces` at the start of `out` and returns its
/// length, which is `object_pieces_len`'s. `metadata` is the field's bytes in
/// parts, written one after another. An empty `metadata` or `pieces` is left
/// unset; `object_id` is required and always written. Panics if `out` is
/// shorter.
pub fn write_object_pieces(
    object_id: &[u8],
    metadata: &[&[u8]],
    pieces: &[u8],
    out: &mut [u8],
) -> usize {
    let meta_len: usize = metadata.iter().map(|part| part.len()).sum();
    let len = field_len(object_id.len()) + optional_len(meta_len) + optional_len(pieces.len());
    let mut w = Writer { out, at: 0 };
    w.uvarint(len as u64);
    w.field(OBJECT_ID, object_id.len(), &[object_id]);
    if meta_len > 0 {
        w.field(METADATA, meta_len, metadata);
    }
    if !pieces.is_empty() {
        w.field(PIECES, pieces.len(), &[pieces]);
    }
    w.at
}

/// Appends a framed `ObjectPieces`, as `write_object_pieces` writes it.
pub fn encode_object_pieces(object_id: &[u8], metadata: &[u8], pieces: &[u8], out: &mut Vec<u8>) {
    let at = out.len();
    out.resize(at + object_pieces_len(object_id.len(), metadata.len(), pieces.len()), 0);
    write_object_pieces(object_id, &[metadata], pieces, &mut out[at..]);
}

/// The largest framed message a reader takes for a chunk of up to
/// `max_pieces` bytes and metadata of up to `max_metadata`.
pub const fn max_frame(max_metadata: usize, max_pieces: usize) -> usize {
    let fields =
        (1 + 10 + crate::message::GROUP_BYTES) + (1 + 10 + max_metadata) + (1 + 10 + max_pieces);
    10 + fields
}

/// The first framed message in `buf`, without its length, and the bytes it
/// takes. `Ok(None)`: not all of it has arrived. A length over `max` is a
/// violation, refused before its bytes are read.
pub fn split_frame(buf: &[u8], max: usize) -> Result<Option<(&[u8], usize)>, Violation> {
    let Some((len, at)) = read_uvarint(buf) else {
        return if buf.len() >= 10 { Err(Violation) } else { Ok(None) };
    };
    if len > max as u64 {
        return Err(Violation);
    }
    let end = at + len as usize;
    Ok(buf.get(at..end).map(|msg| (msg, end)))
}

/// Calls `field` for each field of the protobuf `msg`: its number and, for a
/// length-delimited one, its bytes. Varint and fixed-width fields are skipped.
fn fields<'a>(mut msg: &'a [u8], mut field: impl FnMut(u64, &'a [u8])) -> Result<(), Violation> {
    while !msg.is_empty() {
        let (key, n) = read_uvarint(msg).ok_or(Violation)?;
        msg = &msg[n..];
        let skip = match key & 7 {
            0 => read_uvarint(msg).ok_or(Violation)?.1,
            1 => 8,
            5 => 4,
            2 => {
                let (len, n) = read_uvarint(msg).ok_or(Violation)?;
                let data = msg.get(n..n + len as usize).ok_or(Violation)?;
                field(key >> 3, data);
                n + len as usize
            }
            _ => return Err(Violation),
        };
        msg = msg.get(skip..).ok_or(Violation)?;
    }
    Ok(())
}

/// The topic of a `TopicSubscription` (without its length).
pub fn decode_subscription(msg: &[u8]) -> Result<&[u8], Violation> {
    let mut topic = None;
    fields(msg, |n, data| {
        if n == 1 {
            topic = Some(data);
        }
    })?;
    topic.ok_or(Violation)
}

/// The fields of an `ObjectPieces` (without its length). One without an
/// `objectID` is a violation.
pub fn decode_object_pieces(msg: &[u8]) -> Result<ObjectPieces<'_>, Violation> {
    let (mut object_id, mut metadata, mut pieces) = (None, &[][..], &[][..]);
    fields(msg, |n, data| match n {
        2 => object_id = Some(data),
        3 => metadata = data,
        4 => pieces = data,
        _ => {}
    })?;
    Ok(ObjectPieces { object_id: object_id.ok_or(Violation)?, metadata, pieces })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of each message, length prefix first.
    #[test]
    fn messages_to_the_byte() {
        let mut out = Vec::new();
        encode_subscription(b"ab", &mut out);
        assert_eq!(out, [4, 0x0a, 2, b'a', b'b']);

        out.clear();
        encode_object_pieces(&[0], &[0x01, 9], &[], &mut out);
        assert_eq!(out, [7, 0x12, 1, 0, 0x1a, 2, 0x01, 9]);

        out.clear();
        encode_object_pieces(&[5; 35], &[0x06], &[1, 2, 3], &mut out);
        assert_eq!(out[0], 37 + 3 + 5);
        let (msg, used) = split_frame(&out, 1 << 20).unwrap().unwrap();
        assert_eq!(used, out.len());
        let pieces = decode_object_pieces(msg).unwrap();
        assert_eq!(pieces, ObjectPieces {
            object_id: &[5; 35],
            metadata: &[6],
            pieces: &[1, 2, 3]
        });
    }

    /// Written into a slice from parts, a frame is the bytes appended whole,
    /// and as long as its length says, with lengths of two-byte varints.
    #[test]
    fn written_in_parts() {
        let (meta, pieces) = ([7u8; 200], [9u8; 300]);
        let mut whole = Vec::new();
        encode_object_pieces(&[1; 35], &meta, &pieces, &mut whole);
        let mut out = [0u8; 600];
        let len = write_object_pieces(&[1; 35], &[&meta[..1], &meta[1..]], &pieces, &mut out);
        assert_eq!(&out[..len], &whole[..]);
        assert_eq!(len, object_pieces_len(35, 200, 300));
        let (msg, used) = split_frame(&out[..len], 1 << 20).unwrap().unwrap();
        assert_eq!(used, len);
        assert_eq!(decode_object_pieces(msg).unwrap().metadata, &meta[..]);
    }

    /// A frame arrives in parts; one longer than the bound is refused on its
    /// length alone.
    #[test]
    fn frames_split_and_bounded() {
        let mut out = Vec::new();
        encode_object_pieces(&[1], &[2; 200], &[], &mut out);
        assert_eq!(split_frame(&out[..1], 1000), Ok(None));
        assert_eq!(split_frame(&out[..out.len() - 1], 1000), Ok(None));
        assert!(matches!(split_frame(&out, 1000), Ok(Some((_, n))) if n == out.len()));
        assert_eq!(split_frame(&out, 100), Err(Violation));
    }

    /// Fields come in any order, unknown ones are skipped, and a missing
    /// `objectID` is a violation.
    #[test]
    fn fields_in_any_order() {
        let msg = [0x22, 1, 9, 0x08, 0x96, 0x01, 0x12, 1, 7];
        let pieces = decode_object_pieces(&msg).unwrap();
        assert_eq!(
            (pieces.object_id, pieces.metadata, pieces.pieces),
            (&[7][..], &[][..], &[9][..])
        );
        assert_eq!(decode_object_pieces(&[0x1a, 1, 1]), Err(Violation));
        assert_eq!(decode_object_pieces(&[0x12, 5, 1]), Err(Violation));
        assert_eq!(decode_subscription(&[0x0a, 1, b'x']), Ok(&b"x"[..]));
    }
}
