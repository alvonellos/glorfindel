//! A very small, read-only SNMP v2c agent for monitoring tools.
//!
//! 2026-12-31, Claude (for alvonellos). Why: alvonellos wants node statistics visible
//! over SNMP. Idea: answer only `get` and `getnext`, never `set` or bulk
//! requests (which can be used to amplify floods), and stay **off unless the
//! program turns it on**. SNMP v2c sends its password ("community") unencrypted,
//! so bind it to `127.0.0.1` or a trusted network only.
//!
//! Values live under the experimental tree `1.3.6.1.3.5717`:
//! `.1.0` leader (1/0), `.2.0` uptime s, `.3.0` files scanned, `.4.0` caught,
//! `.5.0` in flight, `.6.0` received, `.7.0` failed, `.8.0` queue depth.

use crate::message::Status;

/// Root of every value served.
const ROOT: [u32; 6] = [1, 3, 6, 1, 3, 5717];
/// Largest request considered.
const MAX_REQUEST: usize = 1_472;
/// Most values asked for at once.
const MAX_BINDINGS: usize = 16;

const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const COUNTER64: u8 = 0x46;
const NO_SUCH_OBJECT: u8 = 0x80;
const END_OF_VIEW: u8 = 0x82;
const GET: u8 = 0xA0;
const GET_NEXT: u8 = 0xA1;
const RESPONSE: u8 = 0xA2;

/// Splits one tag-length-value off the front; `None` for anything malformed.
fn take<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = match first {
        0..=0x7F => usize::from(first),
        0x81 => {
            let (&a, r) = rest.split_first()?;
            rest = r;
            usize::from(a)
        }
        0x82 => {
            let (bytes, r) = rest.split_at_checked(2)?;
            rest = r;
            usize::from(bytes[0]) << 8 | usize::from(bytes[1])
        }
        _ => return None,
    };
    let (value, after) = rest.split_at_checked(length)?;
    *input = after;
    Some((tag, value))
}

fn expect<'a>(input: &mut &'a [u8], want: u8) -> Option<&'a [u8]> {
    take(input).filter(|(tag, _)| *tag == want).map(|(_, v)| v)
}

fn put(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match value.len() {
        n @ 0..=0x7F => out.push(n as u8),
        n @ 0x80..=0xFF => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(value);
    out
}

/// Unsigned integer in the shortest form that stays positive.
fn put_number(tag: u8, n: u64) -> Vec<u8> {
    let bytes = [&[0u8][..], &n.to_be_bytes()].concat();
    let mut start = 0;
    while start < bytes.len() - 1 && bytes[start] == 0 && bytes[start + 1] < 0x80 {
        start += 1;
    }
    put(tag, &bytes[start..])
}

fn read_oid(bytes: &[u8]) -> Option<Vec<u32>> {
    let (&first, rest) = bytes.split_first()?;
    let mut out = vec![u32::from(first / 40), u32::from(first % 40)];
    let mut n: u32 = 0;
    for &b in rest {
        n = n.checked_mul(128)?.checked_add(u32::from(b & 0x7F))?;
        if b & 0x80 == 0 {
            out.push(n);
            n = 0;
        }
    }
    (out.len() <= 64 && rest.last().is_none_or(|b| b & 0x80 == 0)).then_some(out)
}

fn put_oid(oid: &[u32]) -> Vec<u8> {
    let mut body = vec![(oid[0] * 40 + oid[1]) as u8];
    for &part in &oid[2..] {
        let mut chunk = vec![(part & 0x7F) as u8];
        let mut rest = part >> 7;
        while rest > 0 {
            chunk.push((rest & 0x7F) as u8 | 0x80);
            rest >>= 7;
        }
        body.extend(chunk.into_iter().rev());
    }
    put(OID, &body)
}

fn table(status: &Status) -> Vec<(Vec<u32>, Vec<u8>)> {
    let values = [
        put_number(INTEGER, u64::from(status.leader)),
        put_number(COUNTER64, status.uptime_secs),
        put_number(COUNTER64, status.files_scanned),
        put_number(COUNTER64, status.files_caught),
        put_number(COUNTER64, status.files_transmitting),
        put_number(COUNTER64, status.files_received),
        put_number(COUNTER64, status.files_failed),
        put_number(COUNTER64, u64::from(status.queue_depth)),
    ];
    (1..)
        .zip(values)
        .map(|(i, v)| (ROOT.iter().copied().chain([i, 0]).collect(), v))
        .collect()
}

/// Answers one request. `None` (send nothing) for a wrong community, an
/// unsupported operation or anything malformed.
///
/// ```
/// use glorfindel_net::{message::Status, snmp::respond};
/// assert_eq!(respond(b"not snmp", "secret", &Status::default()), None);
/// ```
pub fn respond(request: &[u8], community: &str, status: &Status) -> Option<Vec<u8>> {
    if request.len() > MAX_REQUEST || community.is_empty() {
        return None;
    }
    let mut input = request;
    let mut message = expect(&mut input, SEQUENCE)?;
    let version = expect(&mut message, INTEGER)?;
    let name = expect(&mut message, OCTETS)?;
    if version != [1] || name != community.as_bytes() {
        return None;
    }
    let (kind, mut pdu) = take(&mut message)?;
    if kind != GET && kind != GET_NEXT {
        return None;
    }
    let request_id = expect(&mut pdu, INTEGER)?;
    expect(&mut pdu, INTEGER)?;
    expect(&mut pdu, INTEGER)?;
    let mut bindings = expect(&mut pdu, SEQUENCE)?;
    let values = table(status);
    let mut answers = Vec::new();
    let mut count = 0;
    while !bindings.is_empty() {
        count += 1;
        if count > MAX_BINDINGS {
            return None;
        }
        let mut binding = expect(&mut bindings, SEQUENCE)?;
        let oid = read_oid(expect(&mut binding, OID)?)?;
        let found = if kind == GET {
            values.iter().find(|(o, _)| *o == oid)
        } else {
            values.iter().find(|(o, _)| *o > oid)
        };
        let (name, value) = match found {
            Some((o, v)) => (put_oid(o), v.clone()),
            None if kind == GET => (put_oid(&oid), put(NO_SUCH_OBJECT, &[])),
            None => (put_oid(&oid), put(END_OF_VIEW, &[])),
        };
        answers.extend(put(SEQUENCE, &[name, value].concat()));
    }
    let pdu = [
        put(INTEGER, request_id),
        put_number(INTEGER, 0),
        put_number(INTEGER, 0),
        put(SEQUENCE, &answers),
    ]
    .concat();
    let message = [
        put_number(INTEGER, 1),
        put(OCTETS, name),
        put(RESPONSE, &pdu),
    ]
    .concat();
    Some(put(SEQUENCE, &message))
}

/// Waits for one request on `socket` and answers it. Set a read timeout on the
/// socket and call this in a loop.
pub fn serve_one(
    socket: &std::net::UdpSocket,
    community: &str,
    status: &Status,
) -> std::io::Result<bool> {
    let mut buffer = [0; MAX_REQUEST + 1];
    let (n, from) = socket.recv_from(&mut buffer)?;
    match respond(&buffer[..n], community, status) {
        Some(reply) => socket.send_to(&reply, from).map(|_| true),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    //! 2026-12-31: the encoders, whose edge cases requests cannot reach.
    use super::*;

    #[test]
    fn numbers_stay_positive_and_short() {
        assert_eq!(put_number(INTEGER, 0), [2, 1, 0]);
        assert_eq!(put_number(INTEGER, 127), [2, 1, 127]);
        assert_eq!(put_number(INTEGER, 128), [2, 2, 0, 128]);
        assert_eq!(put_number(INTEGER, u64::MAX).len(), 11);
    }

    #[test]
    fn long_values_round_trip() {
        for length in [0, 127, 128, 255, 256, 1000] {
            let encoded = put(OCTETS, &vec![7; length]);
            let mut input = encoded.as_slice();
            assert_eq!(take(&mut input).unwrap().1.len(), length);
            assert!(input.is_empty());
        }
    }

    #[test]
    fn object_names_round_trip() {
        let oid = [1, 3, 6, 1, 3, 5717, 128, 0, u32::MAX];
        let encoded = put_oid(&oid);
        assert_eq!(read_oid(&encoded[2..]).unwrap(), oid);
        assert_eq!(read_oid(&[43, 0x81]), None, "cut off mid number");
        assert_eq!(read_oid(&[43, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), None);
        assert_eq!(read_oid(&[]), None);
    }
}
