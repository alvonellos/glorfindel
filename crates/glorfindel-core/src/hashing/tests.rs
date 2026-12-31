use super::*;

#[test]
fn known_vectors() {
    // Published test vectors for the empty input and "abc".
    let empty = hash_reader(&b""[..]).unwrap();
    assert_eq!(
        empty.digests.sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        empty.digests.sha1,
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(empty.digests.md5, "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(empty.size, 0);
    let abc = hash_reader(&b"abc"[..]).unwrap();
    assert_eq!(
        abc.digests.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(abc.digests.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
}

/// Returns one byte at a time, is interrupted once, and can fail at the end.
struct Awkward {
    data: &'static [u8],
    interrupted: bool,
    fail: bool,
}

impl Read for Awkward {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::ErrorKind::Interrupted.into());
        }
        match self.data.split_first() {
            Some((first, rest)) => {
                buffer[0] = *first;
                self.data = rest;
                Ok(1)
            }
            None if self.fail => Err(io::ErrorKind::BrokenPipe.into()),
            None => Ok(0),
        }
    }
}

#[test]
fn short_reads_and_interruptions_do_not_change_the_result() {
    let slow = Awkward {
        data: b"%PDF-1.7 tiny",
        interrupted: false,
        fail: false,
    };
    let slow = hash_reader(slow).unwrap();
    assert_eq!(slow, hash_reader(&b"%PDF-1.7 tiny"[..]).unwrap());
    assert_eq!(slow.mime, "application/pdf");
}

#[test]
fn a_read_error_is_reported_and_not_hashed_as_a_short_file() {
    let broken = Awkward {
        data: b"abc",
        interrupted: false,
        fail: true,
    };
    let error = hash_reader(broken).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn hex_round_trip() {
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(unhex(&hex(&all)), Some(all));
    assert_eq!(unhex("abc"), None, "odd length");
    assert_eq!(unhex("é"), None, "not ASCII");
}
