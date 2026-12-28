//! A file of records in which an append writes only the new record.
//!
//! A record is a header and then its payload. The header holds the payload's length (4 bytes, big-endian), the payload's BLAKE3 digest, and a sum over where the record starts and those two. An append is synced before it returns, so a crash can damage only the last record. One that is damaged with nothing intact after it is taken for an append that was cut short and is left out. One that has an intact record after it was damaged once stored, and the log is refused.

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
use std::path::Path;

const LENGTH_LEN: usize = 4;
const SUM_LEN: usize = 8;
const HEADER_LEN: usize = LENGTH_LEN + blake3::OUT_LEN + SUM_LEN;

/// An open log, which this must be the only writer of.
#[derive(Debug)]
pub(crate) struct RecordLog {
    file: File,
    /// Where the intact records end.
    end: u64,
    /// Whether the file may go on after `end`, with what an append that failed or was cut short left there.
    torn: bool,
    max_payload_len: usize,
}

impl RecordLog {
    /// Opens the log at `path`, creating an empty one where there is none, and returns it with the payloads of its records. No payload may be longer than `max_payload_len`. Fails with [`ErrorKind::InvalidData`] when a record other than the last is damaged.
    pub(crate) fn open(path: &Path, max_payload_len: usize) -> Result<(Self, Vec<Vec<u8>>)> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        // A process that ended between writing a record and syncing it leaves one that reads as stored and is not yet.
        sync_file_durable(&file)?;
        if let Some(parent) = path.parent() {
            sync_dir_durable(parent)?;
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;

        let mut payloads = Vec::new();
        let mut end = 0;
        while let Some(payload) = read_record(&bytes, end) {
            payloads.push(payload.to_vec());
            end += HEADER_LEN + payload.len();
        }
        let is_one_append = bytes.len() - end <= HEADER_LEN + max_payload_len;
        if !is_one_append || (end + 1..bytes.len()).any(|at| read_record(&bytes, at).is_some()) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("the record at byte {end} is damaged and is not the last"),
            ));
        }
        let log = Self {
            file,
            end: end as u64,
            torn: end < bytes.len(),
            max_payload_len,
        };
        Ok((log, payloads))
    }

    /// Adds a record and syncs it. After a failure the log is as it was before.
    pub(crate) fn append(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > self.max_payload_len {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "a record of {} bytes exceeds {}",
                    payload.len(),
                    self.max_payload_len
                ),
            ));
        }
        if self.torn {
            self.cut_tail()?;
        }
        let record = encode_record(self.end, payload)?;
        self.torn = true;
        if let Err(error) = self.write_at_end(&record) {
            // When this fails too the log stays torn, and the next append starts with it.
            return Err(match self.cut_tail() {
                Ok(()) => error,
                Err(cut) => Error::new(
                    error.kind(),
                    format!("{error}, and what it wrote could not be removed: {cut}"),
                ),
            });
        }
        self.torn = false;
        self.end += record.len() as u64;
        Ok(())
    }

    fn write_at_end(&mut self, record: &[u8]) -> Result<()> {
        self.file.seek(SeekFrom::Start(self.end))?;
        self.file.write_all(record)?;
        sync_file_durable(&self.file)
    }

    /// Removes what follows the intact records.
    fn cut_tail(&mut self) -> Result<()> {
        self.file.set_len(self.end)?;
        sync_file_durable(&self.file)?;
        self.torn = false;
        Ok(())
    }
}

fn encode_record(start: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let length =
        u32::try_from(payload.len()).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let mut record = Vec::with_capacity(HEADER_LEN + payload.len());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(blake3::hash(payload).as_bytes());
    record.extend_from_slice(&header_sum(start, &record));
    record.extend_from_slice(payload);
    Ok(record)
}

/// The payload of the record that starts at `start`, if there is an intact one.
fn read_record(bytes: &[u8], start: usize) -> Option<&[u8]> {
    let (header, rest) = bytes.get(start..)?.split_first_chunk::<HEADER_LEN>()?;
    let (stated, sum) = header.split_at(HEADER_LEN - SUM_LEN);
    let (length, digest) = stated.split_first_chunk::<LENGTH_LEN>()?;
    if header_sum(start as u64, stated) != sum {
        return None;
    }
    let payload = rest.get(..u32::from_be_bytes(*length) as usize)?;
    (blake3::hash(payload).as_bytes() == digest).then_some(payload)
}

/// Covers `start` so that a copy of a record inside another one's payload is not taken for a record of this log.
fn header_sum(start: u64, stated: &[u8]) -> [u8; SUM_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&start.to_be_bytes());
    hasher.update(stated);
    let mut sum = [0; SUM_LEN];
    hasher.finalize_xof().fill(&mut sum);
    sum
}

fn sync_file_durable(file: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        match rustix::fs::fcntl_fullfsync(file).map_err(Error::from) {
            Ok(()) => Ok(()),
            Err(e) if matches!(e.kind(), ErrorKind::Unsupported | ErrorKind::InvalidInput) => {
                file.sync_all()
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

fn sync_dir_durable(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    const MAX: usize = 256;
    const RECORDS: [&[u8]; 3] = [b"first", b"", b"the last"];

    struct Stored {
        _dir: tempfile::TempDir,
        path: PathBuf,
        bytes: Vec<u8>,
        /// Where the last record starts.
        last: usize,
    }

    /// A log that holds [`RECORDS`].
    fn stored() -> Stored {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let (mut log, found) = RecordLog::open(&path, MAX).unwrap();
        assert!(found.is_empty());
        for record in RECORDS {
            log.append(record).unwrap();
        }
        let bytes = fs::read(&path).unwrap();
        let last = bytes.len() - HEADER_LEN - RECORDS[2].len();
        Stored {
            _dir: dir,
            path,
            bytes,
            last,
        }
    }

    fn payloads(path: &Path) -> Vec<Vec<u8>> {
        RecordLog::open(path, MAX).unwrap().1
    }

    #[test]
    fn a_log_opens_with_what_was_appended() {
        assert_eq!(payloads(&stored().path), RECORDS);
    }

    #[test]
    fn a_last_record_that_was_cut_short_is_left_out_and_written_over() {
        let Stored {
            _dir,
            path,
            bytes,
            last,
        } = stored();
        let mut tails: Vec<Vec<u8>> = (last..bytes.len())
            .map(|to| bytes[last..to].to_vec())
            .collect();
        // The file can have grown before what goes there was written.
        tails.push(vec![0; bytes.len() - last]);
        tails.push([&[0; HEADER_LEN], RECORDS[2]].concat());
        tails.push([&bytes[last..last + HEADER_LEN], &[0; 8][..]].concat());
        for tail in tails {
            fs::write(&path, [&bytes[..last], &tail[..]].concat()).unwrap();
            let (mut log, found) = RecordLog::open(&path, MAX).unwrap();
            assert_eq!(found, RECORDS[..2], "{tail:?}");
            log.append(b"x").unwrap();
            assert_eq!(payloads(&path), [RECORDS[0], RECORDS[1], b"x"], "{tail:?}");
            let length = fs::metadata(&path).unwrap().len();
            assert_eq!(length, (last + HEADER_LEN + 1) as u64, "{tail:?}");
        }
    }

    #[test]
    fn damage_before_an_intact_record_is_an_error() {
        let Stored {
            _dir,
            path,
            bytes,
            last,
        } = stored();
        for at in 0..last {
            let mut damaged = bytes.clone();
            damaged[at] ^= 1;
            fs::write(&path, &damaged).unwrap();
            let error = RecordLog::open(&path, MAX).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "byte {at}");
            assert_eq!(fs::read(&path).unwrap(), damaged, "byte {at}");
        }
    }

    #[test]
    fn more_damage_than_one_append_leaves_is_an_error() {
        let Stored {
            _dir, path, bytes, ..
        } = stored();
        fs::write(&path, [&bytes[..], &[0; HEADER_LEN + MAX + 1]].concat()).unwrap();
        assert!(RecordLog::open(&path, MAX).is_err());
    }

    #[test]
    fn a_copy_of_a_record_inside_one_that_was_cut_short_is_not_a_record() {
        let Stored {
            _dir, path, bytes, ..
        } = stored();
        let (mut log, _) = RecordLog::open(&path, MAX).unwrap();
        log.append(&[&bytes[..], b"end"].concat()).unwrap();
        let all = fs::read(&path).unwrap();
        fs::write(&path, &all[..all.len() - 1]).unwrap();
        assert_eq!(payloads(&path), RECORDS);
    }

    #[test]
    fn a_failed_append_leaves_nothing_behind() {
        let Stored { _dir, path, .. } = stored();
        let (mut log, _) = RecordLog::open(&path, MAX).unwrap();
        assert!(log.append(&[0; MAX + 1]).is_err());

        // Neither the write nor the removal of what it wrote can work through a handle that only reads.
        let writable = std::mem::replace(&mut log.file, File::open(&path).unwrap());
        assert!(log.append(b"lost").is_err());
        log.file = writable;
        // What a write that got part of the way leaves.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[1; HEADER_LEN]).unwrap();
        log.append(b"x").unwrap();
        log.append(b"y").unwrap();
        assert_eq!(payloads(&path)[RECORDS.len()..], [b"x", b"y"]);
    }
}
