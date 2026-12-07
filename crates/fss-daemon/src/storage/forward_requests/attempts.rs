#![forbid(unsafe_code)]
//! Immutable retry attempts. Only a durable rejection of the exact previous invocation
//! permits a successor; neither an error kind nor an abandoned reservation grants ownership.

use super::{
    CONFLICT, CanonicalDecoder, CanonicalEncoder, ContentDigest, DaemonError, ForwardRequestClaim,
    ForwardRequestReservation, ForwardRequestStore, MAX_RECORD_BYTES, Path, PathBuf, RECONCILE, fs,
    read_checked_record, read_record, refused, write_new_bytes,
};

const DOMAIN: &str = "fss.daemon.forward_request_attempt.v1";
const MAGIC: &[u8; 8] = b"FSSFWA01";
const MAX_ATTEMPTS: u8 = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Reserved,
    RejectedBeforeAppend,
}

#[derive(Debug, Eq, PartialEq)]
struct AttemptRecord {
    key: ContentDigest,
    request: ContentDigest,
    ordinal: u8,
    status: Status,
}

impl AttemptRecord {
    fn encode(&self) -> Result<Vec<u8>, DaemonError> {
        self.check_lifecycle()?;
        let mut encoder = CanonicalEncoder::new();
        encoder.bytes(MAGIC);
        encoder.text(DOMAIN);
        encoder.digest(self.key);
        encoder.digest(self.request);
        encoder.u8(self.ordinal);
        encoder.u8(match self.status {
            Status::Reserved => 1,
            Status::RejectedBeforeAppend => 2,
        });
        let mut bytes = encoder.finish_checked()?;
        let checksum = ContentDigest::sha256(&bytes);
        bytes.extend_from_slice(&checksum.bytes());
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DaemonError> {
        let invalid = || {
            refused(
                RECONCILE,
                "forwarded attempt record is corrupt or unsupported",
            )
        };
        if bytes.len() < 32 || bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid());
        }
        let (body, checksum) = bytes.split_at(bytes.len() - 32);
        if ContentDigest::sha256(body).bytes().as_slice() != checksum {
            return Err(invalid());
        }
        let mut decoder = CanonicalDecoder::new(body);
        if decoder.bytes().map_err(|_| invalid())? != MAGIC
            || decoder.text().map_err(|_| invalid())? != DOMAIN
        {
            return Err(invalid());
        }
        let key = decoder.digest().map_err(|_| invalid())?;
        let request = decoder.digest().map_err(|_| invalid())?;
        let ordinal = decoder.u8().map_err(|_| invalid())?;
        let status = match decoder.u8().map_err(|_| invalid())? {
            1 => Status::Reserved,
            2 => Status::RejectedBeforeAppend,
            _ => return Err(invalid()),
        };
        decoder.ensure_finished().map_err(|_| invalid())?;
        let record = Self {
            key,
            request,
            ordinal,
            status,
        };
        record.check_lifecycle()?;
        Ok(record)
    }

    fn check_lifecycle(&self) -> Result<(), DaemonError> {
        if self.ordinal >= MAX_ATTEMPTS || (self.ordinal == 0 && self.status == Status::Reserved) {
            return Err(refused(RECONCILE, "invalid forwarded attempt lifecycle"));
        }
        Ok(())
    }

    fn check_position(
        &self,
        key: ContentDigest,
        request: ContentDigest,
        ordinal: u8,
        status: Status,
    ) -> Result<(), DaemonError> {
        if self.key != key || self.request != request {
            return Err(refused(
                CONFLICT,
                "forwarded attempt belongs to a different request",
            ));
        }
        if self.ordinal != ordinal || self.status != status {
            return Err(refused(
                RECONCILE,
                "forwarded attempt has the wrong position or lifecycle",
            ));
        }
        Ok(())
    }
}

fn path(base: &Path, ordinal: u8, status: Status) -> PathBuf {
    if ordinal == 0 && status == Status::Reserved {
        // The original v1 reservation remains the first attempt, byte for byte.
        return base.to_owned();
    }
    let suffix = match status {
        Status::Reserved => "reserved",
        Status::RejectedBeforeAppend => "rejected",
    };
    base.with_extension(format!("attempt-{ordinal:02}.{suffix}"))
}

fn read_attempt(
    base: &Path,
    ordinal: u8,
    status: Status,
) -> Result<Option<AttemptRecord>, DaemonError> {
    read_checked_record(&path(base, ordinal, status), AttemptRecord::decode)
}

/// Before minting ownership, check every remaining bounded position. A hole followed by any
/// record (including a partial record or a symlink) is an integrity failure, not free space.
pub(super) fn ensure_absent_suffix(base: &Path, first: u8) -> Result<(), DaemonError> {
    for ordinal in first..MAX_ATTEMPTS {
        for status in [Status::Reserved, Status::RejectedBeforeAppend] {
            match fs::symlink_metadata(path(base, ordinal, status)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(DaemonError::io("stat_forward_request_attempt", error)),
                Ok(_) => {
                    return Err(refused(
                        RECONCILE,
                        "forwarded attempt chain has an orphaned record",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The caller has already verified the original v1 reservation and absence of a completion.
pub(super) fn reserve<'a>(
    store: &'a ForwardRequestStore,
    key: ContentDigest,
    request: ContentDigest,
    base: &Path,
) -> Result<ForwardRequestReservation<'a>, DaemonError> {
    for ordinal in 0..MAX_ATTEMPTS {
        if ordinal > 0 {
            match read_attempt(base, ordinal, Status::Reserved)? {
                Some(record) => record.check_position(key, request, ordinal, Status::Reserved)?,
                None => {
                    ensure_absent_suffix(base, ordinal)?;
                    let record = AttemptRecord {
                        key,
                        request,
                        ordinal,
                        status: Status::Reserved,
                    };
                    // An existing matching reservation must never recover fresh ownership.
                    // Only this invocation's successful create_new and both syncs mint a claim.
                    write_new_bytes(&path(base, ordinal, Status::Reserved), &record.encode()?)?;
                    return Ok(ForwardRequestReservation::Fresh(ForwardRequestClaim {
                        store,
                        key,
                        request,
                        ordinal,
                    }));
                }
            }
        }
        let Some(rejection) = read_attempt(base, ordinal, Status::RejectedBeforeAppend)? else {
            ensure_absent_suffix(base, ordinal + 1)?;
            return Ok(ForwardRequestReservation::Pending);
        };
        rejection.check_position(key, request, ordinal, Status::RejectedBeforeAppend)?;
    }
    // Exhaustion removes dispatch permission, not permission to observe a canonical
    // receipt that another request may since have committed for these exact bytes.
    Ok(ForwardRequestReservation::Pending)
}

fn verify_reservation(
    base: &Path,
    key: ContentDigest,
    request: ContentDigest,
    ordinal: u8,
) -> Result<(), DaemonError> {
    if ordinal == 0 {
        let record = read_record(base)?
            .ok_or_else(|| refused(RECONCILE, "forwarded attempt has no original reservation"))?;
        record.check_identity(key, request)?;
        if record.receipt.is_some() {
            return Err(refused(
                RECONCILE,
                "original reservation has a completion lifecycle",
            ));
        }
        return Ok(());
    }
    let record = read_attempt(base, ordinal, Status::Reserved)?
        .ok_or_else(|| refused(RECONCILE, "forwarded attempt has no durable reservation"))?;
    record.check_position(key, request, ordinal, Status::Reserved)
}

pub(super) fn reject(claim: ForwardRequestClaim<'_>) -> Result<(), DaemonError> {
    let ForwardRequestClaim {
        store,
        key,
        request,
        ordinal,
    } = claim;
    if ordinal >= MAX_ATTEMPTS {
        return Err(refused(
            RECONCILE,
            "forwarded attempt is outside its retry bound",
        ));
    }
    let (base, completed) = store.paths(key)?;
    if read_record(&completed)?.is_some() {
        // Reconciliation may already have published a receipt, or an unsuccessful completion
        // write may need recovery. Neither is permission to issue another dispatch attempt.
        return Err(refused(
            RECONCILE,
            "forwarded completion prevents reopening this attempt",
        ));
    }
    // Revalidate ownership and the complete closed prefix, even if files were lost or
    // corrupted after reservation. An old claim cannot release a later ordinal.
    for prior in 0..=ordinal {
        verify_reservation(&base, key, request, prior)?;
        if prior < ordinal {
            let rejection = read_attempt(&base, prior, Status::RejectedBeforeAppend)?
                .ok_or_else(|| refused(RECONCILE, "forwarded retry has an unclosed predecessor"))?;
            rejection.check_position(key, request, prior, Status::RejectedBeforeAppend)?;
        }
    }
    let desired = AttemptRecord {
        key,
        request,
        ordinal,
        status: Status::RejectedBeforeAppend,
    };
    if let Some(existing) = read_attempt(&base, ordinal, Status::RejectedBeforeAppend)? {
        existing.check_position(key, request, ordinal, Status::RejectedBeforeAppend)?;
        return Ok(());
    }
    ensure_absent_suffix(&base, ordinal + 1)?;
    match write_new_bytes(
        &path(&base, ordinal, Status::RejectedBeforeAppend),
        &desired.encode()?,
    ) {
        Ok(()) => Ok(()),
        Err(error) => {
            // Settle an identical complete marker after a lost write/sync acknowledgement.
            // A partial, corrupt or conflicting file is preserved and cannot open a retry.
            if let Some(existing) = read_attempt(&base, ordinal, Status::RejectedBeforeAppend)? {
                existing.check_position(key, request, ordinal, Status::RejectedBeforeAppend)?;
                return Ok(());
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests;
