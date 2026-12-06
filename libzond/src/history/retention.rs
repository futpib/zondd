use super::{History, audit};
use anyhow::Result;
use rusqlite::OptionalExtension;
use serde::Serialize;
use serde_json::json;

#[derive(Debug, Default, Serialize)]
pub struct Pruned {
    pub rules: usize,
    pub requests: usize,
    pub actions: usize,
}

impl History {
    /// Remove finished state and an audit prefix, retaining attribution for
    /// surviving requests and signed outcomes that cross the time boundary.
    pub fn prune(&mut self, before_unix_ms: u64) -> Result<Pruned> {
        self.verify_chain()?;
        let tx = self
            .0
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let before = i64::try_from(before_unix_ms)?;
        let rules = tx.execute(
            "DELETE FROM rule_states WHERE status NOT IN ('pending','active') AND updated < ?1",
            [before],
        )?;
        let requests = tx.execute("DELETE FROM requests WHERE json_extract(record,'$.status') NOT IN ('received','pending','approved','allowed','running') AND json_extract(record,'$.updated_unix_ms') < ?1", [before])?;
        let mut removed = Pruned {
            rules,
            requests,
            actions: 0,
        };
        tx.execute("DELETE FROM job_output WHERE NOT EXISTS (SELECT 1 FROM requests WHERE id=job_output.request_id)", [])?;
        tx.execute("DELETE FROM job_output_state WHERE NOT EXISTS (SELECT 1 FROM requests WHERE id=job_output_state.request_id)", [])?;

        let head = Self::checkpoint_from(&tx)?;
        let previous = Self::retained_after_from(&tx)?;
        let first_kept: Option<i64> = tx.query_row("SELECT MIN(sequence) FROM actions WHERE time >= ?1 OR request_id IN (SELECT id FROM requests)", [before], |r| r.get(0))?;
        let mut through = first_kept
            .map_or(head.sequence as i64, |n| n.saturating_sub(1))
            .max(previous.sequence as i64);
        // Keep each signed decision beside its retained outcomes. Its observed
        // checkpoint may predate retention; clients report that explicit limit.
        loop {
            let signed: Option<i64> = tx.query_row("SELECT MIN(s.sequence) FROM actions a JOIN actions s ON s.action='signed_decision' AND json_extract(s.detail,'$.proof.nonce')=json_extract(a.detail,'$.actor.receipt_id') AND json_extract(s.detail,'$.actor.device_signing_key')=json_extract(a.detail,'$.actor.device_signing_key') WHERE a.sequence>?1 AND s.sequence<=?1", [through], |r| r.get(0))?;
            match signed {
                Some(n) if n > previous.sequence as i64 => through = n - 1,
                _ => break,
            }
        }
        if through > previous.sequence as i64 {
            let boundary: Option<(i64, String)> = tx.query_row("SELECT sequence,hash FROM actions WHERE sequence<=?1 ORDER BY sequence DESC LIMIT 1", [through], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            if let Some((sequence, hash)) = boundary {
                let boundary = audit::Checkpoint {
                    log_id: head.log_id,
                    sequence: sequence as u64,
                    hash,
                };
                tx.execute("DELETE FROM audit_receipts WHERE (public_key,nonce) IN (SELECT json_extract(detail,'$.proof.public_key'),json_extract(detail,'$.proof.nonce') FROM actions WHERE action='signed_decision' AND sequence<=?1)", [sequence])?;
                removed.actions =
                    tx.execute("DELETE FROM actions WHERE sequence<=?1", [sequence])?;
                tx.execute("INSERT INTO audit_meta(key,value) VALUES ('retained_after',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [serde_json::to_string(&boundary)?])?;
            }
        }
        if removed.rules + removed.requests + removed.actions > 0 {
            Self::insert_action(
                &tx,
                None,
                "history_pruned",
                json!({"before_unix_ms":before_unix_ms,"removed":removed,"retained_after":Self::retained_after_from(&tx)?}),
            )?;
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Reuse freed pages; return substantial free space to the filesystem.
    pub fn reclaim(&self) -> Result<()> {
        let free: i64 = self
            .0
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let pages: i64 = self.0.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        if free >= 256 && free.saturating_mul(4) >= pages {
            self.0.execute_batch("VACUUM")?;
        }
        self.0
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }
}
