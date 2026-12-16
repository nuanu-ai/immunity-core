//! Event-level reading at a full check.

use super::{Args, Run};
use crate::events;
use crate::figures::now_secs;
use std::error::Error;

/// The event level at a full run: program starts as Apple's eslogger recorded them, judged by
/// the published rules, see `events.rs`. A reading that failed is coverage with its reason,
/// never a failed run. Returns how many findings the rules opened. It is read and judged at the
/// time it is read, not when the check began: the downloads before it can take minutes, and the
/// collector writes meanwhile. What is since the check goes by the journal (`Since::Check`).
/// `tidy_job` is the cleanup job's launch daemon as read before the run lock (`gather`).
pub(super) fn read_events(
    run: &mut Run,
    args: &Args,
    tidy_job: events::TidyJob,
) -> Result<usize, Box<dyn Error>> {
    let root = &args.system_root;
    let outcome = events::read(run.tx, run.run_id, run.machine, root, now_secs(), tidy_job)?;
    if ![events::NOT_INSTALLED, events::PAUSED].contains(&outcome.state) {
        run.readers += 1;
    }
    Ok(outcome.opened)
}
