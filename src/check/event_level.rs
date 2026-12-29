//! Event-level reading at a full check.

use super::{Args, Run};
use crate::events;
use crate::figures::now_secs;
use std::error::Error;

/// The event level at a full run: program starts as Apple's eslogger recorded them, judged by
/// the published rules, see `events.rs`. A reading that failed is coverage with its reason,
/// never a failed run. It is read and judged at the
/// time it is read, not when the check began: the downloads before it can take minutes, and the
/// collector writes meanwhile. What is since the check goes by the journal (`Since::Check`).
/// `tidy_job` is the cleanup job's launch daemon and `ahead` the log read and judged, both before
/// the run lock (`gather`): only what arrived since is read here.
pub(super) fn read_events(
    run: &mut Run,
    args: &Args,
    tidy_job: events::TidyJob,
    ahead: Option<events::Reader>,
) -> Result<(), Box<dyn Error>> {
    let root = &args.system_root;
    let now = now_secs();
    events::read_after(run.tx, run.run_id, run.machine, root, now, tidy_job, ahead)?;
    Ok(())
}
