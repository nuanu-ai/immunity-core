//! What the store holds that the watcher watches by: this machine's id and the checkouts on it.

use std::error::Error;
use std::path::Path;

use rusqlite::Connection;

use super::WatchArgs;
use crate::{checkouts, store, watched};

/// In the same snapshot as the store id, check whether the start time alone can
/// distinguish this watcher's failures from those of the previous one.
pub(super) fn at_start(path: &Path, since: i64) -> Result<(String, bool), crate::outcome::Outcome> {
    store::read(path, |c| {
        let previous = c.query_row(
            "SELECT EXISTS (SELECT 1 FROM watcher_failed WHERE at >= ?1)",
            [since],
            |row| row.get(0),
        )?;
        Ok((store::id(c)?, previous))
    })
}

/// This machine's id and the checkouts the store holds on it, before checking whether any path
/// leads into a guarded folder (`roots::derive_unguarded` checks each checkout once as it walks).
pub(super) fn holds_raw(
    args: &WatchArgs,
) -> Result<(String, Vec<checkouts::Checkout>), Box<dyn Error>> {
    if !store::exists(&args.store)? {
        return Ok((crate::this_machine_named(), Vec::new()));
    }
    let conn = store::open_read_only(&args.store)?;
    let machine = crate::this_machine_or_named(&conn)?;
    let found = held_checkouts_raw(&conn, &machine, &args.home)?;
    Ok((machine, found))
}

/// This machine's id and the checkouts the store holds on it.
pub(super) fn holds(
    args: &WatchArgs,
) -> Result<(String, Vec<checkouts::Checkout>), Box<dyn Error>> {
    let (machine, raw) = holds_raw(args)?;
    let homes = watched::homes(&args.home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    // A watcher started by the app never looks into a folder macOS asks permission for,
    // whatever name leads there: a checkout may have been moved there and linked back
    // since the run that found it. What is held about it is kept as it was.
    let found = raw
        .into_iter()
        .filter(|c| {
            crate::progress::mark(crate::progress::Place::Checkout);
            !matches!(
                crate::guarded::real(&c.path, &homes),
                crate::guarded::Real::Guarded(_)
            )
        })
        .collect();
    Ok((machine, found))
}

/// The checkouts the store holds live on this machine, with their paths: relative to the home
/// folder unless the id gives a full path.
fn held_checkouts_raw(
    conn: &Connection,
    machine: &str,
    home: &Path,
) -> rusqlite::Result<Vec<checkouts::Checkout>> {
    Ok(store::live_checkouts(conn, machine, None)?
        .into_iter()
        .map(|rel| checkouts::Checkout {
            path: checkouts::path_of(home, &rel),
            rel,
        })
        .collect())
}
