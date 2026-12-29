//! The steps of the findings: a new finding of a package and the end of those a run no longer holds,
//! for `hold`, and the query of every finding and what a row of it says, for `all_with`.

use super::*;

/// Opens occurrence `n` of what `rule` finds about the package `held`: its row, the journal entry
/// that says what it was found for, and what it rests on.
pub(super) fn open_held(
    tx: &Transaction,
    rule: &str,
    held: &Held,
    n: i64,
    run_id: &str,
    at: i64,
) -> rusqlite::Result<()> {
    let Held {
        about,
        found,
        release,
        read,
    } = held;
    let id = short_id('f', &[&crate::store::id(tx)?, rule, about, &n.to_string()]);
    tx.execute(
        "INSERT INTO finding (id, rule, about, occurrence, state, change, first_seen_at,
                              first_seen_run, last_seen_at, last_seen_run)
         VALUES (?1, ?2, ?3, ?4, 'open', 'new', ?5, ?6, ?5, ?6)",
        params![id, rule, about, n, at, run_id],
    )?;
    journal(
        tx,
        at,
        run_id,
        "finding_raised",
        &id,
        rule,
        about,
        json!({ "found": found }),
    )?;
    for seq in release.iter().chain(read) {
        tx.execute(
            "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
            params![id, seq],
        )?;
    }
    Ok(())
}

/// Ends each finding of `rule` that stands about a thing not in `now`, when the run knows the
/// thing's state (`known`): it is cleared, or its change becomes `gone` once (`OPEN_WHEN_GONE`).
pub(super) fn end_absent(
    tx: &Transaction,
    rule: &str,
    now: &[Held],
    known: &dyn Fn(&str) -> rusqlite::Result<bool>,
    run_id: &str,
    at: i64,
) -> rusqlite::Result<()> {
    type Standing = (String, String, String, Option<String>, String);
    let standing: Vec<Standing> = tx
        .prepare(
            "SELECT id, about, state, change, last_seen_run FROM finding
             WHERE rule = ?1 AND state != 'cleared'",
        )?
        .query_map([rule], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (id, about, state, change, since) in standing {
        if now.iter().any(|h| h.about == about) || !known(&about)? {
            continue;
        }
        // Why it ended and what it was about, kept in the entry that says so, which it then
        // rests on. The code of a malicious package may have run when it was installed, which
        // stays true whatever the lockfiles or the data say later: the core never clears that
        // finding, and only the person's answer ends it. One the person saw is closed already.
        let (why, was) = crate::vulnerabilities::ended(tx, rule, &about, &since)?;
        let stays = OPEN_WHEN_GONE.contains(&rule) && state != "seen";
        let (entry, text) = if stays {
            if change.as_deref() == Some("gone") {
                continue;
            }
            tx.execute("UPDATE finding SET change = 'gone' WHERE id = ?1", [&id])?;
            (
                "finding_raised",
                json!({"change": "gone", "why": why, "was": was}),
            )
        } else {
            tx.execute("UPDATE finding SET state = 'cleared' WHERE id = ?1", [&id])?;
            ("finding_cleared", json!({"why": why, "was": was}))
        };
        journal(tx, at, run_id, entry, &id, rule, &about, text)?;
        tx.execute(
            "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
            params![id, tx.last_insert_rowid()],
        )?;
    }
    Ok(())
}

/// The query of every finding, newest first, whose rows `found_row` reads; its one parameter is the
/// kind of a Git hook.
pub(super) fn every_finding() -> String {
    let whens = BECAME.map(|(rule, predicate)| format!("WHEN '{rule}' THEN '{predicate}'"));
    let became = format!("CASE f.rule {} END", whens.join(" "));
    // What only some findings can have is asked of those alone: where a thing is installed, which
    // `integrity` writes of components of a machine; what a fact became (`BECAME`) or why a place
    // was not read; and whether a place is a Git hook (`tool_of`), of a file or a checkout.
    format!(
        "SELECT id, rule, about, state, change, first_seen_at, first_seen_run, last_seen_at,
                last_seen_run, answered_at, reason, until_at,
                CASE WHEN f.about >= 'component:machine:' AND f.about < 'component:machine;' THEN
                (SELECT object FROM assertion a WHERE a.subject = f.about
                   AND a.predicate = 'installed_at' ORDER BY a.id DESC LIMIT 1) END,
                CASE WHEN f.change = 'not read' OR {became} IS NOT NULL THEN
                (SELECT j.new_value FROM finding_basis b JOIN journal j ON j.seq = b.journal
                 WHERE b.finding = f.id
                   AND ((j.entry IN ('added', 'changed') AND j.predicate = {became})
                        OR (f.change = 'not read' AND j.entry = 'not_read'))
                 ORDER BY j.seq DESC LIMIT 1) END,
                via,
                EXISTS (SELECT 1 FROM finding g WHERE g.rule = f.rule AND g.about = f.about
                          AND g.occurrence > f.occurrence),
                CASE WHEN f.change = 'not read'
                       AND NOT EXISTS (SELECT 1 FROM finding_basis b
                                       JOIN journal j ON j.seq = b.journal
                                       WHERE b.finding = f.id AND j.entry != 'not_read')
                     THEN (SELECT j.at FROM finding_basis b
                           JOIN journal j ON j.seq = b.journal
                           WHERE b.finding = f.id AND j.entry = 'not_read'
                           ORDER BY j.seq DESC LIMIT 1)
                END,
                {},
                CASE WHEN f.about >= 'file:' AND f.about < 'file;'
                       OR f.about >= 'checkout:' AND f.about < 'checkout;' THEN
                EXISTS (SELECT 1 FROM assertion a WHERE a.subject = f.about
                          AND a.predicate = 'watched_as' AND a.kind = ?1)
                OR EXISTS (SELECT 1 FROM finding_basis b JOIN journal j ON j.seq = b.journal
                           WHERE b.finding = f.id AND j.kind = ?1)
                ELSE 0 END
         FROM finding f ORDER BY last_seen_at DESC, rule, about, id",
        again()
    )
}

/// A finding from a row of `every_finding`, with its state at `now`, where it is, its checkout and
/// the tool that runs it; what takes another query is left empty.
pub(super) fn found_row(
    r: &rusqlite::Row,
    checkouts: &BTreeSet<String>,
    this: Option<&This>,
    now: i64,
) -> rusqlite::Result<Found> {
    let (state, answered_at, until, last): (String, Option<i64>, Option<i64>, i64) =
        (r.get(3)?, r.get(9)?, r.get(11)?, r.get(7)?);
    let again = r.get::<_, Option<bool>>(17)?.unwrap_or(false);
    let about: String = r.get(2)?;
    let checkout = match crate::events::group(&about) {
        _ if about.starts_with("component:") => Some(Checkout::OfComponent),
        Some((at, _)) => at
            .filter(|at| at.starts_with("checkout:"))
            .map(|at| Checkout::Id(at.to_string())),
        _ => crate::unit::place_of(&about).and_then(|(machine, unit)| {
            crate::baseline::deepest_checkout(checkouts, machine, unit)
                .map(|rel| Checkout::Id(format!("checkout:{machine}/{rel}")))
        }),
    };
    let hook: bool = r.get(18)?;
    let tool = crate::unit::place_of(&about).and_then(|(machine, unit)| {
        autorun::tool_of(unit, hook, |rel| {
            checkouts.contains(&format!("{machine}/{rel}"))
        })
    });
    // Where it is installed, as the reader wrote it: under the home folder when it does
    // not start at the root.
    let installed: Option<String> = r.get(12)?;
    Ok(Found {
        id: r.get(0)?,
        rule: r.get(1)?,
        place: match installed {
            Some(path) if path.starts_with('/') => path,
            Some(path) => format!("~/{path}"),
            None => place(&about, this),
        },
        about,
        state: state_at(state, until, again, now),
        change: r.get(4)?,
        first_seen: (r.get(5)?, r.get(6)?),
        last_seen: (last, r.get(8)?),
        answered_at,
        reason: r
            .get::<_, Option<String>>(10)?
            .map(|s| crate::secrets::Kept::AnswerReason.read(&s)),
        until,
        became: r.get(13)?,
        thing: None,
        via: r.get(14)?,
        superseded: r.get(15)?,
        untold: false,
        in_force: false,
        sampled: None,
        verdicts: None,
        unread_at: r.get(16)?,
        checkout,
        tool,
    })
}
