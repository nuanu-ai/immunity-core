//! The items of what is not covered, a step for each group of causes, from the latest readings
//! and the store. `not_covered_at_with` puts them in order, with the few it makes itself.

use super::*;

/// The servers: those whose latest visit did not finish, and apart, those it could not open,
/// each with its reason.
pub(super) fn server_items(
    latest: &[Latest],
    p: &Problems,
    place: impl Fn(&str) -> String,
) -> Vec<Uncovered> {
    let mut out = Vec::new();
    let (unfinished, unopened): (Vec<_>, Vec<_>) = p
        .unreached
        .iter()
        .partition(|u| u.reason.as_deref() == Some(servers::NOT_COMPLETE));
    // A server whose file an earlier probe printed is not checked either: running the server
    // check again is what reads it.
    let mut not_checked: Vec<&str> = unfinished.iter().map(|u| u.scope.as_str()).collect();
    for r in latest.iter().filter(|r| earlier_probe(r)) {
        if !not_checked.contains(&r.scope.as_str()) {
            not_checked.push(&r.scope);
        }
    }
    if !not_checked.is_empty() {
        // Counted from the visits of the servers it counts: another server's visit since says
        // nothing of these. The visit is asked for by its kind, since a reading of another kind
        // may be left from an earlier file.
        let visited = latest.iter().filter(|r| {
            r.reader == servers::READER
                && r.kind == servers::VISIT
                && not_checked.contains(&r.scope.as_str())
        });
        out.push(Uncovered {
            since: visited.map(|r| r.at).min(),
            examples: not_checked
                .iter()
                .map(|s| Example::named(place(s)))
                .collect(),
            ..Uncovered::new(&SERVERS_NOT_CHECKED, not_checked.len())
        });
    }
    if !unopened.is_empty() {
        out.push(Uncovered {
            since: unopened.iter().map(|u| u.since).min(),
            examples: unopened
                .iter()
                .map(|u| with_reason(place(&u.scope), u.reason.as_deref()))
                .collect(),
            ..Uncovered::new(&SERVERS_NOT_OPENED, unopened.len())
        });
    }
    out
}

/// Readings that failed, of those `served`: those kept closed by permissions, which the owner can
/// open, and the rest. On a server that could not be opened they are implied by it and told there.
/// Then, of `latest`, the files of another account closed to this one.
pub(super) fn failed_items(
    conn: &Connection,
    latest: &[Latest],
    served: &[Latest],
    p: &Problems,
    this: Option<&str>,
    place: impl Fn(&str) -> String,
) -> rusqlite::Result<Vec<Uncovered>> {
    let mut out = Vec::new();
    let away: BTreeSet<&str> = p.unreached.iter().map(|u| u.scope.as_str()).collect();
    let failures: Vec<&Latest> = served
        .iter()
        .filter(|r| failed(r) && !earlier_probe(r))
        .filter(|r| !(r.reader == servers::READER && away.contains(r.scope.as_str())))
        .collect();
    let (mut closed, mut other): (Vec<&Latest>, Vec<&Latest>) = (Vec::new(), Vec::new());
    for r in failures {
        let unread = r.unread(conn)?;
        if not_permitted(&unread) {
            closed.push(r);
        }
        if failed_otherwise(&unread) {
            other.push(r);
        }
    }
    // Files of another account closed to this one and never read here: their source does not
    // give them, so the cause stored is `not_given`. One read here before failed, and is among
    // `other`, said with what could not be read (`closed::cause`).
    let theirs: Vec<&Latest> = latest
        .iter()
        .filter(|r| r.cause.as_deref() == Some(store::Cause::NotGiven.literal()))
        .filter(|r| crate::closed::of_another(r.reason.as_deref()))
        .collect();
    for (cause, list) in [
        (&NOT_PERMITTED, closed),
        (&READING_FAILED, other),
        (&OTHER_ACCOUNTS, theirs),
    ] {
        if list.is_empty() {
            continue;
        }
        let mut examples: Vec<Example> = Vec::new();
        for r in &list {
            let e = with_reason(place(&r.scope), r.reason.as_deref());
            if !examples.contains(&e) {
                examples.push(e);
            }
        }
        let of = list
            .iter()
            .map(|r| (r.reader.as_str(), r.kind.as_str(), r.scope.as_str()));
        let kinds = kinds_read_by(conn, of, this)?;
        out.push(Uncovered {
            scope: first_scope(list.iter().map(|r| r.scope.as_str()), this),
            since: list.iter().map(|r| r.at).max(),
            examples,
            kinds,
            ..Uncovered::new(cause, list.len())
        });
    }
    Ok(out)
}

/// The event level as served, each state with its own words, and what it does not record while it
/// runs; a failed reading of it is in `failed_items`.
pub(super) fn event_level_items(l: &crate::events::Level) -> Vec<Uncovered> {
    let mut out = Vec::new();
    let cause = match l.state.as_str() {
        // Paused offers what not installed does: turning it on is the same install.
        crate::events::NOT_INSTALLED | crate::events::PAUSED => Some(&EVENTS_OFF),
        crate::events::REFUSED => Some(&EVENTS_REFUSED),
        crate::events::FAILING => Some(&EVENTS_FAILING),
        crate::events::SILENT => Some(&EVENTS_SILENT),
        _ => None,
    };
    if let Some(cause) = cause {
        out.push(Uncovered {
            // Silent since the last write; else since the reading that found it so.
            since: if l.state == crate::events::SILENT {
                l.written
            } else {
                Some(l.read_at)
            },
            // Read cut (`events::level`), as every reader of it reads it.
            value: l
                .said
                .as_ref()
                .map(crate::secrets::Text::said)
                .filter(|s| !s.is_empty()),
            ..Uncovered::new(cause, 1)
        });
    }
    // Recording program starts, not files: the rules for files do not watch. The collector
    // installed records less than this build reads, a fault while it stays so.
    if let Some(since) = l.files_not_collected() {
        out.push(Uncovered {
            since: Some(since),
            fault: true,
            ..Uncovered::new(&FILES_NOT_COLLECTED, 1)
        });
    }
    // File event kinds beyond `create` and `rename` not recorded here while the collector runs:
    // a limit, never a fault.
    let missing = l.kinds_not_collected();
    if !missing.is_empty() {
        let mut reasons: Vec<String> = Vec::new();
        for (_, why) in &missing {
            if !reasons.contains(why) {
                reasons.push(why.clone());
            }
        }
        out.push(Uncovered {
            since: Some(l.read_at),
            examples: missing
                .iter()
                .map(|(kind, _)| Example::named(*kind))
                .collect(),
            reasons,
            ..Uncovered::new(&FILE_KINDS_NOT_COLLECTED, missing.len())
        });
    }
    if let Some(why) = l.forks_not_collected() {
        out.push(Uncovered {
            since: Some(l.read_at),
            reasons: vec![why.to_string()],
            ..Uncovered::new(&FORKS_NOT_COLLECTED, 1)
        });
    }
    out
}

/// What the latest readings of tools left unread: Tailscale that is not connected, and the tools
/// read before and not found now.
pub(super) fn tool_items(conn: &Connection, latest: &[Latest]) -> rusqlite::Result<Vec<Uncovered>> {
    let mut out = Vec::new();
    // Tailscale that is not connected, as its latest reading left it, since the tailnet was
    // last read in full. A state not readable this time is in `failed_items`.
    if let Some((r, t)) = latest
        .iter()
        .filter(|r| r.reader == crate::tailnet::READER)
        .find_map(|r| Some((r, crate::tailnet::told(r.reason.as_deref()?)?)))
        .filter(|(_, t)| !t.retry)
    {
        out.push(Uncovered {
            since: r.last_full,
            reasons: vec![t.reason.to_string()],
            ..Uncovered::new(
                if t.yours {
                    &TAILNET_NEEDS_YOU
                } else {
                    &TAILNET_OFF
                },
                1,
            )
        });
    }

    // Tools an earlier check read and this one did not find at the places it looks: one item,
    // since the oldest last full reading of them.
    let mut lost: Vec<&Latest> = Vec::new();
    // The places each was looked for, whole: names from the Mac, given apart.
    let mut examples: Vec<Example> = Vec::new();
    for r in latest.iter().filter(|r| r.completeness == "none") {
        let before = examples.len();
        let unread = r.unread(conn)?.into_iter();
        let looked_for = unread.filter(|u| u.how == crate::tools::LOOKED_FOR);
        examples.extend(looked_for.filter_map(|u| u.path).map(Example::named));
        if examples.len() > before {
            lost.push(r);
        }
    }
    if !lost.is_empty() {
        let mut what: Vec<&'static str> = Vec::new();
        for r in &lost {
            let name = match r.reader.as_str() {
                crate::brew::READER => crate::brew::NAME,
                crate::tailnet::READER => crate::tailnet::NAME,
                _ => continue,
            };
            if !what.contains(&name) {
                what.push(name);
            }
        }
        let n = what.len();
        if n > 0 {
            out.push(Uncovered {
                since: lost.iter().filter_map(|r| r.last_full).min(),
                examples,
                what,
                ..Uncovered::new(&TOOL_LOST, n)
            });
        }
    }
    Ok(out)
}

/// The watched files and folders not read because their path leads into a folder macOS protects,
/// each by its name with why, but those read here before, which are among `lost`.
pub(super) fn guarded_places_item(
    conn: &Connection,
    latest: &[Latest],
    lost: &[crate::fault::Lost],
    this: Option<&str>,
    place: impl Fn(&str) -> String,
) -> rusqlite::Result<Option<Uncovered>> {
    let mut places: BTreeMap<String, Option<&str>> = BTreeMap::new();
    let mut of = Vec::new();
    for r in (latest.iter()).filter(|r| r.reader == watched::READER && r.kind != guarded::KIND) {
        let mut found = Vec::new();
        if r.kind == watched::CONTENT {
            // The content of a file, not given and no file another account closed.
            if r.cause.as_deref() == Some(store::Cause::NotGiven.literal())
                && !crate::closed::of_another(r.reason.as_deref())
            {
                found.push((r.scope.clone(), r.reason.as_deref()));
            }
        } else if let Some(this) = this {
            let unread = r.unread(conn)?;
            // The reading's reason names all it did not read, so it is a place's own only alone.
            let why = match unread.len() {
                1 => r.reason.as_deref(),
                _ => Some("it leads into a folder macOS asks permission for"),
            };
            let guarded = unread.iter().filter(|u| u.how == guarded::HOW);
            let paths = guarded.filter_map(|u| u.path.as_deref());
            found.extend(paths.map(|path| (format!("file:{this}/{path}"), why)));
        }
        found.retain(|(id, _)| !lost.iter().any(|l| l.id == *id));
        if !found.is_empty() {
            of.push(r);
            places.extend(found);
        }
    }
    if places.is_empty() {
        return Ok(None);
    }
    let kinds = (of.iter()).map(|r| (r.reader.as_str(), r.kind.as_str(), r.scope.as_str()));
    let kinds = kinds_read_by(conn, kinds, this)?;
    Ok(Some(Uncovered {
        since: of.iter().map(|r| r.at).max(),
        examples: (places.iter())
            .map(|(id, why)| with_reason(place(id), *why))
            .collect(),
        kinds,
        ..Uncovered::new(&PLACES_GUARDED, places.len())
    }))
}

/// What was found here and this version does not read (`lacks`, or as `lacks_of` gives it): files
/// it does not understand, package managers, and what runs by itself (`autorun_items`).
pub(super) fn not_understood_items(
    conn: &Connection,
    latest: &[Latest],
    lacks: Option<&[(String, String, Option<String>)]>,
    this: Option<&str>,
) -> rusqlite::Result<Vec<Uncovered>> {
    let mut out = Vec::new();
    let all_lacks = match lacks {
        Some(l) => l.to_vec(),
        None => lacks_of(conn, latest)?,
    };
    let (ways, lacks): (Vec<_>, Vec<_>) = all_lacks
        .into_iter()
        .partition(|(_, what, _)| what == autorun::OTHER_WAY);
    let (in_home, lacks): (Vec<_>, Vec<_>) = lacks
        .into_iter()
        .partition(|(_, what, _)| what == autorun::OTHER_HOME);
    // Package managers on this Mac are told in their own item, below.
    let (managers, lacks): (Vec<_>, Vec<_>) = lacks
        .into_iter()
        .partition(|(_, what, _)| what == crate::managers::NO_READER);

    // What this version does not understand otherwise, wherever it was found: one item, the
    // kinds counted once each.
    let kinds: BTreeSet<String> = lacks
        .iter()
        .map(|(_, what, name)| plain_lack(what, name.as_deref()))
        .collect();
    if !kinds.is_empty() {
        out.push(Uncovered {
            scope: first_scope(lacks.iter().map(|(s, _, _)| s.as_str()), this),
            examples: names_first(&kinds)
                .into_iter()
                .map(Example::named)
                .collect(),
            ..Uncovered::new(&NOT_UNDERSTOOD, kinds.len())
        });
    }
    // Package managers on this Mac that no reader reads, each named by its row.
    let names: Vec<String> = managers.into_iter().filter_map(|(_, _, n)| n).collect();
    if !names.is_empty() {
        out.push(Uncovered {
            count: names.len(),
            examples: names.into_iter().map(Example::named).collect(),
            ..Uncovered::new(&OTHER_MANAGERS, 0)
        });
    }
    out.extend(autorun_items(conn, latest, this, &ways, &in_home)?);
    Ok(out)
}

/// What runs by itself and is not read: the `ways` of projects, then the places of the home
/// folder (`in_home`).
fn autorun_items(
    conn: &Connection,
    latest: &[Latest],
    this: Option<&str>,
    ways: &[(String, String, Option<String>)],
    in_home: &[(String, String, Option<String>)],
) -> rusqlite::Result<Vec<Uncovered>> {
    let mut out = Vec::new();
    // What runs by itself in projects, against the table of every known way: how many this
    // version reads, and how many of the others the latest look at projects found here. Told
    // once projects were looked at.
    let looked = latest.iter().any(|r| {
        r.reader == watched::READER
            && r.kind == autorun::OTHERS_KIND
            && this.is_some_and(|t| r.scope == t)
    });
    if looked {
        let names: BTreeSet<&str> = ways.iter().filter_map(|(_, _, n)| n.as_deref()).collect();
        let gap = ways_gap(conn, latest, this)?;
        out.push(Uncovered {
            since: latest
                .iter()
                .filter(|r| r.kind == autorun::OTHERS_KIND)
                .map(|r| r.at)
                .max(),
            examples: way_examples(&names),
            // None of the ways not read is in a project here: what is left is the version's.
            every_mac: names.is_empty(),
            read_whole: gap.is_none(),
            reasons: gap.into_iter().collect(),
            ..Uncovered::new(&PROJECT_AUTORUN, names.len())
        });
    }
    // The same for the places of the home folder, told once the home folder was looked at.
    let home_read = latest
        .iter()
        .filter(|r| {
            r.reader == watched::READER
                && r.kind == autorun::HOME_OTHERS_KIND
                && this.is_some_and(|t| r.scope == t)
        })
        .map(|r| r.at)
        .max();
    if home_read.is_some() {
        let names: BTreeSet<&str> = in_home
            .iter()
            .filter_map(|(_, _, n)| n.as_deref())
            .collect();
        out.push(Uncovered {
            since: home_read,
            examples: way_examples(&names),
            every_mac: names.is_empty(),
            ..Uncovered::new(&HOME_AUTORUN, names.len())
        });
    }
    Ok(out)
}

/// The public threat data not current at `now`: the catalogue, and once a run has finished
/// (`has_finished`) the vulnerability data.
pub(super) fn threat_data_items(
    conn: &Connection,
    catalogue: Option<&Catalogue>,
    has_finished: bool,
    now: i64,
) -> rusqlite::Result<Vec<Uncovered>> {
    let mut out = Vec::new();
    // A download of the catalogue that failed, told with why in a person's words: the network's
    // doing, which the owner can take up, or what passes by itself. It is told only once the
    // catalogue read before is not current, or when it was never read, by the rule for a failed
    // download (`vulnerabilities::read_not_current`).
    if let Some(Catalogue::Failed { reason, last, .. }) = catalogue
        && crate::vulnerabilities::read_not_current(
            last.map(|(at, _)| at),
            now,
            crate::threats::CURRENT_FOR,
        )
        .is_some()
    {
        let why = crate::threats::why(reason);
        out.push(Uncovered {
            since: last.map(|(at, _)| at),
            value: Some(crate::secrets::said(reason)),
            reasons: vec![why.said.to_string()],
            ..Uncovered::new(
                if why.yours {
                    &THREATS_FIXABLE
                } else {
                    &THREATS_UNREAD
                },
                1,
            )
        });
    }
    // The vulnerability data answers rest on, after a run has read it, judged at the time of the
    // answer as the answers and the catalogue are: current or not, and why not, matched feed by
    // matched feed (`vulnerabilities::matched_feeds`): why its latest download failed, else why
    // what it holds is not current. A feed of an ecosystem not matched has its failure on the
    // line of downloads alone.
    if has_finished {
        let fresh = crate::vulnerabilities::matched_freshness(conn, now)?;
        let old: Vec<_> = fresh.iter().filter(|f| f.not_current.is_some()).collect();
        if !old.is_empty() {
            let since = old.iter().filter_map(|f| f.reading.map(|r| r.1)).min();
            let (mut reasons, mut failures, mut yours) = (Vec::new(), Vec::new(), false);
            for f in old {
                let Some(not_current) = f.not_current.as_deref() else {
                    continue;
                };
                let failed = crate::osv::last_failure(conn, f.feed.source)?;
                let ecosystem = f.feed.ecosystem;
                match failed {
                    Some(reason) => {
                        let why = crate::threats::why(&reason);
                        yours |= why.yours;
                        reasons.push(format!("{ecosystem}: {}", why.said));
                        failures.push(format!("{ecosystem}: {}", crate::secrets::said(&reason)));
                    }
                    None => reasons.push(format!("{ecosystem}: {not_current}")),
                }
            }
            out.push(Uncovered {
                since,
                reasons,
                value: (!failures.is_empty()).then(|| failures.join("; ")),
                ..Uncovered::new(
                    if yours {
                        &VULNERABILITY_DATA_FIXABLE
                    } else {
                        &VULNERABILITY_DATA_OLD
                    },
                    1,
                )
            });
        }
    }
    Ok(out)
}
