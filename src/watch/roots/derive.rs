//! Deriving the watched roots and folder filter table in one pass over the file system.
//!
//! Nothing is kept from one look to the next and no guarded-folder identity is kept across
//! checkouts. Within one look, shared Git sources and shared configured hook folders are resolved
//! once for all checkouts that use them, sibling places in a folder share one resolution of their
//! parent folder, and each checkout resolves its own root once before stepping directly into its
//! non-symlink children with a single `lstat` per watched name.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::look::Absent;
use crate::watched::Reading;
use crate::{autorun, checkouts, fsevents, git_hooks, guarded, watched};

use super::{Builder, Derived, EntryKind, Link, Listing, Readings, Signature, Watched};

/// Tree of relative checkout file paths from `autorun::files()`, pre-sorted by component name
/// once per look so every checkout folder's entries are built in sorted order without re-sorting.
enum PlanKind {
    File(Readings),
    Subdir(DirPlan),
}

struct DirPlan {
    entries: Vec<(&'static str, PlanKind)>,
    all_readings: Readings,
}

#[derive(Default)]
struct DirPlanBuilder {
    files: BTreeMap<&'static str, Vec<Arc<Reading>>>,
    subdirs: BTreeMap<&'static str, DirPlanBuilder>,
}

impl DirPlanBuilder {
    fn insert(&mut self, parts: &[&'static str], reading: Arc<Reading>) {
        if parts.len() == 1 {
            self.files.entry(parts[0]).or_default().push(reading);
        } else {
            self.subdirs
                .entry(parts[0])
                .or_default()
                .insert(&parts[1..], reading);
        }
    }

    fn finish(self) -> DirPlan {
        let mut all = Vec::new();
        let mut entries = Vec::new();
        for (name, rs) in self.files {
            let readings = Readings::from_vec(rs).expect("file plan entry has a reading");
            all.extend(readings.as_slice().iter().cloned());
            entries.push((name, PlanKind::File(readings)));
        }
        for (name, sub) in self.subdirs {
            let plan = sub.finish();
            all.extend(plan.all_readings.as_slice().iter().cloned());
            entries.push((name, PlanKind::Subdir(plan)));
        }
        entries.sort_by_key(|(name, _)| *name);
        let all_readings = Readings::from_vec(all).expect("dir plan has a reading");
        DirPlan {
            entries,
            all_readings,
        }
    }
}

fn build_checkout_plan(for_machine: &mut impl FnMut(&str) -> Arc<Reading>) -> DirPlan {
    let mut tree = DirPlanBuilder::default();
    for (rel, kind) in autorun::files() {
        let parts: Vec<&'static str> = rel.split('/').collect();
        tree.insert(&parts, for_machine(&kind));
    }
    tree.finish()
}

struct FolderItem {
    name: OsString,
    orig_path: PathBuf,
    folder: bool,
    readings: Readings,
}

#[derive(Default)]
struct ConfiguredFolder {
    worktree: Vec<Arc<Reading>>,
    receive: Vec<Arc<Reading>>,
}

/// What every step of one pass over the watched places reads and adds to.
struct Pass<'a> {
    homes: &'a [&'a Path],
    /// The time before which a change time is settled for a signature (`settled_before`).
    settled: i64,
    links: Vec<Link>,
    builder: Builder,
}

/// Derives the watched roots and folder filter table in one pass over the watched places.
/// When `skip_guarded` is true, checkouts whose path leads into a guarded folder are skipped
/// during the pass instead of requiring a separate `guarded::real` pre-pass over all checkouts.
#[allow(clippy::too_many_arguments)]
pub(super) fn derive(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    homes: &[&Path],
    parsed: &mut git_hooks::Parsed,
    settled_before: i64,
    skip_guarded: bool,
) -> Derived {
    let mut pass = Pass {
        homes,
        settled: settled_before,
        links: Vec::new(),
        builder: Builder::default(),
    };

    // Always include the home folder and each checkout folder as root candidates so checkouts
    // coming or going under the home folder never change the roots, and an external checkout
    // gets one root instead of one per subfolder.
    if let (guarded::Real::At(root), Some(_)) = guarded::real_checked(home, homes) {
        pass.builder.add_candidate(&root);
    }

    let mut machine_readings: HashMap<String, Arc<Reading>> = HashMap::new();
    let mut for_machine = |kind: &str| -> Arc<Reading> {
        if let Some(r) = machine_readings.get(kind) {
            return Arc::clone(r);
        }
        let r = Arc::new((machine.to_string(), kind.to_string()));
        machine_readings.insert(kind.to_string(), Arc::clone(&r));
        r
    };

    for (parent, items) in machine_items(home, system, &mut for_machine) {
        crate::progress::mark(crate::progress::Place::Folder);
        resolve_folder_items(&parent, items, &mut pass);
    }

    resolve_checkouts(
        home,
        system,
        machine,
        found,
        parsed,
        skip_guarded,
        &mut for_machine,
        &mut pass,
    );

    let Pass {
        mut links, builder, ..
    } = pass;
    let mut derived = builder.finish(settled_before);
    links.sort_unstable();
    links.dedup();
    derived.table.links = links;
    derived.table.homes = homes.iter().map(|h| h.to_path_buf()).collect();
    derived
}

/// The watched places of the home folder and of the system, from the table of places and the
/// home folder's own list, grouped by their parent folder.
fn machine_items(
    home: &Path,
    system: &Path,
    for_machine: &mut impl FnMut(&str) -> Arc<Reading>,
) -> BTreeMap<PathBuf, Vec<FolderItem>> {
    let mut folder_groups: BTreeMap<PathBuf, Vec<FolderItem>> = BTreeMap::new();
    let mut push_grouped = |path: PathBuf, folder: bool, reading: Arc<Reading>| {
        let parent = path.parent().expect("watched place has a parent");
        let name = path.file_name().expect("watched place has a file name");
        let item = FolderItem {
            name: name.to_os_string(),
            orig_path: path.clone(),
            folder,
            readings: Readings::One(reading),
        };
        if let Some(list) = folder_groups.get_mut(parent) {
            list.push(item);
        } else {
            folder_groups.insert(parent.to_path_buf(), vec![item]);
        }
    };

    for (p, (_, kind)) in autorun::places().filter(|(p, _)| p.watch == autorun::Watch::Live) {
        let folder = p.part == autorun::Part::Entries;
        match p.scope {
            autorun::Scope::Home => {
                let reading = for_machine(kind);
                for path in p.paths {
                    push_grouped(home.join(path), folder, Arc::clone(&reading));
                }
            }
            autorun::Scope::System => {
                let reading = for_machine(kind);
                for path in p.paths {
                    push_grouped(system.join(path), folder, Arc::clone(&reading));
                }
            }
            _ => {}
        }
    }
    for (place, folder, kind) in autorun::home_places() {
        let reading = for_machine(&kind);
        push_grouped(home.join(place), folder, reading);
    }
    folder_groups
}

/// Resolves what is watched for the checkouts in `found`: the hooks, Git configuration and files
/// of each, then once for all of them the Git configuration files they share and the hook folders
/// their configuration names. Leaves in `parsed` what Git parsed, for the next look.
#[allow(clippy::too_many_arguments)]
fn resolve_checkouts(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    parsed: &mut git_hooks::Parsed,
    skip_guarded: bool,
    for_machine: &mut impl FnMut(&str) -> Arc<Reading>,
    pass: &mut Pass,
) {
    let mut git: Option<git_hooks::Config> = None;
    let mut checkout_plan: Option<DirPlan> = None;
    let mut active_hooks: Vec<Arc<Reading>> = Vec::with_capacity(found.len());
    let mut configured_groups: BTreeMap<PathBuf, ConfiguredFolder> = BTreeMap::new();

    for c in found {
        crate::progress::mark(crate::progress::Place::Checkout);
        let (real_res, guard) = guarded::real_checked(&c.path, pass.homes);
        if skip_guarded && matches!(real_res, guarded::Real::Guarded(_)) {
            continue;
        }
        let git = git.get_or_insert_with(|| {
            git_hooks::Config::new(home, system, pass.homes, std::mem::take(parsed))
        });
        let plan = checkout_plan.get_or_insert_with(|| build_checkout_plan(for_machine));
        let hook = Arc::new((
            format!("checkout:{machine}/{}", c.rel),
            watched::HOOK_KIND.to_string(),
        ));
        active_hooks.push(Arc::clone(&hook));

        let fast_checkout = match (real_res, guard) {
            (guarded::Real::At(real), Some(guard)) => {
                pass.builder.add_candidate(&real);
                // `fsevents::refuses` on an existing real directory is only reached by a
                // non-UTF-8 path on a real second volume.
                if !guard.is_volumes_parent() && fsevents::refuses(&real).is_none() {
                    Some(real)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(real) = fast_checkout {
            resolve_checkout_git(c, &real, &hook, git, home, &mut configured_groups, pass);
            resolve_plan_dir(&real, &c.path, plan, pass);
        } else {
            resolve_checkout_fallback(c, &hook, plan, git, home, &mut configured_groups, pass);
        }
    }

    if let Some(git) = git {
        if let Some(all_hooks) = Readings::from_vec(active_hooks) {
            let mut source_groups: BTreeMap<PathBuf, Vec<FolderItem>> = BTreeMap::new();
            for config in git.sources() {
                let parent = config.parent().expect("git config source has a parent");
                let name = config.file_name().expect("git config source has a name");
                source_groups
                    .entry(parent.to_path_buf())
                    .or_default()
                    .push(FolderItem {
                        name: name.to_os_string(),
                        orig_path: config.clone(),
                        folder: false,
                        readings: all_hooks.clone(),
                    });
            }
            for (parent, items) in source_groups {
                resolve_folder_items(&parent, items, pass);
            }
        }
        resolve_configured_folders(configured_groups, pass);
        // The look decides what is kept, and one with no checkout keeps nothing: a reading only adds.
        *parsed = git.parsed();
    } else {
        *parsed = Default::default();
    }
}

fn record_configured(
    folder: git_hooks::Folder,
    hook: &Arc<Reading>,
    configured_groups: &mut BTreeMap<PathBuf, ConfiguredFolder>,
) -> bool {
    match folder {
        git_hooks::Folder::Configured { worktree, receive } => {
            configured_groups
                .entry(worktree)
                .or_default()
                .worktree
                .push(Arc::clone(hook));
            configured_groups
                .entry(receive)
                .or_default()
                .receive
                .push(Arc::clone(hook));
            false
        }
        git_hooks::Folder::Unknown(git_hooks::Unread::GitFile) => true,
        _ => false,
    }
}

fn resolve_checkout_git(
    c: &checkouts::Checkout,
    real: &Path,
    hook: &Arc<Reading>,
    git: &git_hooks::Config,
    home: &Path,
    configured_groups: &mut BTreeMap<PathBuf, ConfiguredFolder>,
    pass: &mut Pass,
) {
    let hook_readings = Readings::One(Arc::clone(hook));
    let real_git = real.join(".git");
    let orig_git = c.path.join(".git");
    if let Ok(m) = std::fs::symlink_metadata(&real_git)
        && m.is_dir()
    {
        // Sorted order: "commondir" < "config" < "config.worktree".
        let mut git_entries: Vec<(PathBuf, Watched, bool)> = Vec::with_capacity(3);
        for name in ["commondir", "config", "config.worktree"] {
            resolve_child_into(
                &real_git,
                &orig_git,
                OsStr::new(name),
                &hook_readings,
                pass,
                &mut git_entries,
            );
        }
        let real_hooks = real_git.join("hooks");
        let hooks_fallback = if let Ok(hm) = std::fs::symlink_metadata(&real_hooks)
            && hm.is_dir()
        {
            let listing = Listing::of_dir(
                &real_hooks,
                Signature::from_meta(&hm, pass.settled),
                pass.settled,
            );
            add_dir_links_readings(&real_hooks, &listing, &hook_readings, pass);
            pass.builder
                .add_subtree(real_hooks, hook_readings.clone(), listing);
            false
        } else {
            true
        };
        pass.builder.insert_sorted_folder(real_git, git_entries);
        if hooks_fallback {
            resolve_place_readings(&orig_git.join("hooks"), true, &hook_readings, pass);
        }
        let folder = git.folder(&c.path, home, pass.homes, &[]);
        let _ = record_configured(folder, hook, configured_groups);
        return;
    }

    resolve_place_readings(&orig_git.join("hooks"), true, &hook_readings, pass);
    for name in ["config", "config.worktree", "commondir"] {
        resolve_place_readings(&orig_git.join(name), false, &hook_readings, pass);
    }
    let folder = git.folder(&c.path, home, pass.homes, &[]);
    if record_configured(folder, hook, configured_groups) {
        resolve_place_readings(&orig_git, false, &hook_readings, pass);
    }
}

fn resolve_checkout_fallback(
    c: &checkouts::Checkout,
    hook: &Arc<Reading>,
    plan: &DirPlan,
    git: &git_hooks::Config,
    home: &Path,
    configured_groups: &mut BTreeMap<PathBuf, ConfiguredFolder>,
    pass: &mut Pass,
) {
    let hook_readings = Readings::One(Arc::clone(hook));
    resolve_place_readings(&c.path.join(".git/hooks"), true, &hook_readings, pass);
    for rel in [".git/config", ".git/config.worktree", ".git/commondir"] {
        resolve_place_readings(&c.path.join(rel), false, &hook_readings, pass);
    }
    let folder = git.folder(&c.path, home, pass.homes, &[]);
    if record_configured(folder, hook, configured_groups) {
        resolve_place_readings(&c.path.join(".git"), false, &hook_readings, pass);
    }
    resolve_plan_fallback(&c.path, plan, pass);
}

fn resolve_plan_dir(real_dir: &Path, orig_dir: &Path, plan: &DirPlan, pass: &mut Pass) {
    let mut entries: Vec<(PathBuf, Watched, bool)> = Vec::with_capacity(plan.entries.len());
    for (name, kind) in &plan.entries {
        match kind {
            PlanKind::File(readings) => {
                resolve_child_into(
                    real_dir,
                    orig_dir,
                    OsStr::new(name),
                    readings,
                    pass,
                    &mut entries,
                );
            }
            PlanKind::Subdir(sub) => {
                let real_sub = real_dir.join(name);
                let orig_sub = orig_dir.join(name);
                match std::fs::symlink_metadata(&real_sub) {
                    Ok(m) if m.is_dir() => {
                        resolve_plan_dir(&real_sub, &orig_sub, sub, pass);
                    }
                    Err(e) if Absent::of(&e).is_some() => {
                        entries.push((
                            real_sub.clone(),
                            Watched {
                                readings: sub.all_readings.clone(),
                                signature: Signature::Absent,
                            },
                            false,
                        ));
                        add_missing_plan(real_sub, sub, &mut pass.builder);
                    }
                    _ => {
                        resolve_plan_fallback(&orig_sub, sub, pass);
                    }
                }
            }
        }
    }
    pass.builder
        .insert_sorted_folder(real_dir.to_path_buf(), entries);
}

fn add_missing_plan(parent: PathBuf, plan: &DirPlan, builder: &mut Builder) {
    let mut entries: Vec<(PathBuf, Watched, bool)> = Vec::with_capacity(plan.entries.len());
    for (name, kind) in &plan.entries {
        match kind {
            PlanKind::File(readings) => {
                entries.push((
                    parent.join(name),
                    Watched {
                        readings: readings.clone(),
                        signature: Signature::Absent,
                    },
                    true,
                ));
            }
            PlanKind::Subdir(sub) => {
                let sub_path = parent.join(name);
                entries.push((
                    sub_path.clone(),
                    Watched {
                        readings: sub.all_readings.clone(),
                        signature: Signature::Absent,
                    },
                    false,
                ));
                add_missing_plan(sub_path, sub, builder);
            }
        }
    }
    builder.insert_sorted_folder(parent, entries);
}

fn resolve_plan_fallback(orig_dir: &Path, plan: &DirPlan, pass: &mut Pass) {
    for (name, kind) in &plan.entries {
        match kind {
            PlanKind::File(readings) => {
                resolve_place_readings(&orig_dir.join(name), false, readings, pass);
            }
            PlanKind::Subdir(sub) => {
                resolve_plan_fallback(&orig_dir.join(name), sub, pass);
            }
        }
    }
}

fn resolve_child_into(
    real_parent: &Path,
    orig_parent: &Path,
    name: &OsStr,
    readings: &Readings,
    pass: &mut Pass,
    out: &mut Vec<(PathBuf, Watched, bool)>,
) {
    let child = real_parent.join(name);
    match std::fs::symlink_metadata(&child) {
        Ok(m) if m.file_type().is_symlink() => {
            let Ok(own) = symlink_target_known(&child, pass.homes, &mut pass.links) else {
                return;
            };
            out.push((
                child,
                Watched {
                    readings: readings.clone(),
                    signature: Signature::from_meta(&m, pass.settled),
                },
                true,
            ));
            if let Some(target) = own {
                emit_target_readings(target, false, readings.clone(), pass);
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENAMETOOLONG) => {
            pass.builder
                .left
                .insert(orig_parent.join(name), e.to_string());
        }
        other => {
            out.push((
                child,
                Watched {
                    readings: readings.clone(),
                    signature: Signature::from_result(other, pass.settled),
                },
                true,
            ));
        }
    }
}

fn resolve_configured_folders(
    configured_groups: BTreeMap<PathBuf, ConfiguredFolder>,
    pass: &mut Pass,
) {
    for (folder_path, group) in configured_groups {
        crate::progress::mark(crate::progress::Place::Folder);
        let mut items = Vec::new();
        match (
            Readings::from_vec(group.worktree),
            Readings::from_vec(group.receive),
        ) {
            (Some(w), None) => {
                for &name in git_hooks::WORKTREE_HOOKS {
                    items.push(FolderItem {
                        name: OsString::from(name),
                        orig_path: folder_path.join(name),
                        folder: false,
                        readings: w.clone(),
                    });
                }
            }
            (None, Some(r)) => {
                for &name in git_hooks::RECEIVE_HOOKS {
                    items.push(FolderItem {
                        name: OsString::from(name),
                        orig_path: folder_path.join(name),
                        folder: false,
                        readings: r.clone(),
                    });
                }
            }
            (Some(w), Some(r)) => {
                let mut both = w.clone();
                both.merge(r.clone());
                for &name in git_hooks::WORKTREE_HOOKS {
                    let readings = if git_hooks::RECEIVE_HOOKS.contains(&name) {
                        both.clone()
                    } else {
                        w.clone()
                    };
                    items.push(FolderItem {
                        name: OsString::from(name),
                        orig_path: folder_path.join(name),
                        folder: false,
                        readings,
                    });
                }
                for &name in git_hooks::RECEIVE_HOOKS {
                    if !git_hooks::WORKTREE_HOOKS.contains(&name) {
                        items.push(FolderItem {
                            name: OsString::from(name),
                            orig_path: folder_path.join(name),
                            folder: false,
                            readings: r.clone(),
                        });
                    }
                }
            }
            (None, None) => continue,
        }
        resolve_folder_items(&folder_path, items, pass);
    }
}

/// Resolves sibling watched places sharing `parent` with one resolution of `parent`.
fn resolve_folder_items(parent: &Path, items: Vec<FolderItem>, pass: &mut Pass) {
    let (existing_folder, missing) = match resolve_parent(parent, pass.homes) {
        Ok(Some(resolved)) => resolved,
        Ok(None) => return,
        Err(why) => {
            for item in items {
                pass.builder.left.insert(item.orig_path, why.clone());
            }
            return;
        }
    };
    // `fsevents::refuses` on an existing real directory is only reached by a non-UTF-8 path on a
    // real second volume.
    let root_refused = fsevents::refuses(&existing_folder).is_some();
    if !missing.is_empty() {
        if root_refused {
            let mut parent_real = existing_folder.clone();
            parent_real.extend(&missing);
            for item in items {
                let path = parent_real.join(&item.name);
                let res = Resolved {
                    existing_folder: existing_folder.clone(),
                    missing: missing.clone(),
                    path: path.clone(),
                };
                let steps = exact_steps(&res);
                let kind = if item.folder {
                    EntryKind::Both(steps, Listing::of(&path, pass.settled))
                } else {
                    EntryKind::Exact(steps)
                };
                pass.builder.add_readings(
                    path,
                    item.readings,
                    kind,
                    existing_folder.clone(),
                    pass.settled,
                );
            }
            return;
        }
        add_missing_items(existing_folder, &missing, items, pass);
        return;
    }

    for item in items {
        crate::progress::mark(crate::progress::Place::Folder);
        let child = existing_folder.join(&item.name);
        let meta = std::fs::symlink_metadata(&child);
        if let Err(e) = &meta
            && e.raw_os_error() == Some(libc::ENAMETOOLONG)
        {
            pass.builder.left.insert(item.orig_path, e.to_string());
            continue;
        }
        if item.folder {
            resolve_folder_child(
                &existing_folder,
                child,
                meta,
                item.readings,
                root_refused,
                pass,
            );
        } else {
            resolve_file_child(
                &existing_folder,
                child,
                meta,
                item.readings,
                root_refused,
                pass,
            );
        }
    }
}

/// Watches places whose parent folder is not there: each `missing` name on the way to it from
/// `existing_folder`, for the readings of all `items`, and each item in the folder still to come.
fn add_missing_items(
    existing_folder: PathBuf,
    missing: &[OsString],
    items: Vec<FolderItem>,
    pass: &mut Pass,
) {
    let mut all = Vec::new();
    for item in &items {
        all.extend(item.readings.as_slice().iter().cloned());
    }
    let Some(all_readings) = Readings::from_vec(all) else {
        return;
    };
    pass.builder.add_candidate(&existing_folder);
    let mut cur = existing_folder;
    for part in missing {
        let next = cur.join(part);
        pass.builder.insert_exact(
            &cur,
            next.clone(),
            all_readings.clone(),
            Signature::Absent,
            false,
        );
        cur = next;
    }
    for item in items {
        let watched = cur.join(&item.name);
        if item.folder {
            let listing = Listing::of(&watched, pass.settled);
            pass.builder.insert_exact(
                &cur,
                watched.clone(),
                item.readings.clone(),
                Signature::Absent,
                false,
            );
            pass.builder.add_subtree(watched, item.readings, listing);
        } else {
            pass.builder
                .insert_exact(&cur, watched, item.readings, Signature::Absent, true);
        }
    }
}

/// Watches `child` of `existing_folder`, a place whose entries are watched, by what `lstat` said
/// of it (`meta`): a folder with its entries, a link with where it leads, or anything else.
fn resolve_folder_child(
    existing_folder: &Path,
    child: PathBuf,
    meta: std::io::Result<std::fs::Metadata>,
    readings: Readings,
    root_refused: bool,
    pass: &mut Pass,
) {
    match meta {
        Ok(m) if m.is_dir() => {
            let listing =
                Listing::of_dir(&child, Signature::from_meta(&m, pass.settled), pass.settled);
            add_dir_links_readings(&child, &listing, &readings, pass);
            pass.builder.add_readings(
                child.clone(),
                readings,
                EntryKind::Subtree(listing),
                child,
                pass.settled,
            );
        }
        Ok(m) if m.file_type().is_symlink() => {
            let Ok(own) = symlink_target_known(&child, pass.homes, &mut pass.links) else {
                return;
            };
            let sig = Signature::from_meta(&m, pass.settled);
            let listing = Listing::only(sig);
            emit_existing_entry(
                existing_folder,
                child,
                readings.clone(),
                sig,
                Some(listing),
                root_refused,
                pass,
            );
            if let Some(target) = own {
                emit_target_readings(target, true, readings, pass);
            }
        }
        other => {
            let sig = Signature::from_result(other, pass.settled);
            let listing = Listing::only(sig);
            emit_existing_entry(
                existing_folder,
                child,
                readings,
                sig,
                Some(listing),
                root_refused,
                pass,
            );
        }
    }
}

/// Watches `child` of `existing_folder`, a place that is one file, by what `lstat` said of it
/// (`meta`): a link with where it leads, or anything else.
fn resolve_file_child(
    existing_folder: &Path,
    child: PathBuf,
    meta: std::io::Result<std::fs::Metadata>,
    readings: Readings,
    root_refused: bool,
    pass: &mut Pass,
) {
    match meta {
        Ok(m) if m.file_type().is_symlink() => {
            let Ok(own) = symlink_target_known(&child, pass.homes, &mut pass.links) else {
                return;
            };
            let sig = Signature::from_meta(&m, pass.settled);
            emit_existing_entry(
                existing_folder,
                child,
                readings.clone(),
                sig,
                None,
                root_refused,
                pass,
            );
            if let Some(target) = own {
                emit_target_readings(target, false, readings, pass);
            }
        }
        other => {
            let sig = Signature::from_result(other, pass.settled);
            emit_existing_entry(
                existing_folder,
                child,
                readings,
                sig,
                None,
                root_refused,
                pass,
            );
        }
    }
}

fn emit_existing_entry(
    existing_folder: &Path,
    child: PathBuf,
    readings: Readings,
    sig: Signature,
    listing: Option<Listing>,
    root_refused: bool,
    pass: &mut Pass,
) {
    if root_refused {
        let steps = vec![(existing_folder.to_path_buf(), child.clone(), true)];
        let kind = match listing {
            Some(listing) => EntryKind::Both(steps, listing),
            None => EntryKind::Exact(steps),
        };
        pass.builder.add_readings(
            child,
            readings,
            kind,
            existing_folder.to_path_buf(),
            pass.settled,
        );
        return;
    }
    pass.builder.add_candidate(existing_folder);
    match listing {
        Some(listing) => {
            pass.builder
                .insert_exact(existing_folder, child.clone(), readings.clone(), sig, false);
            pass.builder.add_subtree(child, readings, listing);
        }
        None => {
            pass.builder
                .insert_exact(existing_folder, child, readings, sig, true);
        }
    }
}

fn resolve_place_readings(path: &Path, folder: bool, readings: &Readings, pass: &mut Pass) {
    let res = match resolve(path, pass.homes) {
        Ok(Some(res)) => res,
        Ok(None) => return,
        Err(why) => {
            pass.builder.left.insert(path.to_path_buf(), why);
            return;
        }
    };
    let own = if res.missing.is_empty() {
        let Ok(own) = symlink_target(&res.path, pass.homes, &mut pass.links) else {
            return;
        };
        own
    } else {
        None
    };
    if folder
        && res.missing.is_empty()
        && own.is_none()
        && let Ok(m) = std::fs::symlink_metadata(&res.path)
        && m.is_dir()
    {
        let listing = Listing::of_dir(
            &res.path,
            Signature::from_meta(&m, pass.settled),
            pass.settled,
        );
        add_dir_links_readings(&res.path, &listing, readings, pass);
        pass.builder.add_readings(
            res.path.clone(),
            readings.clone(),
            EntryKind::Subtree(listing),
            res.path,
            pass.settled,
        );
        return;
    }
    let exact = exact_steps(&res);
    let kind = if folder {
        EntryKind::Both(exact, Listing::of(&res.path, pass.settled))
    } else {
        EntryKind::Exact(exact)
    };
    pass.builder.add_readings(
        res.path,
        readings.clone(),
        kind,
        res.existing_folder,
        pass.settled,
    );
    if let Some(target) = own {
        emit_target_readings(target, folder, readings.clone(), pass);
    }
}

fn add_dir_links_readings(dir: &Path, listing: &Listing, readings: &Readings, pass: &mut Pass) {
    for (name, signature) in &listing.entries {
        crate::progress::mark(crate::progress::Place::Entry);
        if signature.is(libc::S_IFLNK)
            && let Ok(Some(target)) =
                symlink_target_known(&dir.join(name), pass.homes, &mut pass.links)
        {
            emit_target_readings(target, false, readings.clone(), pass);
        }
    }
}

fn emit_target_readings(target: PathBuf, place_folder: bool, readings: Readings, pass: &mut Pass) {
    let meta = std::fs::symlink_metadata(&target);
    if let Ok(m) = &meta
        && m.is_dir()
    {
        let listing = Listing::of_dir(&target, Signature::from_meta(m, pass.settled), pass.settled);
        if place_folder {
            add_dir_links_readings(&target, &listing, &readings, pass);
        }
        pass.builder.add_readings(
            target.clone(),
            readings,
            EntryKind::Subtree(listing),
            target,
            pass.settled,
        );
        return;
    }
    let Some(parent) = target.parent().map(Path::to_path_buf) else {
        return;
    };
    let sig = Signature::from_result(meta, pass.settled);
    // `fsevents::refuses` on an existing real parent is only reached by a non-UTF-8 path on a
    // real second volume.
    if fsevents::refuses(&parent).is_none() {
        pass.builder.add_candidate(&parent);
        pass.builder
            .insert_exact(&parent, target, readings, sig, true);
    } else {
        pass.builder.add_readings(
            target.clone(),
            readings,
            EntryKind::Exact(vec![(parent.clone(), target, true)]),
            parent,
            pass.settled,
        );
    }
}

/// If `link` is already known by `lstat` to be a symbolic link, resolves its target without
/// entering a guarded folder and adds the link with where it led to `links`.
fn symlink_target_known(
    link: &Path,
    homes: &[&Path],
    links: &mut Vec<Link>,
) -> Result<Option<PathBuf>, ()> {
    let led = match guarded::real(link, homes) {
        guarded::Real::At(target) => Ok(Some(target)),
        guarded::Real::Guarded(_) => Err(()),
        guarded::Real::Failed(_) => Ok(None),
    };
    links.push((link.to_path_buf(), led.clone().ok().flatten()));
    led
}

/// If `link` is a symbolic link, resolves its target without entering a guarded folder, and
/// adds the link with where it led to `links`. `Err(())` means it leads into a guarded folder.
fn symlink_target(
    link: &Path,
    homes: &[&Path],
    links: &mut Vec<Link>,
) -> Result<Option<PathBuf>, ()> {
    if !std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink()) {
        return Ok(None);
    }
    symlink_target_known(link, homes, links)
}

/// Resolves `parent` to the nearest existing real folder on or above it and any missing
/// intermediate folder names between them.
fn resolve_parent(
    parent: &Path,
    homes: &[&Path],
) -> Result<Option<(PathBuf, Vec<OsString>)>, String> {
    // Nothing can be there now: no entry, and no failure. Such a place is looked at again at
    // every look, so it enters the table at the first one after it can be, and the full check
    // reads it. What is not there is told as the reader tells it (`look::Absent`), so a place
    // the reader could not look at (a link in a loop, or a name longer than a file's can be) is
    // never taken for one where nothing is.
    let mut missing = Vec::new();
    let mut existing = parent.to_path_buf();
    let existing_folder = loop {
        match guarded::real(&existing, homes) {
            guarded::Real::At(real) => {
                if !std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir()) {
                    return Ok(None);
                }
                break real;
            }
            guarded::Real::Guarded(_) => return Ok(None),
            // Could not look, such as a folder that cannot be searched, a link in a loop, a
            // path longer than the system takes that may be there, or an i/o error.
            guarded::Real::Failed(e) if Absent::on_the_way(&e).is_none() => {
                return Err(e.to_string());
            }
            // A folder that is not there yet: walk up to its parent.
            guarded::Real::Failed(e)
                if Absent::of(&e).is_some()
                    && matches!(
                        std::fs::symlink_metadata(&existing),
                        Err(e) if Absent::of(&e).is_some()
                    ) =>
            {
                // A walk that cannot stand on a name, as after a `..`, is nothing there.
                let Some(last) = existing.file_name() else {
                    return Ok(None);
                };
                missing.push(last.to_os_string());
                existing.pop();
            }
            // A link that leads nowhere, or a file on the way.
            guarded::Real::Failed(_) => return Ok(None),
        }
    };
    missing.reverse();
    Ok(Some((existing_folder, missing)))
}

/// A resolved place path together with the nearest existing real folder on or above its parent
/// and any missing intermediate folder names between them.
pub(super) struct Resolved {
    pub(super) existing_folder: PathBuf,
    pub(super) missing: Vec<OsString>,
    pub(super) path: PathBuf,
}

/// Every `(folder, watched_path, folder_exists)` step for an exact-matched place:
/// - when `res.missing` is empty: `[(res.existing_folder, res.path, true)]`;
/// - when folders are missing: `(res.existing_folder, existing_folder/missing[0], true)`,
///   followed by each subsequent missing folder up to `(parent_of_place, res.path, false)`.
///
/// The first step watches the first missing name in the nearest existing folder, so making it
/// is a difference; later steps cover creating the remaining folders and the file itself before
/// the next periodic rebuild.
pub(super) fn exact_steps(res: &Resolved) -> Vec<(PathBuf, PathBuf, bool)> {
    let mut out = Vec::new();
    let mut cur = res.existing_folder.clone();
    for (i, part) in res.missing.iter().enumerate() {
        let next = cur.join(part);
        out.push((cur, next.clone(), i == 0));
        cur = next;
    }
    out.push((cur, res.path.clone(), res.missing.is_empty()));
    out
}

/// Resolves `path` as FSEvents names its folders: the real path of the nearest existing folder
/// on or above its parent, any missing intermediate folder names, and its own name. FSEvents
/// reports real paths, and `/etc` is a link to `/private/etc`. `None` when its folder leads into
/// a folder macOS asks permission for, which is not entered, or cannot be there now. `Err` only
/// when it could not be looked at.
pub(super) fn resolve(path: &Path, homes: &[&Path]) -> Result<Option<Resolved>, String> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(Some(Resolved {
            existing_folder: path.to_path_buf(),
            missing: Vec::new(),
            path: path.to_path_buf(),
        }));
    };
    let Some((existing_folder, missing)) = resolve_parent(parent, homes)? else {
        return Ok(None);
    };
    // Its own name in a folder that is there is looked at as the reader looks at it: one the
    // system cannot take fails there too.
    let place = existing_folder.join(name);
    if missing.is_empty()
        && let Err(e) = std::fs::symlink_metadata(&place)
        && e.raw_os_error() == Some(libc::ENAMETOOLONG)
    {
        return Err(e.to_string());
    }
    let mut full = existing_folder.clone();
    full.extend(&missing);
    full.push(name);
    Ok(Some(Resolved {
        existing_folder,
        missing,
        path: full,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::{Entry, Place};
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const LATER: i64 = i64::MAX;

    fn existing_folder(dir: &Path, homes: &[&Path]) -> Option<PathBuf> {
        match guarded::real(dir, homes) {
            guarded::Real::At(real)
                if std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir()) =>
            {
                Some(real)
            }
            _ => None,
        }
    }

    fn entries_for(
        place: &Place,
        homes: &[&Path],
        settled: i64,
        links: &mut Vec<Link>,
        emit: &mut impl FnMut(Entry),
    ) -> Result<(), String> {
        let Some(res) = resolve(&place.path, homes)? else {
            return Ok(());
        };
        let own = if res.missing.is_empty() {
            let Ok(own) = symlink_target(&res.path, homes, links) else {
                return Ok(());
            };
            own
        } else {
            None
        };
        if place.folder
            && res.missing.is_empty()
            && own.is_none()
            && std::fs::symlink_metadata(&res.path).is_ok_and(|m| m.is_dir())
        {
            let listing = Listing::of(&res.path, settled);
            add_dir_links(
                &res.path,
                &listing,
                &place.reading,
                homes,
                settled,
                links,
                emit,
            );
            emit(Entry {
                watched: res.path.clone(),
                reading: Arc::clone(&place.reading),
                kind: EntryKind::Subtree(listing),
                root: res.path,
            });
            return Ok(());
        }
        let exact = exact_steps(&res);
        let kind = if place.folder {
            EntryKind::Both(exact, Listing::of(&res.path, settled))
        } else {
            EntryKind::Exact(exact)
        };
        emit(Entry {
            watched: res.path,
            reading: Arc::clone(&place.reading),
            kind,
            root: res.existing_folder,
        });
        if let Some(target) = own
            && let Some(entry) = entry_for_target(target, Arc::clone(&place.reading), settled)
        {
            if place.folder
                && let EntryKind::Subtree(listing) = &entry.kind
            {
                add_dir_links(
                    &entry.watched,
                    listing,
                    &place.reading,
                    homes,
                    settled,
                    links,
                    emit,
                );
            }
            emit(entry);
        }
        Ok(())
    }

    fn add_dir_links(
        dir: &Path,
        listing: &Listing,
        reading: &Arc<Reading>,
        homes: &[&Path],
        settled: i64,
        links: &mut Vec<Link>,
        emit: &mut impl FnMut(Entry),
    ) {
        for (name, signature) in &listing.entries {
            if signature.is(libc::S_IFLNK)
                && let Ok(Some(target)) = symlink_target(&dir.join(name), homes, links)
                && let Some(item) = entry_for_target(target, Arc::clone(reading), settled)
            {
                emit(item);
            }
        }
    }

    fn entry_for_target(target: PathBuf, reading: Arc<Reading>, settled: i64) -> Option<Entry> {
        if std::fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
            let listing = Listing::of(&target, settled);
            return Some(Entry {
                watched: target.clone(),
                reading,
                kind: EntryKind::Subtree(listing),
                root: target,
            });
        }
        let parent = target.parent()?.to_path_buf();
        Some(Entry {
            watched: target.clone(),
            reading,
            kind: EntryKind::Exact(vec![(parent.clone(), target, true)]),
            root: parent,
        })
    }

    /// Reference derivation: visits every place individually through `for_each_place` and
    /// `entries_for`, matching the pre-optimization implementation.
    fn derive_reference(
        home: &Path,
        system: &Path,
        machine: &str,
        found: &[checkouts::Checkout],
        homes: &[&Path],
        parsed: &mut git_hooks::Parsed,
        settled_before: i64,
    ) -> Derived {
        let mut builder = Builder::default();
        if let Some(root) = existing_folder(home, homes) {
            builder.add_candidate(&root);
        }
        for c in found {
            if let Some(root) = existing_folder(&c.path, homes) {
                builder.add_candidate(&root);
            }
        }
        let mut links = Vec::new();
        super::super::for_each_place(home, system, machine, found, homes, parsed, |place| {
            let mut emit = |e| builder.add(e);
            if let Err(why) = entries_for(&place, homes, settled_before, &mut links, &mut emit) {
                builder.left.insert(place.path, why);
            }
        });
        let mut derived = builder.finish(settled_before);
        links.sort_unstable();
        links.dedup();
        derived.table.links = links;
        derived.table.homes = homes.iter().map(|h| h.to_path_buf()).collect();
        derived
    }

    fn assert_derived_equal(actual: &Derived, expected: &Derived) {
        assert_eq!(actual.roots, expected.roots, "roots differ");
        assert_eq!(actual.left, expected.left, "left differs");
        assert_eq!(actual.places, expected.places, "places count differs");
        assert_eq!(actual.table.links, expected.table.links, "links differ");
        assert_eq!(actual.table.homes, expected.table.homes, "homes differ");

        for folder in actual.table.exact.keys() {
            assert!(
                expected.table.exact.contains_key(folder),
                "extra exact folder in new derivation: {}",
                folder.display()
            );
        }
        for folder in expected.table.exact.keys() {
            assert!(
                actual.table.exact.contains_key(folder),
                "missing exact folder in new derivation: {}",
                folder.display()
            );
        }
        for (folder, exp_entries) in &expected.table.exact {
            let act_entries = &actual.table.exact[folder];
            for (name, _) in act_entries {
                assert!(
                    exp_entries.iter().any(|(p, _)| p == name),
                    "extra exact name {} in {}",
                    name.display(),
                    folder.display()
                );
            }
            for (name, _) in exp_entries {
                assert!(
                    act_entries.iter().any(|(p, _)| p == name),
                    "missing exact name {} in {}",
                    name.display(),
                    folder.display()
                );
            }
            assert_eq!(
                act_entries,
                exp_entries,
                "exact entries differ in {}",
                folder.display()
            );
        }

        for folder in actual.table.subtrees.keys() {
            assert!(
                expected.table.subtrees.contains_key(folder),
                "extra subtree folder in new derivation: {}",
                folder.display()
            );
        }
        for folder in expected.table.subtrees.keys() {
            assert!(
                actual.table.subtrees.contains_key(folder),
                "missing subtree folder in new derivation: {}",
                folder.display()
            );
        }
        for (folder, exp_sub) in &expected.table.subtrees {
            let act_sub = &actual.table.subtrees[folder];
            assert_eq!(
                act_sub.readings,
                exp_sub.readings,
                "subtree readings differ in {}",
                folder.display()
            );
            assert_eq!(
                act_sub.listing,
                exp_sub.listing,
                "subtree listing differs in {}",
                folder.display()
            );
        }
    }

    struct RestoreMode(Vec<PathBuf>);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
            }
        }
    }

    #[test]
    fn checkout_plan_assumptions_hold_for_autorun_lists() {
        let files = autorun::files();
        assert!(!files.is_empty());
        let mut dir_prefixes = std::collections::HashSet::new();
        for &(rel, _) in &files {
            assert!(!rel.is_empty(), "empty checkout file path");
            assert!(!rel.starts_with('/'), "absolute checkout file path: {rel}");
            assert!(
                !rel.ends_with('/'),
                "trailing slash in checkout file path: {rel}"
            );
            let parts: Vec<&str> = rel.split('/').collect();
            for &part in &parts {
                assert!(
                    !part.is_empty(),
                    "empty component in checkout file path: {rel}"
                );
                assert_ne!(part, ".", "dot component in checkout file path: {rel}");
                assert_ne!(part, "..", "parent component in checkout file path: {rel}");
                assert!(
                    !part.eq_ignore_ascii_case("Volumes"),
                    "checkout file path component collides with /Volumes: {rel}"
                );
                for g in guarded::IN_HOME {
                    for g_part in g.split('/') {
                        assert!(
                            !part.eq_ignore_ascii_case(g_part),
                            "checkout file path component collides with guarded folder {g}: {rel}"
                        );
                    }
                }
            }
            for i in 1..parts.len() {
                dir_prefixes.insert(parts[..i].join("/"));
            }
        }
        for &(rel, _) in &files {
            assert!(
                !dir_prefixes.contains(rel),
                "checkout file path is also a directory prefix of another: {rel}"
            );
        }

        // `resolve_checkout_git` and `resolve_checkout_fallback` handle `.git/hooks` directly
        // rather than looping over `autorun::places()` for `Scope::Checkout`, and every non-
        // checkout watched place is grouped under its parent directory.
        let mut checkout_places = Vec::new();
        for (p, (_, kind)) in autorun::places() {
            match p.scope {
                autorun::Scope::Home | autorun::Scope::System => {
                    for &path in p.paths {
                        assert!(
                            Path::new(path).file_name().is_some(),
                            "watched place has no file name: {path}"
                        );
                    }
                }
                _ => {
                    for &path in p.paths {
                        checkout_places.push((path, p.part == autorun::Part::Entries, kind));
                    }
                }
            }
        }
        assert_eq!(
            checkout_places,
            vec![(".git/hooks", true, watched::HOOK_KIND)]
        );
        for (place, _, _) in autorun::home_places() {
            assert!(
                Path::new(place).file_name().is_some(),
                "home place has no file name: {place}"
            );
        }
    }

    fn assert_nothing_in_documents(derived: &Derived, homes: &[&Path]) {
        let in_documents = |p: &Path| {
            homes.iter().any(|h| {
                guarded::folder_of(p, h)
                    .is_some_and(|g| g.file_name() == Some(OsStr::new("Documents")))
            })
        };
        for root in &derived.roots {
            assert!(
                !in_documents(root),
                "root lies inside Documents: {}",
                root.display()
            );
        }
        for (folder, entries) in &derived.table.exact {
            assert!(
                !in_documents(folder),
                "exact folder lies inside Documents: {}",
                folder.display()
            );
            for (name, _) in entries {
                assert!(
                    !in_documents(name),
                    "exact entry lies inside Documents: {}",
                    name.display()
                );
            }
        }
        for folder in derived.table.subtrees.keys() {
            assert!(
                !in_documents(folder),
                "subtree folder lies inside Documents: {}",
                folder.display()
            );
        }
        for (link, target) in &derived.table.links {
            assert!(
                !in_documents(link),
                "link path lies inside Documents: {}",
                link.display()
            );
            if let Some(target) = target {
                assert!(
                    !in_documents(target),
                    "link target lies inside Documents: {}",
                    target.display()
                );
            }
        }
    }

    #[test]
    fn single_pass_derivation_produces_the_same_table_as_the_reference_in_every_part() {
        let dir = crate::common::Scratch::new("watch-roots-derive-eq");
        let real_home = dir.join("real-home");
        let home_link = dir.join("home-link");
        let sys = dir.join("sys");
        let external = dir.join("external");
        for d in [
            real_home.join(".git/hooks"),
            real_home.join("Documents/guarded-claude"),
            real_home.join("Documents/guarded-git/hooks"),
            real_home.join("Documents/guarded-hooks"),
            real_home.join("Documents/moved-co/.git/hooks"),
            real_home.join("Library/LaunchAgents"),
            real_home.join("shared-hooks"),
            real_home.join("shared-vscode"),
            sys.join("etc"),
            sys.join("Library/LaunchDaemons"),
            external.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        symlink(&real_home, &home_link).unwrap();

        std::fs::write(real_home.join(".zshrc"), "export A=1\n").unwrap();
        std::fs::write(sys.join("etc/zshrc"), "setopt nobeep\n").unwrap();
        // A regular file where an `Entries` place expects a folder.
        std::fs::write(sys.join("etc/pam.d"), "not a dir\n").unwrap();
        // A dangling symlink parent in home.
        symlink(real_home.join("no-such-ssh"), real_home.join(".ssh")).unwrap();
        std::fs::write(
            real_home.join("shared-hooks/pre-commit"),
            "#!/bin/sh\nexit 0\n",
        )
        .unwrap();
        std::fs::write(real_home.join("shared-vscode/settings.json"), "{}\n").unwrap();
        std::fs::write(
            real_home.join("Documents/guarded-claude/settings.json"),
            "{}\n",
        )
        .unwrap();
        std::fs::write(real_home.join("Documents/guarded-file"), "{}\n").unwrap();
        std::fs::write(
            real_home.join("Documents/guarded-hooks/pre-commit"),
            "#!/bin/sh\nexit 0\n",
        )
        .unwrap();
        std::fs::write(
            real_home.join("Documents/guarded-config"),
            "[core]\n\tbare = false\n",
        )
        .unwrap();
        let linked_file = external.join("linked-package.json");
        std::fs::write(&linked_file, "{}\n").unwrap();
        let linked_hook = external.join("linked-hook");
        std::fs::write(&linked_hook, "#!/bin/sh\nexit 0\n").unwrap();

        // 1. Checkout with hooks (including a symlinked hook entry).
        let with_hooks = real_home.join("dev/with-hooks");
        std::fs::create_dir_all(with_hooks.join(".git/hooks")).unwrap();
        std::fs::write(with_hooks.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            with_hooks.join(".git/hooks/pre-commit"),
            "#!/bin/sh\nexit 0\n",
        )
        .unwrap();
        symlink(&linked_hook, with_hooks.join(".git/hooks/post-checkout")).unwrap();

        // 2. Two checkouts sharing an absolute `core.hooksPath`, plus one with a relative
        //    `core.hooksPath` (distinct worktree and receive folders).
        let shared_hooks = real_home.join("shared-hooks");
        for name in ["shared-a", "shared-b"] {
            let c = real_home.join("dev").join(name);
            std::fs::create_dir_all(c.join(".git/hooks")).unwrap();
            std::fs::write(c.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(
                c.join(".git/config"),
                format!("[core]\n\thooksPath = {}\n", shared_hooks.display()),
            )
            .unwrap();
        }
        let rel_hooks = real_home.join("dev/rel-hooks");
        std::fs::create_dir_all(rel_hooks.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(rel_hooks.join("my-hooks")).unwrap();
        std::fs::write(
            rel_hooks.join(".git/config"),
            "[core]\n\thooksPath = my-hooks\n",
        )
        .unwrap();

        // 3. Linked worktree (`.git` is a regular file).
        let worktree = real_home.join("dev/worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::write(
            worktree.join(".git"),
            "gitdir: ../with-hooks/.git/worktrees/wt\n",
        )
        .unwrap();

        // 4. Checkout whose `.git` is missing, and one whose `.git/hooks` is missing.
        let no_git = real_home.join("dev/no-git");
        std::fs::create_dir_all(&no_git).unwrap();
        let no_hooks = real_home.join("dev/no-hooks");
        std::fs::create_dir_all(no_hooks.join(".git")).unwrap();

        // 5. Missing intermediate folders: `.husky` absent, and `.husky` present with `.husky/_` absent.
        let husky_absent = real_home.join("dev/husky-absent");
        std::fs::create_dir_all(husky_absent.join(".git/hooks")).unwrap();
        let husky_partial = real_home.join("dev/husky-partial");
        std::fs::create_dir_all(husky_partial.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(husky_partial.join(".husky")).unwrap();
        std::fs::write(
            husky_partial.join(".husky/pre-commit"),
            "#!/bin/sh\nexit 0\n",
        )
        .unwrap();

        // 6. Direct children of a checkout that are links: to a folder inside the home,
        //    to a folder inside `Documents`, to a file inside `Documents`, and to an external file.
        let links_co = real_home.join("dev/links-co");
        std::fs::create_dir_all(links_co.join(".git/hooks")).unwrap();
        symlink(real_home.join("shared-vscode"), links_co.join(".vscode")).unwrap();
        symlink(real_home.join("shared-vscode"), links_co.join(".idea")).unwrap();
        symlink(
            real_home.join("Documents/guarded-claude"),
            links_co.join(".claude"),
        )
        .unwrap();
        symlink(
            real_home.join("Documents/guarded-file"),
            links_co.join(".mcp.json"),
        )
        .unwrap();
        symlink(&linked_file, links_co.join("package.json")).unwrap();

        // 7. `.git`, `.git/hooks`, `.git/config` links into `Documents`, and `core.hooksPath`
        //    pointing into `Documents`.
        let git_link_docs = real_home.join("dev/git-link-docs");
        std::fs::create_dir_all(&git_link_docs).unwrap();
        symlink(
            real_home.join("Documents/guarded-git"),
            git_link_docs.join(".git"),
        )
        .unwrap();

        let hooks_link_docs = real_home.join("dev/hooks-link-docs");
        std::fs::create_dir_all(hooks_link_docs.join(".git")).unwrap();
        symlink(
            real_home.join("Documents/guarded-hooks"),
            hooks_link_docs.join(".git/hooks"),
        )
        .unwrap();

        let config_link_docs = real_home.join("dev/config-link-docs");
        std::fs::create_dir_all(config_link_docs.join(".git/hooks")).unwrap();
        symlink(
            real_home.join("Documents/guarded-config"),
            config_link_docs.join(".git/config"),
        )
        .unwrap();

        let hookspath_docs = real_home.join("dev/hookspath-docs");
        std::fs::create_dir_all(hookspath_docs.join(".git/hooks")).unwrap();
        std::fs::write(
            hookspath_docs.join(".git/config"),
            format!(
                "[core]\n\thooksPath = {}\n",
                real_home.join("Documents/guarded-hooks").display()
            ),
        )
        .unwrap();

        // 8. Checkout moved into `Documents` and reached by a link from outside it.
        symlink(
            real_home.join("Documents/moved-co"),
            real_home.join("dev/moved-co"),
        )
        .unwrap();

        // 9. Checkout whose path is a regular file (not a directory).
        let file_co = real_home.join("dev/file-co");
        std::fs::write(&file_co, "not a dir\n").unwrap();

        // 10. Checkout near macOS PATH_MAX so the checkout and `.git` resolve normally while
        //     longer watched children (`.git/config.worktree`, `.devcontainer.json`) hit ENAMETOOLONG.
        let real_home_canon = std::fs::canonicalize(&real_home).unwrap();
        let target_len = 1010usize;
        let mut deep_rel = PathBuf::from("dev");
        let mut cur_len = real_home_canon.as_os_str().len() + 1 + "dev".len();
        while cur_len + 181 < target_len {
            let seg = "d".repeat(180);
            deep_rel.push(&seg);
            cur_len += 1 + seg.len();
        }
        let rem = target_len - cur_len - 1;
        deep_rel.push("x".repeat(rem));
        std::fs::create_dir_all(real_home.join(&deep_rel).join(".git/hooks")).unwrap();

        // 11. Folder with mode 000 (watched leaf, intermediate, and `Documents` itself so any
        //     accidental entry into `Documents` fails).
        let unreadable = real_home.join("dev/unreadable");
        std::fs::create_dir_all(unreadable.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(unreadable.join(".vscode")).unwrap();
        std::fs::create_dir_all(unreadable.join(".husky")).unwrap();
        let locked_vscode = unreadable.join(".vscode");
        let locked_husky = unreadable.join(".husky");
        let locked_docs = real_home.join("Documents");
        std::fs::set_permissions(&locked_vscode, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&locked_husky, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&locked_docs, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = RestoreMode(vec![locked_vscode, locked_husky, locked_docs]);

        // 12. Link to `/Volumes` so `Guard::is_volumes_parent` is reached on the production path.
        symlink(guarded::VOLUMES, real_home.join("dev/vol-link")).unwrap();

        let mut found: Vec<checkouts::Checkout> = [
            "dev/with-hooks",
            "dev/shared-a",
            "dev/shared-b",
            "dev/rel-hooks",
            "dev/worktree",
            "dev/no-git",
            "dev/no-hooks",
            "dev/husky-absent",
            "dev/husky-partial",
            "dev/links-co",
            "dev/git-link-docs",
            "dev/hooks-link-docs",
            "dev/config-link-docs",
            "dev/hookspath-docs",
            "dev/moved-co",
            "dev/file-co",
            "dev/unreadable",
            "dev/vol-link",
        ]
        .into_iter()
        .map(|rel| checkouts::Checkout {
            rel: rel.to_string(),
            path: home_link.join(rel),
        })
        .collect();
        found.push(checkouts::Checkout {
            rel: deep_rel.to_string_lossy().into_owned(),
            path: home_link.join(&deep_rel),
        });
        // 13. Checkout that is the home itself.
        found.push(checkouts::Checkout {
            rel: ".".into(),
            path: home_link.clone(),
        });

        // Home reached through a link so the two spellings of `homes` differ.
        let homes_owned = watched::homes(&home_link);
        assert_ne!(homes_owned[0], homes_owned[1]);
        let homes = [homes_owned[0].as_path(), homes_owned[1].as_path()];

        // Production `derive`: keeps every checkout passed in `found`.
        let mut parsed_new = Default::default();
        let actual = super::super::derive(
            &home_link,
            &sys,
            "machine:mac",
            &found,
            &homes,
            &mut parsed_new,
            LATER,
        );
        let mut parsed_ref = Default::default();
        let expected = derive_reference(
            &home_link,
            &sys,
            "machine:mac",
            &found,
            &homes,
            &mut parsed_ref,
            LATER,
        );

        assert!(
            !actual.left.is_empty(),
            "mode 000 and ENAMETOOLONG paths should produce left entries"
        );
        assert!(
            actual
                .left
                .contains_key(&home_link.join(&deep_rel).join(".devcontainer.json")),
            "ENAMETOOLONG child should appear in left"
        );
        assert!(
            !actual.table.links.is_empty(),
            "linked children should be recorded in links"
        );
        assert_nothing_in_documents(&actual, &homes);
        assert!(
            !actual
                .table
                .exact
                .contains_key(Path::new("/Volumes/.vscode")),
            "/Volumes/.vscode must never enter the table"
        );
        assert_derived_equal(&actual, &expected);

        // Production `derive_unguarded`: skips checkouts whose path leads into a guarded folder
        // (matching `watch::holds` filtering before `derive_reference`).
        let unguarded_found: Vec<checkouts::Checkout> = found
            .iter()
            .filter(|c| !matches!(guarded::real(&c.path, &homes), guarded::Real::Guarded(_)))
            .map(|c| checkouts::Checkout {
                rel: c.rel.clone(),
                path: c.path.clone(),
            })
            .collect();
        assert_eq!(unguarded_found.len(), found.len() - 1);

        let mut parsed_unguarded = Default::default();
        let marks = crate::progress::Handle::new();
        crate::progress::set(&marks);
        let actual_unguarded = super::super::derive_unguarded(
            &home_link,
            &sys,
            "machine:mac",
            &found,
            &homes,
            &mut parsed_unguarded,
            LATER,
        );
        crate::progress::clear(&marks);
        // Each checkout marks progress, the guarded one too, so a watcher walking many is never
        // taken for one that stalled.
        assert!(marks.count() > found.len() as u64);
        let mut parsed_ref_unguarded = Default::default();
        let expected_unguarded = derive_reference(
            &home_link,
            &sys,
            "machine:mac",
            &unguarded_found,
            &homes,
            &mut parsed_ref_unguarded,
            LATER,
        );
        assert_nothing_in_documents(&actual_unguarded, &homes);
        assert_derived_equal(&actual_unguarded, &expected_unguarded);
    }
    #[test]
    fn a_watched_place_that_is_a_link_into_a_guarded_folder_is_not_entered_or_watched() {
        let dir = crate::common::Scratch::new("watch-roots-link-guarded");
        let (home, sys) = (dir.join("invented-home"), dir.join("sys"));
        let documents = home.join("Documents");
        for d in [&documents.join("agents"), &home.join("Library"), &sys] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(documents.join("zshrc"), "# invented\n").unwrap();
        // A link met by whoever lists the guarded folder, so a listing of it shows in the table.
        let outside = dir.join("outside.plist");
        std::fs::write(&outside, "invented\n").unwrap();
        symlink(&outside, documents.join("agents/invented.plist")).unwrap();
        // A place watched by its entries and one that is a file, beside one that is no link.
        let agents = home.join("Library/LaunchAgents");
        let zshrc = home.join(".zshrc");
        symlink(documents.join("agents"), &agents).unwrap();
        symlink(documents.join("zshrc"), &zshrc).unwrap();
        std::fs::write(home.join(".zprofile"), "# invented\n").unwrap();

        let homes = watched::homes(&home);
        let homes = [homes[0].as_path(), homes[1].as_path()];
        let derived = super::super::derive_unguarded(
            &home,
            &sys,
            "machine:mac",
            &[],
            &homes,
            &mut Default::default(),
            LATER,
        );

        assert_nothing_in_documents(&derived, &homes);
        let real = |p: &Path| homes[1].join(p.strip_prefix(&home).unwrap());
        let outside = std::fs::canonicalize(&outside).unwrap();
        let watched: Vec<&PathBuf> = (derived.table.exact.values().flatten())
            .map(|(place, _)| place)
            .chain(derived.table.subtrees.keys())
            .collect();
        assert!(watched.contains(&&real(&home.join(".zprofile"))));
        for place in [&real(&agents), &real(&zshrc), &outside] {
            assert!(!watched.contains(&place), "watched: {}", place.display());
        }
    }
}
