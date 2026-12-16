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

use super::{Builder, Derived, EntryKind, Link, Listing, PlaceFlags, Readings, Signature, Watched};

#[cfg(test)]
use super::{Entry, Place};

/// The real path of `dir` when it exists as a directory and is not guarded.
fn existing_folder(dir: &Path, homes: &[&Path]) -> Option<PathBuf> {
    match guarded::real(dir, homes) {
        guarded::Real::At(real) if std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir()) => {
            Some(real)
        }
        _ => None,
    }
}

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

struct CheckoutPlan {
    root: DirPlan,
    fallback: Vec<(&'static str, Arc<Reading>)>,
    max_rel_len: usize,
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

    fn finish(self) -> Option<DirPlan> {
        let mut all = Vec::new();
        let mut entries: Vec<(&'static str, PlanKind)> =
            Vec::with_capacity(self.files.len() + self.subdirs.len());
        for (name, rs) in self.files {
            if let Some(readings) = Readings::from_vec(rs) {
                all.extend(readings.as_slice().iter().cloned());
                entries.push((name, PlanKind::File(readings)));
            }
        }
        for (name, sub) in self.subdirs {
            if let Some(plan) = sub.finish() {
                all.extend(plan.all_readings.as_slice().iter().cloned());
                entries.push((name, PlanKind::Subdir(plan)));
            }
        }
        entries.sort_by_key(|(name, _)| *name);
        let all_readings = Readings::from_vec(all)?;
        Some(DirPlan {
            entries,
            all_readings,
        })
    }
}

fn build_checkout_plan(for_machine: &mut impl FnMut(&str) -> Arc<Reading>) -> CheckoutPlan {
    let mut tree = DirPlanBuilder::default();
    let mut fallback = Vec::new();
    let mut max_rel_len = ".git/config.worktree".len() + 1;
    let raw: Vec<(&'static str, Arc<Reading>)> = autorun::files()
        .into_iter()
        .map(|(rel, kind)| (rel, for_machine(&kind)))
        .collect();
    // Collect top-level directory prefixes so a name used as both a file and a directory falls back.
    let mut dir_prefixes: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for &(rel, _) in &raw {
        max_rel_len = max_rel_len.max(rel.len() + 1);
        let mut acc_end = 0;
        for seg in rel.split('/') {
            let next_end = if acc_end == 0 {
                seg.len()
            } else {
                acc_end + 1 + seg.len()
            };
            if next_end < rel.len() {
                dir_prefixes.insert(&rel[..next_end]);
            }
            acc_end = next_end;
        }
    }
    for (rel, reading) in raw {
        let clean = !rel.is_empty()
            && !rel.starts_with('/')
            && !rel.ends_with('/')
            && !rel.contains("//")
            && !dir_prefixes.contains(rel)
            && rel
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..");
        if clean {
            let parts: Vec<&'static str> = rel.split('/').collect();
            tree.insert(&parts, reading);
        } else {
            fallback.push((rel, reading));
        }
    }
    let root = tree.finish().unwrap_or_else(|| DirPlan {
        entries: Vec::new(),
        all_readings: Readings::Many(Vec::new()),
    });
    CheckoutPlan {
        root,
        fallback,
        max_rel_len,
    }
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
    let mut builder = Builder::default();
    let mut links = Vec::new();

    // Always include the home folder and each checkout folder as root candidates so checkouts
    // coming or going under the home folder never change the roots, and an external checkout
    // gets one root instead of one per subfolder.
    if let Some(root) = existing_folder(home, homes) {
        builder.add_candidate(&root);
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

    let mut folder_groups: HashMap<PathBuf, Vec<FolderItem>> = HashMap::new();
    let mut root_places: Vec<(PathBuf, bool, Readings)> = Vec::new();
    let mut checkout_places: Vec<(&'static str, bool, &'static str)> = Vec::new();
    let mut push_grouped = |path: PathBuf, folder: bool, reading: Arc<Reading>| {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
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
        } else {
            root_places.push((path, folder, Readings::One(reading)));
        }
    };

    for (p, (_, kind)) in autorun::places() {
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
            _ => {
                for path in p.paths {
                    checkout_places.push((path, folder, kind));
                }
            }
        }
    }
    for (place, folder, kind) in autorun::home_places() {
        let reading = for_machine(&kind);
        push_grouped(home.join(place), folder, reading);
    }

    for (path, folder, readings) in root_places {
        resolve_place_readings(
            &path,
            folder,
            &readings,
            homes,
            settled_before,
            &mut links,
            &mut builder,
        );
    }
    for (parent, items) in folder_groups {
        resolve_folder_items(
            &parent,
            items,
            homes,
            settled_before,
            &mut links,
            &mut builder,
        );
    }

    let mut git: Option<git_hooks::Config> = None;
    let mut checkout_plan: Option<CheckoutPlan> = None;
    let mut active_hooks: Vec<Arc<Reading>> = Vec::with_capacity(found.len());
    let mut configured_groups: HashMap<PathBuf, ConfiguredFolder> = HashMap::new();

    for c in found {
        let (real_res, guard) = guarded::real_checked(&c.path, homes);
        if skip_guarded && matches!(real_res, guarded::Real::Guarded(_)) {
            continue;
        }
        let git = git.get_or_insert_with(|| {
            git_hooks::Config::new(home, system, homes, std::mem::take(parsed))
        });
        let plan = checkout_plan.get_or_insert_with(|| build_checkout_plan(&mut for_machine));
        let hook = Arc::new((
            format!("checkout:{machine}/{}", c.rel),
            watched::HOOK_KIND.to_string(),
        ));
        active_hooks.push(Arc::clone(&hook));

        let fast_checkout = match (real_res, guard) {
            (guarded::Real::At(real), Some(guard)) => {
                let is_dir =
                    guard.is_dir() || std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir());
                if is_dir {
                    builder.add_candidate(&real);
                }
                if is_dir
                    && !guard.is_volumes_parent()
                    && fsevents::refuses(&real).is_none()
                    && real.as_os_str().len().max(c.path.as_os_str().len()) + plan.max_rel_len
                        < 1000
                {
                    Some((real, guard))
                } else {
                    None
                }
            }
            (guarded::Real::At(real), None) => {
                if std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir()) {
                    builder.add_candidate(&real);
                }
                None
            }
            _ => None,
        };

        if let Some((real, guard)) = fast_checkout {
            resolve_checkout_git(
                c,
                &real,
                &guard,
                machine,
                &hook,
                &checkout_places,
                git,
                home,
                homes,
                settled_before,
                &mut links,
                &mut configured_groups,
                &mut builder,
            );
            resolve_plan_dir(
                &real,
                &c.path,
                &plan.root,
                &guard,
                homes,
                settled_before,
                &mut links,
                &mut builder,
            );
            for (rel, reading) in &plan.fallback {
                resolve_place_readings(
                    &c.path.join(rel),
                    false,
                    &Readings::One(Arc::clone(reading)),
                    homes,
                    settled_before,
                    &mut links,
                    &mut builder,
                );
            }
            drop(guard);
        } else {
            resolve_checkout_fallback(
                c,
                machine,
                &hook,
                &checkout_places,
                plan,
                git,
                home,
                homes,
                settled_before,
                &mut links,
                &mut configured_groups,
                &mut builder,
            );
        }
    }

    if let Some(git) = git {
        if let Some(all_hooks) = Readings::from_vec(active_hooks) {
            let mut source_groups: HashMap<PathBuf, Vec<FolderItem>> = HashMap::new();
            for config in git.sources() {
                if let (Some(parent), Some(name)) = (config.parent(), config.file_name()) {
                    source_groups
                        .entry(parent.to_path_buf())
                        .or_default()
                        .push(FolderItem {
                            name: name.to_os_string(),
                            orig_path: config.clone(),
                            folder: false,
                            readings: all_hooks.clone(),
                        });
                } else {
                    resolve_place_readings(
                        config,
                        false,
                        &all_hooks,
                        homes,
                        settled_before,
                        &mut links,
                        &mut builder,
                    );
                }
            }
            for (parent, items) in source_groups {
                resolve_folder_items(
                    &parent,
                    items,
                    homes,
                    settled_before,
                    &mut links,
                    &mut builder,
                );
            }
        }
        resolve_configured_folders(
            configured_groups,
            homes,
            settled_before,
            &mut links,
            &mut builder,
        );
        // The look decides what is kept, and one with no checkout keeps nothing: a reading only adds.
        *parsed = git.parsed();
    } else {
        *parsed = Default::default();
    }

    let mut derived = builder.finish(settled_before);
    links.sort_unstable();
    links.dedup();
    derived.table.links = links;
    derived.table.homes = homes.iter().map(|h| h.to_path_buf()).collect();
    derived
}

fn is_name_guarded(real_path: &Path, orig_path: &Path, homes: &[&Path]) -> bool {
    homes.iter().any(|h| {
        guarded::folder_of(real_path, h).is_some() || guarded::folder_of(orig_path, h).is_some()
    })
}

fn plan_has_guarded_subdir(
    real_dir: &Path,
    orig_dir: &Path,
    plan: &DirPlan,
    homes: &[&Path],
) -> bool {
    if is_name_guarded(real_dir, orig_dir, homes) {
        return true;
    }
    plan.entries.iter().any(|(name, kind)| match kind {
        PlanKind::File(_) => false,
        PlanKind::Subdir(sub) => {
            plan_has_guarded_subdir(&real_dir.join(name), &orig_dir.join(name), sub, homes)
        }
    })
}

fn record_configured(
    folder: git_hooks::Folder,
    hook: &Arc<Reading>,
    configured_groups: &mut HashMap<PathBuf, ConfiguredFolder>,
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

#[allow(clippy::too_many_arguments)]
fn resolve_checkout_git(
    c: &checkouts::Checkout,
    real: &Path,
    guard: &guarded::Guard,
    machine: &str,
    hook: &Arc<Reading>,
    checkout_places: &[(&'static str, bool, &'static str)],
    git: &git_hooks::Config,
    home: &Path,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    configured_groups: &mut HashMap<PathBuf, ConfiguredFolder>,
    builder: &mut Builder,
) {
    let mut has_git_hooks = false;
    for &(rel, folder, kind) in checkout_places {
        if rel == ".git/hooks" && folder && kind == watched::HOOK_KIND {
            has_git_hooks = true;
            continue;
        }
        let reading = if kind == watched::HOOK_KIND {
            Arc::clone(hook)
        } else {
            Arc::new((format!("checkout:{machine}/{}", c.rel), kind.to_string()))
        };
        resolve_place_readings(
            &c.path.join(rel),
            folder,
            &Readings::One(reading),
            homes,
            settled,
            links,
            builder,
        );
    }

    let hook_readings = Readings::One(Arc::clone(hook));
    let real_git = real.join(".git");
    let orig_git = c.path.join(".git");
    if !is_name_guarded(&real_git, &orig_git, homes) {
        match std::fs::symlink_metadata(&real_git) {
            Ok(m) if m.is_dir() && !guard.is_guarded_dir(&m) && !guard.is_volumes_dir(&m) => {
                // Sorted order: "commondir" < "config" < "config.worktree" < "hooks".
                let mut git_entries: Vec<(PathBuf, Watched)> = Vec::with_capacity(4);
                let mut git_flags = PlaceFlags::Small(0);
                for name in ["commondir", "config", "config.worktree"] {
                    resolve_child_into(
                        &real_git,
                        &orig_git,
                        OsStr::new(name),
                        &hook_readings,
                        homes,
                        settled,
                        links,
                        builder,
                        &mut git_entries,
                        &mut git_flags,
                    );
                }
                let mut hooks_fallback = false;
                if has_git_hooks {
                    let real_hooks = real_git.join("hooks");
                    let orig_hooks = orig_git.join("hooks");
                    match std::fs::symlink_metadata(&real_hooks) {
                        Ok(hm)
                            if hm.is_dir()
                                && !is_name_guarded(&real_hooks, &orig_hooks, homes)
                                && !guard.is_guarded_dir(&hm)
                                && !guard.is_volumes_dir(&hm) =>
                        {
                            let listing = Listing::of_dir(
                                &real_hooks,
                                Signature::from_meta(&hm, settled),
                                settled,
                            );
                            add_dir_links_readings(
                                &real_hooks,
                                &listing,
                                &hook_readings,
                                homes,
                                settled,
                                links,
                                builder,
                            );
                            builder.add_subtree(real_hooks, hook_readings.clone(), listing);
                        }
                        Err(e) if Absent::of(&e).is_some() => {
                            git_entries.push((
                                real_hooks.clone(),
                                Watched {
                                    readings: hook_readings.clone(),
                                    signature: Signature::Absent,
                                },
                            ));
                            builder.add_subtree(
                                real_hooks,
                                hook_readings.clone(),
                                Listing::only(Signature::Absent),
                            );
                        }
                        _ => hooks_fallback = true,
                    }
                }
                builder.insert_sorted_folder(real_git.clone(), git_entries, git_flags);
                if hooks_fallback {
                    resolve_place_readings(
                        &orig_git.join("hooks"),
                        true,
                        &hook_readings,
                        homes,
                        settled,
                        links,
                        builder,
                    );
                }
                let folder = git.folder_in_git_dir(&c.path, real_git, home, homes, &[], true);
                let _ = record_configured(folder, hook, configured_groups);
                return;
            }
            Ok(m) if !m.is_dir() && !m.file_type().is_symlink() => {
                // Worktree `.git` file: `.git/hooks` and `.git/config*` have a non-dir parent
                // (`resolve` returns `Ok(None)`), and `git.folder` returns `Unread::GitFile`.
                builder.insert_exact(
                    real,
                    real_git,
                    hook_readings,
                    Signature::from_meta(&m, settled),
                    true,
                );
                return;
            }
            _ => {}
        }
    }

    if has_git_hooks {
        resolve_place_readings(
            &orig_git.join("hooks"),
            true,
            &hook_readings,
            homes,
            settled,
            links,
            builder,
        );
    }
    for name in ["config", "config.worktree", "commondir"] {
        resolve_place_readings(
            &orig_git.join(name),
            false,
            &hook_readings,
            homes,
            settled,
            links,
            builder,
        );
    }
    let folder = git.folder(&c.path, home, homes, &[]);
    if record_configured(folder, hook, configured_groups) {
        resolve_place_readings(
            &orig_git,
            false,
            &hook_readings,
            homes,
            settled,
            links,
            builder,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_checkout_fallback(
    c: &checkouts::Checkout,
    machine: &str,
    hook: &Arc<Reading>,
    checkout_places: &[(&'static str, bool, &'static str)],
    plan: &CheckoutPlan,
    git: &git_hooks::Config,
    home: &Path,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    configured_groups: &mut HashMap<PathBuf, ConfiguredFolder>,
    builder: &mut Builder,
) {
    let hook_readings = Readings::One(Arc::clone(hook));
    for &(rel, folder, kind) in checkout_places {
        let reading = if kind == watched::HOOK_KIND {
            hook_readings.clone()
        } else {
            Readings::One(Arc::new((
                format!("checkout:{machine}/{}", c.rel),
                kind.to_string(),
            )))
        };
        resolve_place_readings(
            &c.path.join(rel),
            folder,
            &reading,
            homes,
            settled,
            links,
            builder,
        );
    }
    for rel in [".git/config", ".git/config.worktree", ".git/commondir"] {
        resolve_place_readings(
            &c.path.join(rel),
            false,
            &hook_readings,
            homes,
            settled,
            links,
            builder,
        );
    }
    let folder = git.folder(&c.path, home, homes, &[]);
    if record_configured(folder, hook, configured_groups) {
        resolve_place_readings(
            &c.path.join(".git"),
            false,
            &hook_readings,
            homes,
            settled,
            links,
            builder,
        );
    }
    resolve_plan_fallback(&c.path, &plan.root, homes, settled, links, builder);
    for (rel, reading) in &plan.fallback {
        resolve_place_readings(
            &c.path.join(rel),
            false,
            &Readings::One(Arc::clone(reading)),
            homes,
            settled,
            links,
            builder,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_plan_dir(
    real_dir: &Path,
    orig_dir: &Path,
    plan: &DirPlan,
    guard: &guarded::Guard,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    let mut entries: Vec<(PathBuf, Watched)> = Vec::with_capacity(plan.entries.len());
    let mut flags = PlaceFlags::new(plan.entries.len());
    for (name, kind) in &plan.entries {
        match kind {
            PlanKind::File(readings) => {
                resolve_child_into(
                    real_dir,
                    orig_dir,
                    OsStr::new(name),
                    readings,
                    homes,
                    settled,
                    links,
                    builder,
                    &mut entries,
                    &mut flags,
                );
            }
            PlanKind::Subdir(sub) => {
                let real_sub = real_dir.join(name);
                let orig_sub = orig_dir.join(name);
                if is_name_guarded(&real_sub, &orig_sub, homes) {
                    resolve_plan_fallback(&orig_sub, sub, homes, settled, links, builder);
                    continue;
                }
                match std::fs::symlink_metadata(&real_sub) {
                    Ok(m) if m.is_dir() => {
                        if guard.is_guarded_dir(&m) || guard.is_volumes_dir(&m) {
                            resolve_plan_fallback(&orig_sub, sub, homes, settled, links, builder);
                        } else {
                            resolve_plan_dir(
                                &real_sub, &orig_sub, sub, guard, homes, settled, links, builder,
                            );
                        }
                    }
                    Err(e) if Absent::of(&e).is_some() => {
                        if plan_has_guarded_subdir(&real_sub, &orig_sub, sub, homes) {
                            resolve_plan_fallback(&orig_sub, sub, homes, settled, links, builder);
                        } else {
                            entries.push((
                                real_sub.clone(),
                                Watched {
                                    readings: sub.all_readings.clone(),
                                    signature: Signature::Absent,
                                },
                            ));
                            add_missing_plan(real_sub, sub, builder);
                        }
                    }
                    // A non-directory, non-symlink file in place of a folder leaves nothing
                    // watchable under it (`resolve` returns `Ok(None)`).
                    Ok(m) if !m.file_type().is_symlink() => {}
                    _ => {
                        resolve_plan_fallback(&orig_sub, sub, homes, settled, links, builder);
                    }
                }
            }
        }
    }
    builder.insert_sorted_folder(real_dir.to_path_buf(), entries, flags);
}

fn add_missing_plan(parent: PathBuf, plan: &DirPlan, builder: &mut Builder) {
    let mut entries: Vec<(PathBuf, Watched)> = Vec::with_capacity(plan.entries.len());
    let mut flags = PlaceFlags::new(plan.entries.len());
    for (name, kind) in &plan.entries {
        let idx = entries.len();
        match kind {
            PlanKind::File(readings) => {
                entries.push((
                    parent.join(name),
                    Watched {
                        readings: readings.clone(),
                        signature: Signature::Absent,
                    },
                ));
                flags.set(idx, true, idx + 1);
            }
            PlanKind::Subdir(sub) => {
                let sub_path = parent.join(name);
                entries.push((
                    sub_path.clone(),
                    Watched {
                        readings: sub.all_readings.clone(),
                        signature: Signature::Absent,
                    },
                ));
                add_missing_plan(sub_path, sub, builder);
            }
        }
    }
    builder.insert_sorted_folder(parent, entries, flags);
}

fn resolve_plan_fallback(
    orig_dir: &Path,
    plan: &DirPlan,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    for (name, kind) in &plan.entries {
        match kind {
            PlanKind::File(readings) => {
                resolve_place_readings(
                    &orig_dir.join(name),
                    false,
                    readings,
                    homes,
                    settled,
                    links,
                    builder,
                );
            }
            PlanKind::Subdir(sub) => {
                resolve_plan_fallback(&orig_dir.join(name), sub, homes, settled, links, builder);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_child_into(
    real_parent: &Path,
    orig_parent: &Path,
    name: &OsStr,
    readings: &Readings,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
    out: &mut Vec<(PathBuf, Watched)>,
    flags: &mut PlaceFlags,
) {
    let child = real_parent.join(name);
    match std::fs::symlink_metadata(&child) {
        Ok(m) if m.file_type().is_symlink() => {
            let Ok(own) = symlink_target_known(&child, homes, links) else {
                return;
            };
            let idx = out.len();
            out.push((
                child,
                Watched {
                    readings: readings.clone(),
                    signature: Signature::from_meta(&m, settled),
                },
            ));
            flags.set(idx, true, idx + 1);
            if let Some(target) = own {
                emit_target_readings(
                    target,
                    false,
                    readings.clone(),
                    homes,
                    settled,
                    links,
                    builder,
                );
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENAMETOOLONG) => {
            builder.left.insert(orig_parent.join(name), e.to_string());
        }
        other => {
            let idx = out.len();
            out.push((
                child,
                Watched {
                    readings: readings.clone(),
                    signature: Signature::from_result(other, settled),
                },
            ));
            flags.set(idx, true, idx + 1);
        }
    }
}

fn resolve_configured_folders(
    configured_groups: HashMap<PathBuf, ConfiguredFolder>,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    for (folder_path, group) in configured_groups {
        let mut items = Vec::new();
        match (
            Readings::from_vec(group.worktree.clone()),
            Readings::from_vec(group.receive.clone()),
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
                let both =
                    Readings::from_vec(group.worktree.into_iter().chain(group.receive).collect())
                        .unwrap();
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
        resolve_folder_items(&folder_path, items, homes, settled, links, builder);
    }
}

/// Resolves sibling watched places sharing `parent` with one resolution of `parent`.
fn resolve_folder_items(
    parent: &Path,
    items: Vec<FolderItem>,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    let (existing_folder, missing) = match resolve_parent(parent, homes) {
        Ok(Some(resolved)) => resolved,
        Ok(None) => return,
        Err(why) => {
            for item in items {
                builder.left.insert(item.orig_path, why.clone());
            }
            return;
        }
    };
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
                    EntryKind::Both(steps, Listing::of(&path, settled))
                } else {
                    EntryKind::Exact(steps)
                };
                builder.add_readings(path, item.readings, kind, existing_folder.clone(), settled);
            }
            return;
        }
        let mut all = Vec::new();
        for item in &items {
            all.extend(item.readings.as_slice().iter().cloned());
        }
        let Some(all_readings) = Readings::from_vec(all) else {
            return;
        };
        builder.add_candidate(&existing_folder);
        let mut cur = existing_folder;
        for part in &missing {
            let next = cur.join(part);
            builder.insert_exact(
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
                let listing = if watched.as_os_str().len() < 1000 {
                    Listing::only(Signature::Absent)
                } else {
                    Listing::of(&watched, settled)
                };
                builder.insert_exact(
                    &cur,
                    watched.clone(),
                    item.readings.clone(),
                    Signature::Absent,
                    false,
                );
                builder.add_subtree(watched, item.readings, listing);
            } else {
                builder.insert_exact(&cur, watched, item.readings, Signature::Absent, true);
            }
        }
        return;
    }

    for item in items {
        let child = existing_folder.join(&item.name);
        let meta = std::fs::symlink_metadata(&child);
        if let Err(e) = &meta
            && e.raw_os_error() == Some(libc::ENAMETOOLONG)
        {
            builder.left.insert(item.orig_path, e.to_string());
            continue;
        }
        if item.folder {
            match meta {
                Ok(m) if m.is_dir() => {
                    let listing =
                        Listing::of_dir(&child, Signature::from_meta(&m, settled), settled);
                    add_dir_links_readings(
                        &child,
                        &listing,
                        &item.readings,
                        homes,
                        settled,
                        links,
                        builder,
                    );
                    builder.add_readings(
                        child.clone(),
                        item.readings,
                        EntryKind::Subtree(listing),
                        child,
                        settled,
                    );
                }
                Ok(m) if m.file_type().is_symlink() => {
                    let Ok(own) = symlink_target_known(&child, homes, links) else {
                        continue;
                    };
                    let sig = Signature::from_meta(&m, settled);
                    let listing = Listing::only(sig);
                    emit_existing_entry(
                        builder,
                        &existing_folder,
                        child,
                        item.readings.clone(),
                        sig,
                        Some(listing),
                        root_refused,
                        settled,
                    );
                    if let Some(target) = own {
                        emit_target_readings(
                            target,
                            true,
                            item.readings,
                            homes,
                            settled,
                            links,
                            builder,
                        );
                    }
                }
                other => {
                    let sig = Signature::from_result(other, settled);
                    let listing = Listing::only(sig);
                    emit_existing_entry(
                        builder,
                        &existing_folder,
                        child,
                        item.readings,
                        sig,
                        Some(listing),
                        root_refused,
                        settled,
                    );
                }
            }
        } else {
            match meta {
                Ok(m) if m.file_type().is_symlink() => {
                    let Ok(own) = symlink_target_known(&child, homes, links) else {
                        continue;
                    };
                    let sig = Signature::from_meta(&m, settled);
                    emit_existing_entry(
                        builder,
                        &existing_folder,
                        child,
                        item.readings.clone(),
                        sig,
                        None,
                        root_refused,
                        settled,
                    );
                    if let Some(target) = own {
                        emit_target_readings(
                            target,
                            false,
                            item.readings,
                            homes,
                            settled,
                            links,
                            builder,
                        );
                    }
                }
                other => {
                    let sig = Signature::from_result(other, settled);
                    emit_existing_entry(
                        builder,
                        &existing_folder,
                        child,
                        item.readings,
                        sig,
                        None,
                        root_refused,
                        settled,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_existing_entry(
    builder: &mut Builder,
    existing_folder: &Path,
    child: PathBuf,
    readings: Readings,
    sig: Signature,
    listing: Option<Listing>,
    root_refused: bool,
    settled: i64,
) {
    if root_refused {
        let steps = vec![(existing_folder.to_path_buf(), child.clone(), true)];
        let kind = match listing {
            Some(listing) => EntryKind::Both(steps, listing),
            None => EntryKind::Exact(steps),
        };
        builder.add_readings(
            child,
            readings,
            kind,
            existing_folder.to_path_buf(),
            settled,
        );
        return;
    }
    builder.add_candidate(existing_folder);
    match listing {
        Some(listing) => {
            builder.insert_exact(existing_folder, child.clone(), readings.clone(), sig, false);
            builder.add_subtree(child, readings, listing);
        }
        None => {
            builder.insert_exact(existing_folder, child, readings, sig, true);
        }
    }
}

fn resolve_place_readings(
    path: &Path,
    folder: bool,
    readings: &Readings,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    let res = match resolve(path, homes) {
        Ok(Some(res)) => res,
        Ok(None) => return,
        Err(why) => {
            builder.left.insert(path.to_path_buf(), why);
            return;
        }
    };
    let own = if res.missing.is_empty() {
        let Ok(own) = symlink_target(&res.path, homes, links) else {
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
        let listing = Listing::of_dir(&res.path, Signature::from_meta(&m, settled), settled);
        add_dir_links_readings(
            &res.path, &listing, readings, homes, settled, links, builder,
        );
        builder.add_readings(
            res.path.clone(),
            readings.clone(),
            EntryKind::Subtree(listing),
            res.path,
            settled,
        );
        return;
    }
    let exact = exact_steps(&res);
    let kind = if folder {
        EntryKind::Both(exact, Listing::of(&res.path, settled))
    } else {
        EntryKind::Exact(exact)
    };
    builder.add_readings(
        res.path,
        readings.clone(),
        kind,
        res.existing_folder,
        settled,
    );
    if let Some(target) = own {
        emit_target_readings(
            target,
            folder,
            readings.clone(),
            homes,
            settled,
            links,
            builder,
        );
    }
}

fn add_dir_links_readings(
    dir: &Path,
    listing: &Listing,
    readings: &Readings,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    for (name, signature) in &listing.entries {
        if signature.is(libc::S_IFLNK)
            && let Ok(Some(target)) = symlink_target_known(&dir.join(name), homes, links)
        {
            emit_target_readings(
                target,
                false,
                readings.clone(),
                homes,
                settled,
                links,
                builder,
            );
        }
    }
}

fn emit_target_readings(
    target: PathBuf,
    place_folder: bool,
    readings: Readings,
    homes: &[&Path],
    settled: i64,
    links: &mut Vec<Link>,
    builder: &mut Builder,
) {
    let meta = std::fs::symlink_metadata(&target);
    if let Ok(m) = &meta
        && m.is_dir()
    {
        let listing = Listing::of_dir(&target, Signature::from_meta(m, settled), settled);
        if place_folder {
            add_dir_links_readings(&target, &listing, &readings, homes, settled, links, builder);
        }
        builder.add_readings(
            target.clone(),
            readings,
            EntryKind::Subtree(listing),
            target,
            settled,
        );
        return;
    }
    let Some(parent) = target.parent().map(Path::to_path_buf) else {
        return;
    };
    let sig = Signature::from_result(meta, settled);
    if fsevents::refuses(&parent).is_none() {
        builder.add_candidate(&parent);
        builder.insert_exact(&parent, target, readings, sig, true);
    } else {
        builder.add_readings(
            target.clone(),
            readings,
            EntryKind::Exact(vec![(parent.clone(), target, true)]),
            parent,
            settled,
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
    let mut out = Vec::with_capacity(1 + res.missing.len());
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
pub(super) fn entries_for(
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

#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const LATER: i64 = i64::MAX;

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
    fn single_pass_derivation_produces_the_same_table_as_the_reference_in_every_part() {
        let dir = crate::common::Scratch::new("watch-roots-derive-eq");
        let real_home = dir.join("real-home");
        let home_link = dir.join("home-link");
        let sys = dir.join("sys");
        let external = dir.join("external");
        for d in [
            real_home.join("Documents/guarded-claude"),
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

        // 2. Two checkouts sharing `core.hooksPath`.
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

        // 3. Linked worktree (`.git` is a regular file).
        let worktree = real_home.join("dev/worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::write(
            worktree.join(".git"),
            "gitdir: ../with-hooks/.git/worktrees/wt\n",
        )
        .unwrap();

        // 4. Checkout whose `.git` is missing.
        let no_git = real_home.join("dev/no-git");
        std::fs::create_dir_all(&no_git).unwrap();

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
        //    to a guarded folder (`Documents`), and to a file.
        let links_co = real_home.join("dev/links-co");
        std::fs::create_dir_all(links_co.join(".git/hooks")).unwrap();
        symlink(real_home.join("shared-vscode"), links_co.join(".vscode")).unwrap();
        symlink(real_home.join("shared-vscode"), links_co.join(".idea")).unwrap();
        symlink(
            real_home.join("Documents/guarded-claude"),
            links_co.join(".claude"),
        )
        .unwrap();
        symlink(&linked_file, links_co.join("package.json")).unwrap();

        // 7. Folder with mode 000 (both a watched leaf folder and an intermediate folder).
        let unreadable = real_home.join("dev/unreadable");
        std::fs::create_dir_all(unreadable.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(unreadable.join(".vscode")).unwrap();
        std::fs::create_dir_all(unreadable.join(".husky")).unwrap();
        let locked_vscode = unreadable.join(".vscode");
        let locked_husky = unreadable.join(".husky");
        std::fs::set_permissions(&locked_vscode, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&locked_husky, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = RestoreMode(vec![locked_vscode, locked_husky]);

        let found: Vec<checkouts::Checkout> = [
            "dev/with-hooks",
            "dev/shared-a",
            "dev/shared-b",
            "dev/worktree",
            "dev/no-git",
            "dev/husky-absent",
            "dev/husky-partial",
            "dev/links-co",
            "dev/unreadable",
        ]
        .into_iter()
        .map(|rel| checkouts::Checkout {
            rel: rel.to_string(),
            path: home_link.join(rel),
        })
        .collect();

        // Home reached through a link so the two spellings of `homes` differ.
        let homes_owned = watched::homes(&home_link);
        assert_ne!(homes_owned[0], homes_owned[1]);
        let homes = [homes_owned[0].as_path(), homes_owned[1].as_path()];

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
            "mode 000 folder should produce left entries"
        );
        assert!(
            !actual.table.links.is_empty(),
            "linked children should be recorded in links"
        );
        assert_derived_equal(&actual, &expected);
    }
}
