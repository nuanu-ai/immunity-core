//! File-system events from FSEvents, the watcher macOS itself ships in CoreServices and
//! maintains: it learns of a change under a path from the kernel. This file only calls it, the
//! way `sha256.rs` calls CommonCrypto; there is no watcher of our own here. A stream starts
//! from now: nothing from before it is replayed, and its caller reads everything at start.
//!
//! Every declaration is copied from the macOS SDK on the build Mac,
//! `MacOSX26.5.sdk/System/Library/Frameworks/CoreServices.framework/Frameworks/
//! FSEvents.framework/Headers/FSEvents.h` (cited as `FSEvents.h:<line>`), from
//! `CoreFoundation.framework/Headers` (`CFBase.h`, `CFArray.h`, `CFString.h`, `CFDate.h`)
//! and from `usr/include/dispatch` (`queue.h`, `object.h`, `base.h`).
//!
//! What an event says is not trusted: its flags are "simply hints" (`FSEvents.h:365`) and
//! the stream "should NOT be treated as a form of historical log". Streams ask for folder-level
//! events (no `kFSEventStreamCreateFlagFileEvents`), so each event names a folder where
//! something changed. Each callback passes borrowed folder paths directly to the caller's
//! `deliver` callback without allocating a set of paths; a batch with any dropped, coalesced,
//! root-changed, mount/unmount or unnamed event says that anything may have changed.
//!
//! The callback's contract. FSEvents calls `callback` on the serial dispatch queue this file
//! creates, one call at a time, never on the caller's thread. The callback reads the flags and
//! paths FSEvents lends it for the length of the call, touches nothing but the `Deliver` its
//! stream owns, which is immutable after the stream is created and `Send + Sync`, and hands one
//! `Batch` to it. It never unwinds into FSEvents: a panic aborts the process. `Drop` stops and
//! invalidates the stream, then waits for the queue to drain, so no callback is running or will
//! run when the `Deliver` is freed.

use std::ffi::{c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

// CoreFoundation types.
/// `CFIndex`: `typedef signed long CFIndex;` (`CFBase.h:565`).
type CFIndex = isize;
/// `Boolean`: `typedef unsigned char Boolean;` (`CFBase.h:124`).
type Boolean = u8;
/// `CFStringEncoding`: `typedef UInt32 CFStringEncoding;` (`CFString.h:100`).
type CFStringEncoding = u32;
/// `CFTimeInterval`: `typedef double CFTimeInterval;` (`CFDate.h:18`).
type CFTimeInterval = f64;
/// Every CF object reference is a pointer: `CFAllocatorRef` (`CFBase.h:635`), `CFStringRef`,
/// `CFArrayRef`, `CFUUIDRef`, `CFTypeRef`.
type CFRef = *const c_void;
/// `kCFStringEncodingUTF8 = 0x08000100` (`CFString.h:113`).
const UTF8: CFStringEncoding = 0x0800_0100;

// FSEvents types.
/// `FSEventStreamEventId`: `typedef UInt64` (`FSEvents.h:579`).
type EventId = u64;
/// `FSEventStreamCreateFlags` and `FSEventStreamEventFlags`: `typedef UInt32`
/// (`FSEvents.h:197`, `FSEvents.h:357`).
type Flags = u32;
/// `FSEventStreamRef` and `ConstFSEventStreamRef`: pointers to an opaque struct
/// (`FSEvents.h:592`, `FSEvents.h:600`).
type StreamRef = *mut c_void;
/// `dispatch_queue_t`: a pointer to an opaque object (`queue.h`, `DISPATCH_DECL`).
type Queue = *mut c_void;

/// `kFSEventStreamEventIdSinceNow = 0xFFFFFFFFFFFFFFFFULL` (`FSEvents.h:582`).
const SINCE_NOW: EventId = u64::MAX;
/// `kFSEventStreamCreateFlagNone = 0x00000000` (`FSEvents.h:204`): folder-level events, with
/// no `kFSEventStreamCreateFlagFileEvents`. Measured on macOS with 200,000 file operations
/// beside watched places, a stream on a few roots with folder events and a 1-second latency
/// adds no measurable load to `fseventsd`. Not `kFSEventStreamCreateFlagWatchRoot`
/// (`FSEvents.h:255`): measured on macOS 26, it holds a file open in this process for every
/// folder on the way to every root, and a stream on 100 roots nine folders deep took the
/// process from 4 open files to 1,205; launchd starts a job allowed 256.
const CREATE_FOLDER_EVENTS: Flags = 0;
/// The flags after which the path of an event does not say where the change is, so every
/// watched place is read again: `MustScanSubDirs = 0x01` (`FSEvents.h:398`), events were
/// coalesced or lost and everything under the path must be read (`UserDropped` and
/// `KernelDropped` come only with it and, as `FSEvents.h:400-411` says, need no check of their
/// own); `RootChanged = 0x20` (`FSEvents.h:448`), which FSEvents sends only to a stream made
/// with `kFSEventStreamCreateFlagWatchRoot`, which `start` does not ask for: a folder on the
/// way to a watched path that is replaced brings no event here, and the look every minute
/// (`watch.rs`) finds it; `Mount = 0x40` and `Unmount = 0x80` (`FSEvents.h:463`, `476`), a
/// volume came or went under a watched path. No event id is kept, so `EventIdsWrapped` means
/// nothing here.
const EVERYWHERE: Flags = 0x01 | 0x20 | 0x40 | 0x80;

/// `struct FSEventStreamContext` (`FSEvents.h:609-644`), declared under
/// `#pragma pack(push, 2)` (`FSEvents.h:44`). Its five fields are each eight bytes, so the
/// packing changes no offset (0, 8, 16, 24, 32) and only lowers the alignment to two; the
/// same packing is declared here so the layout is the header's exactly.
#[repr(C, packed(2))]
struct Context {
    /// `CFIndex version`: "Currently the only valid value is zero."
    version: CFIndex,
    /// `void *info`, passed back to the callback.
    info: *mut c_void,
    /// `CFAllocatorRetainCallBack retain` (`CFBase.h:675`); NULL here: FSEvents keeps the
    /// pointer without retaining it, and this file owns what it points at.
    retain: *const c_void,
    /// `CFAllocatorReleaseCallBack release` (`CFBase.h:676`); NULL for the same reason.
    release: *const c_void,
    /// `CFAllocatorCopyDescriptionCallBack copyDescription` (`CFBase.h:677`); NULL.
    copy_description: *const c_void,
}
const _: () = assert!(std::mem::size_of::<Context>() == 40);

/// `FSEventStreamCallback` (`FSEvents.h:717`): `void (*)(ConstFSEventStreamRef streamRef,
/// void *clientCallBackInfo, size_t numEvents, void *eventPaths,
/// const FSEventStreamEventFlags *eventFlags, const FSEventStreamEventId *eventIds)`.
type Callback =
    extern "C" fn(StreamRef, *mut c_void, usize, *mut c_void, *const Flags, *const EventId);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    /// `void CFRelease(CFTypeRef cf)` (`CFBase.h:781`).
    fn CFRelease(cf: CFRef);
    /// `CFStringRef CFStringCreateWithBytes(CFAllocatorRef alloc, const UInt8 *bytes,
    /// CFIndex numBytes, CFStringEncoding encoding, Boolean isExternalRepresentation)`
    /// (`CFString.h:186`). Create rule: the caller owns the result, NULL on failure.
    fn CFStringCreateWithBytes(
        alloc: CFRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: CFStringEncoding,
        is_external_representation: Boolean,
    ) -> CFRef;
    /// `CFArrayRef CFArrayCreate(CFAllocatorRef allocator, const void **values,
    /// CFIndex numValues, const CFArrayCallBacks *callBacks)` (`CFArray.h:174`). With
    /// `kCFTypeArrayCallBacks` the array retains each value. Create rule.
    fn CFArrayCreate(
        allocator: CFRef,
        values: *const CFRef,
        num_values: CFIndex,
        call_backs: *const c_void,
    ) -> CFRef;
    /// `const CFArrayCallBacks kCFTypeArrayCallBacks` (`CFArray.h:92`).
    static kCFTypeArrayCallBacks: c_void;
}

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    /// `FSEventStreamRef FSEventStreamCreate(CFAllocatorRef allocator,
    /// FSEventStreamCallback callback, FSEventStreamContext *context,
    /// CFArrayRef pathsToWatch, FSEventStreamEventId sinceWhen, CFTimeInterval latency,
    /// FSEventStreamCreateFlags flags)` (`FSEvents.h:783-790`). NULL "if there was a problem
    /// creating the object". The context's fields are copied out (`FSEvents.h:741-745`).
    fn FSEventStreamCreate(
        allocator: CFRef,
        callback: Callback,
        context: *const Context,
        paths_to_watch: CFRef,
        since_when: EventId,
        latency: CFTimeInterval,
        flags: Flags,
    ) -> StreamRef;
    /// `void FSEventStreamSetDispatchQueue(FSEventStreamRef, dispatch_queue_t q)`
    /// (`FSEvents.h:1230-1232`). The run-loop form is deprecated since macOS 13
    /// (`FSEvents.h:1162`) and not used.
    fn FSEventStreamSetDispatchQueue(stream: StreamRef, q: Queue);
    /// `Boolean FSEventStreamStart(FSEventStreamRef)` (`FSEvents.h:1290`).
    fn FSEventStreamStart(stream: StreamRef) -> Boolean;
    /// `void FSEventStreamStop(FSEventStreamRef)` (`FSEvents.h:1372`): "ensuring the
    /// client's callback will not be called again for this stream" (`FSEvents.h:107-108`).
    fn FSEventStreamStop(stream: StreamRef);
    /// `void FSEventStreamInvalidate(FSEventStreamRef)` (`FSEvents.h:1257`): unschedules it
    /// from its queue. Only on a stream that was given a queue (`FSEvents.h:1209-1213`).
    fn FSEventStreamInvalidate(stream: StreamRef);
    /// `void FSEventStreamRelease(FSEventStreamRef)` (`FSEvents.h:1123`): the refcount
    /// starts at one, so one release after create frees it.
    fn FSEventStreamRelease(stream: StreamRef);
}

unsafe extern "C" {
    /// `dispatch_queue_t dispatch_queue_create(const char *label,
    /// dispatch_queue_attr_t attr)` (`queue.h:1091-1092`), `DISPATCH_RETURNS_RETAINED`.
    /// A NULL attribute is `DISPATCH_QUEUE_SERIAL` (`queue.h:721`).
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> Queue;
    /// `void dispatch_sync_f(dispatch_queue_t queue, void *context,
    /// dispatch_function_t work)` (`queue.h:343-344`); `work` must not be NULL.
    fn dispatch_sync_f(queue: Queue, context: *mut c_void, work: extern "C" fn(*mut c_void));
    /// `void dispatch_release(dispatch_object_t object)` (`object.h:300`); a
    /// `dispatch_object_t` is passed as the object's pointer.
    fn dispatch_release(object: Queue);
}

/// What one callback reported: folder paths FSEvents named (each trimmed of trailing slashes),
/// or that anything under the watched roots may have changed (dropped, coalesced, root changed,
/// mount/unmount or unnamed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Batch<'a> {
    Folders(Vec<&'a Path>),
    Anywhere,
}

/// A running stream on a set of paths. Dropping it stops it, and no callback runs after.
pub struct Stream {
    stream: StreamRef,
    queue: Queue,
    deliver: *mut Deliver,
}

/// What a stream hands its batches to, from FSEvents' queue.
pub type Deliver = Box<dyn Fn(Batch<'_>) + Send + Sync>;

/// Why a path cannot be handed to FSEvents.
const NOT_UTF8: &str = "the path is not UTF-8, which FSEvents takes paths in";
/// Why a path is too long for FSEvents.
const TOO_LONG: &str = "the path is longer than FSEvents takes";
/// The longest path a stream is created with, in bytes. `FSEventStreamCreate` returns NULL for
/// the whole stream when one of its paths is longer: `PATH_MAX` is 1024 with the NUL
/// (`sys/syslimits.h`), and a path of 1023 bytes was taken and one of 1024 was not, alone or
/// among 4095 short ones (measured on macOS 26, 19 November 2026).
const LONGEST: usize = 1023;

/// The most paths one stream is started on. `FSEventStreamStart` returns false for a stream of
/// more: it took 4096 paths and refused 4097, whatever their length, and 40 streams of 4096
/// ran side by side (measured on macOS 26, 19 November 2026). The header states no limit.
/// Ordinary Macs have a handful of roots and use one stream; cutting into pieces stays because
/// checkouts discovered outside the home folder or external link targets are unbounded.
const STREAM_PATHS: usize = 4096;

/// Why FSEvents does not take `path`, or `None` when it does: a function of the path alone, so
/// a caller can tell what a stream would refuse without starting one.
pub fn refuses(path: &Path) -> Option<&'static str> {
    match path.to_str() {
        None => Some(NOT_UTF8),
        Some(text) if text.len() > LONGEST => Some(TOO_LONG),
        Some(_) => None,
    }
}

impl Stream {
    /// Starts streams on `paths`, one stream when they fit in `STREAM_PATHS` and more only if
    /// they exceed it. Each stream delivers through its own `deliver()`. The caller hands only
    /// paths `refuses` takes, and leaves the others out with why. `Err` when no path is given, a
    /// path is one FSEvents does not take, or a stream cannot be created or started: then none
    /// runs, so that the watcher never watches a part of its places and reads as watching them
    /// all.
    pub fn start_all(
        paths: &[&Path],
        latency: f64,
        deliver: &dyn Fn() -> Deliver,
    ) -> Result<Vec<Stream>, String> {
        Stream::start_in_pieces(paths, latency, deliver, STREAM_PATHS)
    }

    /// `start_all` with streams of at most `most` paths.
    fn start_in_pieces(
        paths: &[&Path],
        latency: f64,
        deliver: &dyn Fn() -> Deliver,
        most: usize,
    ) -> Result<Vec<Stream>, String> {
        let mut taken: Vec<&str> = Vec::new();
        for path in paths {
            match (refuses(path), path.to_str()) {
                (None, Some(text)) => taken.push(text),
                // `refuses` names every path that is not UTF-8.
                (why, _) => return Err(why.unwrap_or(NOT_UTF8).to_string()),
            }
        }
        if taken.is_empty() {
            return Err("no path could be handed to FSEvents".to_string());
        }
        let mut streams = Vec::new();
        for piece in taken.chunks(most) {
            streams.push(Stream::start(piece, latency, deliver())?);
        }
        Ok(streams)
    }

    /// Starts a folder-event stream on `paths`, delivering batches to `deliver` from FSEvents'
    /// queue of changes made from now (`SinceNow`). When it returns, the stream is registered
    /// with FSEvents to receive events (`FSEventStreamStart`, `FSEvents.h:1266-1268`), so a
    /// change made after it brings an event. `latency` is how long FSEvents gathers events into
    /// one batch, in seconds. `Err` when the stream cannot be created or started.
    fn start(paths: &[&str], latency: f64, deliver: Deliver) -> Result<Stream, String> {
        let mut strings: Vec<CFRef> = Vec::new();
        for path in paths {
            let bytes = path.as_bytes();
            // SAFETY: `bytes` is valid for its length; the result is owned here (Create
            // rule) and released below, once the array holds its own reference.
            let s = unsafe {
                CFStringCreateWithBytes(
                    std::ptr::null(),
                    bytes.as_ptr(),
                    bytes.len() as CFIndex,
                    UTF8,
                    0,
                )
            };
            if s.is_null() {
                for s in &strings {
                    // SAFETY: each string was created above and is released once, here.
                    unsafe { CFRelease(*s) };
                }
                return Err("CoreFoundation could not make a path".to_string());
            }
            strings.push(s);
        }
        // SAFETY: `strings` holds valid CFStrings; with the CF type callbacks the array
        // retains each, so this file's own reference to each is released right after.
        let array = unsafe {
            CFArrayCreate(
                std::ptr::null(),
                strings.as_ptr(),
                strings.len() as CFIndex,
                &raw const kCFTypeArrayCallBacks,
            )
        };
        for s in &strings {
            // SAFETY: each string was created above and is released once, here.
            unsafe { CFRelease(*s) };
        }
        if array.is_null() {
            return Err("CoreFoundation could not make the list of paths".to_string());
        }

        let deliver = Box::into_raw(Box::new(deliver));
        let context = Context {
            version: 0,
            info: deliver.cast(),
            retain: std::ptr::null(),
            release: std::ptr::null(),
            copy_description: std::ptr::null(),
        };
        // SAFETY: `context` is read during the call only (its fields are copied out);
        // `array` is valid. The stream is owned here and released exactly once: below on
        // failure, else in `Drop`.
        let stream = unsafe {
            FSEventStreamCreate(
                std::ptr::null(),
                callback,
                &context,
                array,
                SINCE_NOW,
                latency,
                CREATE_FOLDER_EVENTS,
            )
        };
        // SAFETY: the array was created above; the stream, if any, keeps what it needs.
        unsafe { CFRelease(array) };
        // SAFETY: a valid label; a NULL attribute makes a serial queue. Owned here and
        // released exactly once: below on failure, else in `Drop`.
        let queue = unsafe {
            dispatch_queue_create(
                c"ai.nuanu.immunity.core.watch.fsevents".as_ptr(),
                std::ptr::null(),
            )
        };
        if stream.is_null() || queue.is_null() {
            // SAFETY: each was created above, is released once, and no callback can run:
            // the stream, if there is one, was never started.
            unsafe {
                if !stream.is_null() {
                    FSEventStreamRelease(stream);
                }
                if !queue.is_null() {
                    dispatch_release(queue);
                }
                drop(Box::from_raw(deliver));
            }
            return Err("FSEvents could not create a stream".to_string());
        }
        // SAFETY: both are valid; the stream keeps the queue for as long as it needs it.
        unsafe { FSEventStreamSetDispatchQueue(stream, queue) };
        // SAFETY: the stream is scheduled on a queue, as start requires.
        if unsafe { FSEventStreamStart(stream) } == 0 {
            // SAFETY: never started, so no callback ran; invalidate is allowed because the
            // stream has a queue; each object is released once.
            unsafe {
                FSEventStreamInvalidate(stream);
                FSEventStreamRelease(stream);
                dispatch_release(queue);
                drop(Box::from_raw(deliver));
            }
            return Err("FSEvents could not start the stream".to_string());
        }
        Ok(Stream {
            stream,
            queue,
            deliver,
        })
    }
}

/// Runs nothing; queued after the stream is invalidated, it returns once every callback
/// queued before it has returned.
extern "C" fn drained(_: *mut c_void) {}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: the stream was started (only a started stream is kept), so stop is allowed,
        // and it has a queue, so invalidate is. After stop no new callback is called; the
        // queue is serial, so once `drained` has run no callback is running either. Only then
        // are the stream, the queue and `deliver` freed, each once.
        unsafe {
            FSEventStreamStop(self.stream);
            FSEventStreamInvalidate(self.stream);
            dispatch_sync_f(self.queue, std::ptr::null_mut(), drained);
            FSEventStreamRelease(self.stream);
            dispatch_release(self.queue);
            drop(Box::from_raw(self.deliver));
        }
    }
}

/// Called by FSEvents on the stream's queue. See the contract at the top of this file.
extern "C" fn callback(
    _stream: StreamRef,
    info: *mut c_void,
    count: usize,
    paths: *mut c_void,
    flags: *const Flags,
    _ids: *const EventId,
) {
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if info.is_null() || count == 0 || flags.is_null() {
            return;
        }
        // SAFETY: FSEvents passes `count` flags, valid for this call
        // (`FSEvents.h:665-668`); `info` is the `Deliver` this stream owns, freed only after
        // the stream is stopped and the queue drained.
        let (flags, deliver) = unsafe {
            (
                std::slice::from_raw_parts(flags, count),
                &*(info as *const Deliver),
            )
        };
        // Without `UseCFTypes` the paths are "a raw C array of raw C strings", one per event,
        // valid for this call (`FSEvents.h:674-677`). Each is borrowed as a `&Path` without
        // copying; trailing slashes are trimmed so folder events compare cleanly against table
        // keys, and an empty or missing path names no place (`None`).
        let batch = if paths.is_null() {
            Batch::Anywhere
        } else {
            // SAFETY: `count` pointers, valid for this call, as above.
            let each = unsafe { std::slice::from_raw_parts(paths as *const *const c_char, count) };
            let named: Vec<Option<&Path>> = each
                .iter()
                .map(|&p| {
                    if p.is_null() {
                        return None;
                    }
                    // SAFETY: a non-null pointer FSEvents gives is a NUL-terminated string
                    // valid for this call.
                    let bytes = unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes();
                    let trimmed = trim_slash(bytes);
                    (!trimmed.is_empty()).then(|| Path::new(std::ffi::OsStr::from_bytes(trimmed)))
                })
                .collect();
            classify(flags, &named)
        };
        deliver(batch);
    }));
    if run.is_err() {
        std::process::abort();
    }
}

/// Drops trailing `/` bytes from a folder path FSEvents reports, keeping `"/"` itself.
fn trim_slash(mut bytes: &[u8]) -> &[u8] {
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Turns the flags and borrowed paths of one callback into a `Batch`. Any event whose flags
/// say the path does not place the change (`EVERYWHERE`), or that names no path, makes the
/// whole batch `Batch::Anywhere`.
pub(crate) fn classify<'a>(flags: &[Flags], paths: &[Option<&'a Path>]) -> Batch<'a> {
    let mut folders = Vec::with_capacity(flags.len());
    for (&f, path) in flags.iter().zip(paths) {
        match path {
            Some(path) if f & EVERYWHERE == 0 => folders.push(*path),
            _ => return Batch::Anywhere,
        }
    }
    Batch::Folders(folders)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn temp(tag: &str) -> crate::common::Scratch {
        let dir =
            std::env::temp_dir().join(format!("immunity-fsevents-{tag}-{}", std::process::id()));
        crate::common::remove(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // FSEvents names real paths; the temporary folder is behind a symbolic link.
        crate::common::Scratch(std::fs::canonicalize(&dir).unwrap())
    }

    /// Owned copy of a `Batch` for sending across the test channel.
    #[derive(Debug, PartialEq, Eq)]
    enum Received {
        Folders(Vec<std::path::PathBuf>),
        Anywhere,
    }

    /// A `deliver` for `start_all` that sends every batch of every stream to one receiver.
    fn sending() -> (impl Fn() -> Deliver, mpsc::Receiver<Received>) {
        let (tx, rx) = mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let deliver = move || -> Deliver {
            let tx = std::sync::Mutex::new(tx.lock().unwrap().clone());
            Box::new(move |b: Batch<'_>| {
                let owned = match b {
                    Batch::Folders(f) => {
                        Received::Folders(f.into_iter().map(Path::to_path_buf).collect())
                    }
                    Batch::Anywhere => Received::Anywhere,
                };
                let _ = tx.lock().unwrap().send(owned);
            })
        };
        (deliver, rx)
    }

    fn start(paths: &[&Path]) -> (Vec<Stream>, mpsc::Receiver<Received>) {
        let (deliver, rx) = sending();
        let streams = Stream::start_all(paths, 0.1, &deliver).unwrap();
        (streams, rx)
    }

    /// Waits for a batch that names a path under `folder`, writing a file in it until then.
    fn seen_under(rx: &mpsc::Receiver<Received>, folder: &Path) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < DEADLINE {
            let b = event_after(rx, || {
                std::fs::create_dir_all(folder).unwrap();
                std::fs::write(folder.join("pre-commit"), "x").unwrap();
            });
            match b {
                Some(Received::Folders(at)) if at.iter().any(|p| p.starts_with(folder)) => {
                    return true;
                }
                Some(_) => {}
                None => return false,
            }
        }
        false
    }

    /// How long a test waits on fseventsd. It delivers late when the Mac is busy: measured
    /// on a busy build Mac, every event 14 s late for minutes on end, and under heavy writing
    /// over 40 s. A passing test returns as soon as its batch is in, so the bound costs only
    /// a failing run.
    const DEADLINE: Duration = Duration::from_secs(120);

    /// Waits for a batch with an event. `write` runs
    /// first and again after every second without one: under load a single write can arrive
    /// later than any short wait, and a repeated one says the same thing.
    fn event_after(rx: &mpsc::Receiver<Received>, write: impl Fn()) -> Option<Received> {
        let start = std::time::Instant::now();
        while start.elapsed() < DEADLINE {
            write();
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Received::Folders(ref f)) if f.is_empty() => {}
                Ok(b) => return Some(b),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            }
        }
        None
    }

    /// `count` folders made under `dir`: the watcher hands FSEvents only folders that are there.
    fn folders(dir: &Path, count: usize) -> Vec<std::path::PathBuf> {
        (0..count)
            .map(|i| {
                let folder = dir.join(format!("project-{i}/hooks"));
                std::fs::create_dir_all(&folder).unwrap();
                folder
            })
            .collect()
    }

    fn quiet() -> Deliver {
        Box::new(|_| {})
    }

    #[test]
    fn a_change_under_any_of_more_paths_than_one_stream_takes_is_delivered() {
        // A Mac with many projects has more places than one stream takes, and the watcher
        // must still start and see a change in the first and the last of them.
        let dir = temp("many");
        let folders = folders(&dir, STREAM_PATHS + 1);
        let paths: Vec<&Path> = folders.iter().map(|p| p.as_path()).collect();
        let (streams, rx) = start(&paths);
        assert_eq!(streams.len(), 2);
        for folder in [folders.first().unwrap(), folders.last().unwrap()] {
            assert!(
                seen_under(&rx, folder),
                "an event under {}",
                folder.display()
            );
        }
        drop(streams);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_oversized_stream_piece_is_refused_with_the_reason() {
        // A watcher that watched a part of its places would read as watching them all. One
        // stream does not take this many paths, so the whole start fails with its reason.
        let dir = temp("refused");
        let most = STREAM_PATHS + 1;
        let folders = folders(&dir, most + 1);
        let paths: Vec<&Path> = folders.iter().map(|p| p.as_path()).collect();
        let started = Stream::start_in_pieces(&paths, 0.1, &quiet, most);
        assert_eq!(
            started.err().as_deref(),
            Some("FSEvents could not start the stream")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_refuses_takes_fsevents_takes_and_a_path_it_refuses_starts_no_stream() {
        // The watcher leaves out with its reason every root `refuses` names, and hands over the
        // rest: what `refuses` takes must start, and a path it refuses must start nothing, or
        // the watcher would watch a part of its roots and read as watching them all.
        use std::os::unix::ffi::OsStrExt;
        let dir = temp("refused");
        let bad = dir.join(std::ffi::OsStr::from_bytes(b"bad\xff"));
        let fits = dir.join("f".repeat(LONGEST - dir.as_os_str().len() - 1));
        let long = dir.join("l".repeat(LONGEST - dir.as_os_str().len()));
        assert_eq!(
            (fits.as_os_str().len(), long.as_os_str().len()),
            (LONGEST, LONGEST + 1)
        );
        assert_eq!(
            [refuses(&fits), refuses(&long), refuses(&bad)],
            [None, Some(TOO_LONG), Some(NOT_UTF8)]
        );
        let good = dir.join("good");
        std::fs::create_dir_all(&good).unwrap();
        let (streams, rx) = start(&[&good, &fits]);
        assert_eq!(streams.len(), 1);
        assert!(seen_under(&rx, &good));
        for refused in [&bad, &long] {
            assert!(Stream::start_all(&[&good, refused], 0.1, &quiet).is_err());
        }
        drop(streams);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn named<'a>(paths: &[&'a str]) -> Vec<Option<&'a Path>> {
        paths.iter().map(|&p| Some(Path::new(p))).collect()
    }

    #[test]
    fn lost_or_coalesced_events_and_events_without_a_path_say_the_change_may_be_anywhere() {
        // FSEvents says where it lost events only roughly ("/" when dropped): what it names
        // cannot choose what is read again, or a change it lost would never be read.
        let flags = [0x01, 0x01 | 0x02, 0x01 | 0x04, 0x20, 0x40, 0x80];
        for flag in flags {
            assert_eq!(
                classify(&[0x1000, flag], &named(&["/w/a", "/w"])),
                Batch::Anywhere,
                "{flag:#x}"
            );
        }
        assert_eq!(
            classify(&[0x1000, 0x1000], &[Some(Path::new("/w/a")), None]),
            Batch::Anywhere
        );
        // Plain folder events name where the change is.
        let plain = [0x0, 0x100, 0x200, 0x800, 0x1000, 0x10000, 0x20000];
        for flag in plain {
            assert_eq!(
                classify(&[flag], &named(&["/w/a"])),
                Batch::Folders(vec![Path::new("/w/a")]),
                "{flag:#x}"
            );
        }
        assert_eq!(trim_slash(b"/a/b/"), b"/a/b");
        assert_eq!(trim_slash(b"/a/b///"), b"/a/b");
        assert_eq!(trim_slash(b"/"), b"/");
        assert_eq!(trim_slash(b""), b"");
    }

    #[test]
    fn a_batch_names_the_folder_of_the_file_written() {
        // Folder-level events name the folder a file was written in, trimmed of any trailing
        // slash.
        let dir = temp("named");
        let watched = dir.join("Library/LaunchAgents");
        std::fs::create_dir_all(&watched).unwrap();
        let (stream, rx) = start(&[dir.0.as_path()]);
        let file = watched.join("com.example.agent.plist");
        let start = std::time::Instant::now();
        let mut named = false;
        while start.elapsed() < DEADLINE && !named {
            std::fs::write(&file, "x").unwrap();
            if let Ok(Received::Folders(p)) = rx.recv_timeout(Duration::from_secs(1)) {
                named = p.contains(&watched);
            }
        }
        drop(stream);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            named,
            "never received folder event for {}",
            watched.display()
        );
    }
}
