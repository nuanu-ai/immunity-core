//! A property list read by CoreFoundation, which every Mac has and Apple maintains: the same
//! parser the preferences system reads a preferences file with, in its XML, binary and old
//! text forms. Nothing of the format is parsed here.
//!
//! What is taken is the value at a few top-level keys, each made canonical here by an exact
//! encoding of what CoreFoundation parsed, so that the same value reads the same whether the
//! file is binary, XML or text, and whatever else the file holds. A string is taken as its
//! UTF-16 code units, which is what a `CFString` holds: written as XML it would pass through
//! UTF-8, where an unpaired surrogate has no form and two different strings could come out
//! alike. Nothing is normalised: two strings whose code units differ are two values, whatever
//! they look like. An array and a dictionary are taken element by element, the dictionary's
//! entries in the order of their encoded keys. Any other value (a number, a date, data, a
//! boolean) is written alone as a binary property list by CoreFoundation, which keeps it whole:
//! XML keeps a date only to the second. This encoding is our own because it is not a format
//! anyone reads back; only a checksum of it leaves this file. Ownership of CoreFoundation
//! objects is as `codesign.rs` describes it; no error object is asked for, so none is owned.

use std::ffi::c_void;

use crate::codesign::{Owned, cf_string};

type CFTypeRef = *const c_void;
type CFIndex = isize;

#[repr(C)]
struct CFRange {
    location: CFIndex,
    length: CFIndex,
}

/// `kCFPropertyListImmutable`.
const IMMUTABLE: usize = 0;
/// `kCFPropertyListBinaryFormat_v1_0`.
const BINARY: CFIndex = 200;
/// `kCFNumberSInt64Type` and `kCFNumberFloat64Type`.
const SINT64: CFIndex = 4;
const FLOAT64: CFIndex = 6;
/// How deep into arrays and dictionaries a value is followed. A login hook is one string; a
/// value nested deeper is not read, and the reading says so, rather than run out of stack on a
/// file written to do that.
pub const DEPTH: usize = 32;
/// How many values one key's value may hold, itself and everything inside it, counted each
/// time it is met. A binary property list can refer to one array from many places, and
/// CoreFoundation shares it rather than copy it, so a file of a few hundred bytes can hold a
/// value that, walked as a tree, has more leaves than memory: this is what keeps the walk
/// bounded. A login hook is one string, one value; ten thousand is far beyond any real one and
/// is walked in milliseconds.
pub const NODES: usize = 10_000;
/// How many bytes the encoding of one key's value may come to. A hook is a path, under 1,024
/// bytes on macOS and so under about 2 KiB here; one MiB is far beyond it and bounds memory.
pub const BYTES: usize = 1 << 20;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFDictionaryGetCount(dict: CFTypeRef) -> CFIndex;
    fn CFDictionaryGetKeysAndValues(dict: CFTypeRef, keys: *mut CFTypeRef, values: *mut CFTypeRef);
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: CFTypeRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(array: CFTypeRef, index: CFIndex) -> CFTypeRef;
    fn CFStringGetTypeID() -> usize;
    fn CFStringGetLength(string: CFTypeRef) -> CFIndex;
    fn CFStringGetCharacters(string: CFTypeRef, range: CFRange, buffer: *mut u16);
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(boolean: CFTypeRef) -> u8;
    fn CFDataGetTypeID() -> usize;
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: CFIndex) -> CFTypeRef;
    fn CFDataGetLength(data: CFTypeRef) -> CFIndex;
    fn CFNumberGetTypeID() -> usize;
    fn CFNumberIsFloatType(number: CFTypeRef) -> u8;
    fn CFNumberGetValue(number: CFTypeRef, kind: CFIndex, value: *mut c_void) -> u8;
    fn CFNumberCreate(allocator: CFTypeRef, kind: CFIndex, value: *const c_void) -> CFTypeRef;
    fn CFNumberCompare(number: CFTypeRef, other: CFTypeRef, context: *mut c_void) -> CFIndex;
    fn CFPropertyListCreateWithData(
        allocator: CFTypeRef,
        data: CFTypeRef,
        options: usize,
        format: *mut CFIndex,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
    fn CFPropertyListCreateData(
        allocator: CFTypeRef,
        list: CFTypeRef,
        format: CFIndex,
        options: usize,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
}

/// Why a file was not taken as preferences, in the program's own words: what the parser said
/// is not kept, since the file may have been written to say anything.
pub const NOT_A_PLIST: &str = "not a property list macOS can read";
pub const NOT_A_DICTIONARY: &str = "a property list that is not a dictionary of preferences";
/// Why the value at one key was not read, its neighbours being read.
pub const TOO_DEEP: &str = "a value nested deeper than this build reads";
pub const NOT_ENCODED: &str = "a value CoreFoundation could not write back";
pub const NO_KEY: &str = "the key could not be looked up";
pub const NOT_A_BOOLEAN: &str = "a value that is not true or false";
pub const TOO_LARGE: &str = "its value is larger than this version reads";

/// Each key held, with its value encoded or why it was not read.
pub type Values<'k> = Vec<(&'k str, Result<Vec<u8>, &'static str>)>;

/// For each of `keys` the file holds at its top, in the order given, the value there in the
/// exact encoding above, or why that one value was not read. A key the dictionary does not
/// hold is left out: the file was read whole and it is not there. A file that is not a
/// property list, or whose top is not a dictionary, is an error with why.
pub fn values<'k>(bytes: &[u8], keys: &[&'k str]) -> Result<Values<'k>, &'static str> {
    let list = dictionary(bytes)?;
    let mut out = Vec::new();
    for key in keys {
        // A key that cannot be looked up was not read: never taken as one that is not there.
        let Some(name) = cf_string(key) else {
            out.push((*key, Err(NO_KEY)));
            continue;
        };
        // SAFETY: `list` is a live dictionary and `name` a live string. The value is lent: it
        // is used only while `list` lives and is never released.
        let value = unsafe { CFDictionaryGetValue(list.0, name.0) };
        if value.is_null() {
            continue;
        }
        let mut bytes = Vec::new();
        let mut budget = Budget {
            nodes: NODES,
            bytes: BYTES,
        };
        let encoded = encode(value, 0, &mut budget, &mut bytes).map(|()| bytes);
        out.push((*key, encoded));
    }
    Ok(out)
}

/// `values` of the keys that are the boolean `false`: one that is `true` is left out as one that
/// is not there, and one that is anything else was not read.
pub fn falses<'k>(bytes: &[u8], keys: &[&'k str]) -> Result<Values<'k>, &'static str> {
    let mut out = values(bytes, keys)?;
    out.retain_mut(|(key, value)| match boolean(bytes, key) {
        Ok(Some(Some(truth))) => !truth,
        _ => {
            *value = Err(NOT_A_BOOLEAN);
            true
        }
    });
    Ok(out)
}

/// The whole top-level dictionary of a property list in the exact canonical encoding, optionally
/// omitting one top-level key (`skip`) so the rest of the dictionary can be compared key by key
/// and value by value while that key is checked separately.
pub fn canonical(bytes: &[u8], skip: Option<&str>) -> Result<Vec<u8>, &'static str> {
    let list = dictionary(bytes)?;
    let omit = skip.map(|name| {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut out = Vec::new();
        encode_units(&units, &mut out);
        out
    });
    let mut budget = Budget {
        nodes: NODES,
        bytes: BYTES,
    };
    let mut out = Vec::new();
    encode_dict(list.0, 0, &mut budget, &mut out, omit.as_deref())?;
    Ok(out)
}

/// The file parsed by CoreFoundation, when its top is a dictionary.
fn dictionary(bytes: &[u8]) -> Result<Owned, &'static str> {
    let list = parsed(bytes)?;
    // SAFETY: plain functions of CoreFoundation on a live object.
    if unsafe { CFGetTypeID(list.0) != CFDictionaryGetTypeID() } {
        return Err(NOT_A_DICTIONARY);
    }
    Ok(list)
}

/// The bytes parsed by CoreFoundation, whatever is at their top.
fn parsed(bytes: &[u8]) -> Result<Owned, &'static str> {
    // SAFETY: the bytes are valid for their length; the call copies them. Owned: `Create`.
    let data = Owned::take(unsafe {
        CFDataCreate(std::ptr::null(), bytes.as_ptr(), bytes.len() as CFIndex)
    })
    .ok_or(NOT_A_PLIST)?;
    // SAFETY: `data` is live; neither the format nor an error is asked for, which the header
    // allows. Owned: `Create`.
    Owned::take(unsafe {
        CFPropertyListCreateWithData(
            std::ptr::null(),
            data.0,
            IMMUTABLE,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })
    .ok_or(NOT_A_PLIST)
}

/// A value at a top-level key as text, where it is text: a string, a number, or an array with
/// each element's string by its position.
#[derive(Debug, PartialEq)]
pub enum Text {
    One(String),
    /// A number: an integer as its decimal digits, a real number with six decimals, as `plutil`
    /// gives one and as the store of an earlier build holds an application's version.
    Number(String),
    /// `None` for an element that is not a string.
    List(Vec<Option<String>>),
    /// Anything else.
    Other,
    /// Text that cannot be told: past `BYTES`, an array past `NODES`, not valid UTF-16, an
    /// integer outside 64 bits, or a real number that is not finite.
    Untold,
}

/// `texts` of the property list at `path`, `None` when nothing is there. Anything there but a
/// regular file (a link, a folder, a pipe, a device) is the error without being opened. The file
/// is read by `open::read` as a file of the core's own: a regular file only, opened without
/// waiting and without following a link in its last part, at most `open::CAP` bytes. Why it
/// was not read, or not taken as a property list, is the error.
#[allow(clippy::type_complexity)]
pub fn texts_at<'k>(
    path: &std::path::Path,
    keys: &[&'k str],
) -> Result<Option<Vec<(&'k str, Text)>>, NotRead> {
    use crate::open::Refused;
    match crate::open::read(path, crate::open::Reach::Own, crate::open::CAP) {
        Err(Refused::Look(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(refused) => Err(NotRead::Refused(refused)),
        Ok(bytes) => texts(&bytes, keys).map(Some).map_err(NotRead::Texts),
    }
}

/// Why `texts_at` took nothing from a file: what `open::read` refused, with the system's error
/// number, or why its bytes are not texts. Its words are the error's text.
#[derive(Debug)]
pub enum NotRead {
    Refused(crate::open::Refused),
    Texts(&'static str),
}

impl std::fmt::Display for NotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            NotRead::Refused(crate::open::Refused::Kind("symbolic link")) => {
                f.write_str("a symbolic link, which is not followed")
            }
            NotRead::Refused(r) => write!(f, "{r}"),
            NotRead::Texts(why) => f.write_str(why),
        }
    }
}

/// For each of `keys` the file holds at its top, in the order given, the value there as text.
/// A key the dictionary does not hold is left out. A file that is not a property list, or whose
/// top is not a dictionary, is an error with why, as for `values`.
pub fn texts<'k>(bytes: &[u8], keys: &[&'k str]) -> Result<Vec<(&'k str, Text)>, &'static str> {
    let list = dictionary(bytes)?;
    let mut unbounded = usize::MAX;
    Ok(texts_of(list.0, keys, &mut unbounded))
}

/// Why a property list was not taken as records: its top is not an array of dictionaries.
pub const NOT_RECORDS: &str = "a property list that is not a list of records";

/// What a record costs of the budget of `records` before any of its text, for itself and for
/// each key asked: about what it takes in memory once read, its list and an entry a key. A
/// record is charged even when it is a few bytes of what was printed.
pub const RECORD_COST: usize = 64;

/// For a property list whose top is an array of dictionaries, as `dscl -plist -readall` prints
/// one, `texts` of each dictionary in the order of the array. Anything else at the top, or an
/// element that is not a dictionary, is an error with why. The whole answer has one `budget` of
/// bytes, every record taking `RECORD_COST` for itself and for each key and every string its UTF-16 bytes each time it is
/// met, since CoreFoundation shares a value a binary list refers to many times: past it, or with
/// a value that cannot be told within what is left, the answer is `TOO_LARGE`.
#[allow(clippy::type_complexity)]
pub fn records<'k>(
    bytes: &[u8],
    keys: &[&'k str],
    budget: usize,
) -> Result<Vec<Vec<(&'k str, Text)>>, &'static str> {
    let list = parsed(bytes)?;
    let mut left = budget;
    // SAFETY: plain functions of CoreFoundation on a live object; each index is below the
    // array's count, and each element is lent by the live array.
    unsafe {
        if CFGetTypeID(list.0) != CFArrayGetTypeID() {
            return Err(NOT_RECORDS);
        }
        let n = CFArrayGetCount(list.0).max(0);
        let mut out = Vec::new();
        for i in 0..n {
            let cost = RECORD_COST * (1 + keys.len());
            left = left.checked_sub(cost).ok_or(TOO_LARGE)?;
            let record = CFArrayGetValueAtIndex(list.0, i);
            if CFGetTypeID(record) != CFDictionaryGetTypeID() {
                return Err(NOT_RECORDS);
            }
            let texts = texts_of(record, keys, &mut left);
            if left == 0 && texts.iter().any(|(_, t)| *t == Text::Untold) {
                return Err(TOO_LARGE);
            }
            out.push(texts);
        }
        Ok(out)
    }
}

/// Why a property list was not taken as dictionaries inside one of its own (`inside`).
pub const NOT_INSIDE: &str = "a property list without the dictionary of dictionaries read in it";

/// One dictionary inside another, as `inside` gives it.
pub struct Inside<'k> {
    /// The key it is at.
    pub key: String,
    /// The values at its own keys, a string or a number as `texts` gives it, any other `Other`.
    pub own: Vec<(&'k str, Text)>,
    /// The same at the keys of the one dictionary read in it; none when it holds none there.
    pub inner: Vec<(&'k str, Text)>,
}

/// For a property list that holds at the top-level key `at` a dictionary of dictionaries: each of
/// them by its key, in the order of the keys, with what is at its `own` keys and at the `inner`
/// keys of the dictionary it holds at `within`. Nothing at `at`, and anything but a dictionary at
/// `at`, in it or at `within`, is an error with why. The whole answer has `BYTES`, each dictionary
/// taking `RECORD_COST` for itself and for each key and every string its UTF-16 bytes each time it
/// is met, as `records` counts them: past it is an error too.
pub fn inside<'k>(
    bytes: &[u8],
    at: &str,
    own: &[&'k str],
    within: &str,
    inner: &[&'k str],
) -> Result<Vec<Inside<'k>>, &'static str> {
    let list = dictionary(bytes)?;
    let at = cf_string(at).ok_or(NO_KEY)?;
    let within = cf_string(within).ok_or(NO_KEY)?;
    let mut left = BYTES;
    let mut out = Vec::new();
    // SAFETY: plain functions of CoreFoundation on live objects: every value is lent by the live
    // `list` and is asked for its entries only when it is a dictionary. Both buffers hold exactly
    // the dictionary's count, which the file's own size bounds: its keys are distinct.
    unsafe {
        let is_dict = |v: CFTypeRef| !v.is_null() && CFGetTypeID(v) == CFDictionaryGetTypeID();
        let held = CFDictionaryGetValue(list.0, at.0);
        if !is_dict(held) {
            return Err(NOT_INSIDE);
        }
        let n = CFDictionaryGetCount(held).max(0) as usize;
        let mut keys = vec![std::ptr::null(); n];
        let mut values = vec![std::ptr::null(); n];
        CFDictionaryGetKeysAndValues(held, keys.as_mut_ptr(), values.as_mut_ptr());
        for (key, value) in keys.into_iter().zip(values) {
            let cost = RECORD_COST * (1 + own.len() + inner.len());
            left = left.checked_sub(cost).ok_or(TOO_LARGE)?;
            let key = string(key, &mut left).flatten().ok_or(NOT_INSIDE)?;
            if !is_dict(value) {
                return Err(NOT_INSIDE);
            }
            let deeper = CFDictionaryGetValue(value, within.0);
            if !deeper.is_null() && !is_dict(deeper) {
                return Err(NOT_INSIDE);
            }
            let mut at_keys = |list, keys: &[&'k str]| {
                let one = |key: &&'k str| {
                    let held = CFDictionaryGetValue(list, cf_string(key)?.0);
                    let told = || scalar(held, &mut left).unwrap_or(Text::Other);
                    (!held.is_null()).then(told).map(|text| (*key, text))
                };
                keys.iter().filter_map(one).collect::<Vec<_>>()
            };
            let inner = match deeper.is_null() {
                true => Vec::new(),
                false => at_keys(deeper, inner),
            };
            let own = at_keys(value, own);
            if left == 0 {
                return Err(TOO_LARGE);
            }
            out.push(Inside { key, own, inner });
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

/// The value at the top-level `key` of a property list whose top is a dictionary, when it is a
/// boolean: `None` when the dictionary does not hold the key, `Some(None)` when its value is
/// anything but a boolean. A file that is not a property list, or whose top is not a dictionary,
/// is an error with why, as for `values`.
pub fn boolean(bytes: &[u8], key: &str) -> Result<Option<Option<bool>>, &'static str> {
    let list = dictionary(bytes)?;
    let name = cf_string(key).ok_or(NO_KEY)?;
    // SAFETY: as in `values`: the value is lent by the live dictionary, and is asked for its
    // truth only when it is a boolean.
    unsafe {
        let value = CFDictionaryGetValue(list.0, name.0);
        if value.is_null() {
            return Ok(None);
        }
        if CFGetTypeID(value) != CFBooleanGetTypeID() {
            return Ok(Some(None));
        }
        Ok(Some(Some(CFBooleanGetValue(value) != 0)))
    }
}

/// `texts` of a live dictionary, each key's value within `BYTES` and all of them within what is
/// left of `total`, which they take.
fn texts_of<'k>(list: CFTypeRef, keys: &[&'k str], total: &mut usize) -> Vec<(&'k str, Text)> {
    let mut out = Vec::new();
    for key in keys {
        let Some(name) = cf_string(key) else {
            out.push((*key, Text::Untold));
            continue;
        };
        // SAFETY: as in `values`: the value is lent by the live dictionary.
        let value = unsafe { CFDictionaryGetValue(list, name.0) };
        if value.is_null() {
            continue;
        }
        // One string shared by every element is counted each time.
        let mut budget = BYTES.min(*total);
        let before = budget;
        let text = match scalar(value, &mut budget) {
            Some(text) => text,
            None if unsafe { CFGetTypeID(value) == CFArrayGetTypeID() } => {
                // SAFETY: `value` is a live array; each index is below its count.
                let n = unsafe { CFArrayGetCount(value) }.clamp(0, NODES as CFIndex + 1);
                let item = |i| string(unsafe { CFArrayGetValueAtIndex(value, i) }, &mut budget);
                // Past `NODES`, or with an element that cannot be told, the array is not told.
                (0..n)
                    .map(item)
                    .map(|s| s.map_or(Some(None), |s| s.map(Some)))
                    .collect::<Option<Vec<_>>>()
                    .filter(|items| items.len() <= NODES)
                    .map_or(Text::Untold, Text::List)
            }
            None => Text::Other,
        };
        // A value cut short by what was left of the whole leaves nothing of it.
        *total = total.saturating_sub(before - budget);
        out.push((*key, text));
    }
    out
}

/// A live value that is a string or a number as text, `None` for any other.
fn scalar(value: CFTypeRef, budget: &mut usize) -> Option<Text> {
    match string(value, budget) {
        Some(text) => Some(text.map_or(Text::Untold, Text::One)),
        None => number(value).map(|text| text.map_or(Text::Untold, Text::Number)),
    }
}

/// A live value as a number's text (`Text::Number`): `None` when it is not a number, and
/// `Some(None)` when it is a real that is not finite or an integer outside 64 bits, as a
/// property list may hold one past `i64::MAX`: CoreFoundation gives it cut to 64 bits and says
/// it was exact, so the 64 bits are compared with it.
fn number(value: CFTypeRef) -> Option<Option<String>> {
    // SAFETY: plain functions of CoreFoundation on live objects; each value is written into, or
    // read from, a variable of the size its type names. A real number is given whole.
    unsafe {
        if CFGetTypeID(value) != CFNumberGetTypeID() {
            return None;
        }
        if CFNumberIsFloatType(value) != 0 {
            let mut real = 0f64;
            CFNumberGetValue(value, FLOAT64, (&raw mut real).cast());
            return Some(real.is_finite().then(|| format!("{real:.6}")));
        }
        let mut whole = 0i64;
        CFNumberGetValue(value, SINT64, (&raw mut whole).cast());
        // Owned: `Create`.
        let back = Owned::take(CFNumberCreate(
            std::ptr::null(),
            SINT64,
            (&raw const whole).cast(),
        ));
        let same = back.is_some_and(|b| CFNumberCompare(value, b.0, std::ptr::null_mut()) == 0);
        Some(same.then(|| whole.to_string()))
    }
}

/// A live value as a string: `None` when it is not one, and `Some(None)` when it cannot be
/// told, past what is left of `budget` bytes, which it takes, or not valid UTF-16.
fn string(value: CFTypeRef, budget: &mut usize) -> Option<Option<String>> {
    // SAFETY: plain functions of CoreFoundation on a live object.
    if unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
        return None;
    }
    let length = unsafe { CFStringGetLength(value) }.max(0) as usize;
    let Some(left) = budget.checked_sub(2 * length) else {
        *budget = 0;
        return Some(None);
    };
    *budget = left;
    Some(String::from_utf16(&units(value, length)).ok())
}

/// The UTF-16 code units of a live string of `length` units.
fn units(value: CFTypeRef, length: usize) -> Vec<u16> {
    let mut units = vec![0u16; length];
    // SAFETY: `value` is a live string; the buffer holds exactly its length in code units.
    unsafe {
        CFStringGetCharacters(
            value,
            CFRange {
                location: 0,
                length: length as CFIndex,
            },
            units.as_mut_ptr(),
        )
    };
    units
}

/// What is left of what one key's value may cost: `NODES` and `BYTES`.
struct Budget {
    nodes: usize,
    bytes: usize,
}

impl Budget {
    /// Takes `nodes` values and `bytes` bytes, or says the value is larger than this version
    /// reads.
    fn spend(&mut self, nodes: usize, bytes: usize) -> Result<(), &'static str> {
        if nodes > self.nodes || bytes > self.bytes {
            return Err(TOO_LARGE);
        }
        self.nodes -= nodes;
        self.bytes -= bytes;
        Ok(())
    }

    /// Whether `nodes` values and `bytes` bytes are still within it, asked before anything that
    /// size is made; what is made is taken when it is.
    fn fits(&self, nodes: usize, bytes: usize) -> Result<(), &'static str> {
        if nodes > self.nodes || bytes > self.bytes {
            return Err(TOO_LARGE);
        }
        Ok(())
    }
}

/// Appends `n` as eight bytes.
fn count(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u64).to_be_bytes());
}

/// Appends UTF-16 code units as a canonical string value.
fn encode_units(units: &[u16], out: &mut Vec<u8>) {
    out.push(b's');
    count(out, units.len());
    for unit in units {
        out.extend_from_slice(&unit.to_be_bytes());
    }
}

/// Encodes a live dictionary whose own node was already spent from `budget`, omitting an entry
/// whose encoded key equals `omit`.
fn encode_dict(
    value: CFTypeRef,
    depth: usize,
    budget: &mut Budget,
    out: &mut Vec<u8>,
    omit: Option<&[u8]>,
) -> Result<(), &'static str> {
    // SAFETY: `value` is a live dictionary; both buffers hold exactly its count.
    let n = unsafe { CFDictionaryGetCount(value) }.max(0) as usize;
    // Its entries must fit before their buffers are made.
    budget.fits(2 * n, 0)?;
    let mut keys = vec![std::ptr::null(); n];
    let mut values = vec![std::ptr::null(); n];
    unsafe { CFDictionaryGetKeysAndValues(value, keys.as_mut_ptr(), values.as_mut_ptr()) };
    let mut entries = Vec::with_capacity(n);
    for (k, v) in keys.into_iter().zip(values) {
        let mut key = Vec::new();
        encode(k, depth + 1, budget, &mut key)?;
        if omit == Some(key.as_slice()) {
            continue;
        }
        let mut held = Vec::new();
        encode(v, depth + 1, budget, &mut held)?;
        entries.push((key, held));
    }
    // Keys are distinct, so their encodings are: the order is the same for every reading.
    entries.sort();
    out.push(b'd');
    count(out, entries.len());
    for (key, held) in entries {
        out.extend_from_slice(&key);
        out.extend_from_slice(&held);
    }
    Ok(())
}

/// Appends a live property list value in the exact encoding: a tag, a count, then what it
/// holds. Lent values are used only while their container lives and are never released. Every
/// value met, and every byte, is taken from `budget`, and nothing is made before it is known
/// to fit: a value referred to from many places is counted each time, as it is walked.
fn encode(
    value: CFTypeRef,
    depth: usize,
    budget: &mut Budget,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    if depth > DEPTH {
        return Err(TOO_DEEP);
    }
    // The value itself: a tag and a count.
    budget.spend(1, 9)?;
    // SAFETY: plain functions of CoreFoundation on a live object.
    let id = unsafe { CFGetTypeID(value) };
    if id == unsafe { CFStringGetTypeID() } {
        // SAFETY: `value` is a live string.
        let length = unsafe { CFStringGetLength(value) }.max(0);
        budget.spend(0, 2 * length as usize)?;
        let units = units(value, length as usize);
        encode_units(&units, out);
    } else if id == unsafe { CFArrayGetTypeID() } {
        // SAFETY: `value` is a live array; each index is below its count.
        let n = unsafe { CFArrayGetCount(value) }.max(0);
        budget.fits(n as usize, 0)?;
        out.push(b'a');
        count(out, n as usize);
        for i in 0..n {
            let item = unsafe { CFArrayGetValueAtIndex(value, i) };
            encode(item, depth + 1, budget, out)?;
        }
    } else if id == unsafe { CFDictionaryGetTypeID() } {
        encode_dict(value, depth, budget, out, None)?;
    } else {
        // Data, the one other value that can be long, is measured before it is copied.
        if id == unsafe { CFDataGetTypeID() } {
            // SAFETY: `value` is live data.
            budget.fits(0, unsafe { CFDataGetLength(value) }.max(0) as usize)?;
        }
        let leaf = binary(value).ok_or(NOT_ENCODED)?;
        budget.spend(0, leaf.len())?;
        out.push(b'b');
        count(out, leaf.len());
        out.extend_from_slice(&leaf);
    }
    Ok(())
}

/// A value of a property list written alone as a binary property list.
fn binary(value: CFTypeRef) -> Option<Vec<u8>> {
    // SAFETY: `value` is a live property list object; no error is asked for. Owned: `Create`.
    let data = Owned::take(unsafe {
        CFPropertyListCreateData(std::ptr::null(), value, BINARY, 0, std::ptr::null_mut())
    })?;
    // SAFETY: `data` is a live data object, copied before it is released.
    Some(unsafe { crate::codesign::data_bytes(data.0) })
}

/// A property list's dictionary written again by CoreFoundation in the binary form, as
/// `plutil -convert binary1` writes one: for samples of that form made from XML.
#[cfg(test)]
pub fn binary_of(bytes: &[u8]) -> Vec<u8> {
    binary(dictionary(bytes).unwrap().0).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_told_as_its_text_in_xml_and_in_binary_and_other_values_are_not() {
        // An integer is its digits, a real number six decimals, as `plutil` printed them and as
        // a store holds a version they gave; a date, data, a boolean or a dictionary is no
        // text, and an integer past 64 bits or a real that is not finite is not told rather
        // than given clamped.
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>i</key><integer>42</integer>
<key>n</key><integer>-7</integer>
<key>r</key><real>1.5</real>
<key>w</key><real>3</real>
<key>t</key><real>0.1</real>
<key>s</key><real>1.25e-7</real>
<key>M</key><integer>9223372036854775807</integer>
<key>d</key><date>2026-01-02T03:04:05Z</date>
<key>b</key><true/>
<key>x</key><data>AAEC</data>
<key>m</key><dict/>
<key>u</key><integer>18446744073709551615</integer>
<key>q</key><real>nan</real>
<key>f</key><real>+infinity</real>
</dict></plist>"#;
        let keys = [
            "i", "n", "r", "w", "t", "s", "M", "d", "b", "x", "m", "u", "q", "f",
        ];
        let n = |s: &str| Text::Number(s.to_string());
        let want = [
            n("42"),
            n("-7"),
            n("1.500000"),
            n("3.000000"),
            n("0.100000"),
        ]
        .into_iter()
        .chain([n("0.000000"), n("9223372036854775807")])
        .chain([Text::Other, Text::Other, Text::Other, Text::Other])
        .chain([Text::Untold, Text::Untold, Text::Untold]);
        let want: Vec<_> = keys.into_iter().zip(want).collect();
        assert_eq!(texts(xml.as_bytes(), &keys).unwrap(), want);
        let binary = binary_of(xml.as_bytes());
        assert!(binary.starts_with(b"bplist00"));
        assert_eq!(texts(&binary, &keys).unwrap(), want);
    }

    const XML_HOOK: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>GuestEnabled</key>
	<false/>
	<key>LoginHook</key>
	<string>/Library/Scripts/example.sh</string>
</dict>
</plist>
"#;

    /// The same preferences in the old text form the parser also reads, with another value
    /// beside the hook.
    const TEXT_HOOK: &str = "{ GuestEnabled = 1; LoginHook = \"/Library/Scripts/example.sh\"; }";

    /// The same hook in the binary form macOS writes preferences in, beside another setting:
    /// an invented file converted by `plutil -convert binary1`.
    const BINARY_HOOK: &str = "62706c6973743030d2010203045c6c617374557365724e616d65594c6f67\
        696e486f6f6b57736f6d656f6e655f101b2f4c6962726172792f53637269\
        7074732f6578616d706c652e7368080d1a242c0000000000000101000000\
        00000000050000000000000000000000000000004a";

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn an_empty_data_value_gives_no_bytes_and_no_slice_of_a_null_pointer() {
        // SAFETY: no bytes are read for a length of zero. Owned: `Create`.
        let empty = Owned::take(unsafe { CFDataCreate(std::ptr::null(), std::ptr::null(), 0) });
        let empty = empty.unwrap();
        // SAFETY: a live data object.
        assert_eq!(unsafe { crate::codesign::data_bytes(empty.0) }, b"");
    }

    #[test]
    fn a_hook_reads_the_same_in_every_form_macos_reads_and_whatever_else_the_file_holds() {
        // A preferences file is binary or XML as macOS last wrote it, and other settings in it
        // change for their own reasons: only the hook itself may count.
        let keys = ["LoginHook", "LogoutHook"];
        let xml = values(XML_HOOK.as_bytes(), &keys).unwrap();
        let text = values(TEXT_HOOK.as_bytes(), &keys).unwrap();
        let binary = values(&unhex(BINARY_HOOK), &keys).unwrap();
        assert_eq!(xml.len(), 1);
        assert_eq!(xml[0].0, "LoginHook");
        assert!(xml[0].1.is_ok());
        assert_eq!(xml, text);
        assert_eq!(xml, binary);
        let other = XML_HOOK.replace("example.sh", "other.sh");
        assert_ne!(values(other.as_bytes(), &keys).unwrap(), xml);
    }

    #[test]
    fn a_file_that_is_not_preferences_is_said_and_never_read_as_holding_no_hook() {
        // A file that cannot be parsed would otherwise read as one with no hook in it: calm
        // about a file that was not read.
        assert_eq!(
            values(b"\x00\x01 not a plist", &["LoginHook"]),
            Err(NOT_A_PLIST)
        );
        assert_eq!(
            values(b"(\"LoginHook\", \"x\")", &["LoginHook"]),
            Err(NOT_A_DICTIONARY)
        );
    }

    /// A binary property list of one dictionary that holds `key`, in ASCII, at a string of the
    /// UTF-16 code units given: the form macOS writes a string that is not ASCII in.
    fn utf16(key: &str, units: &[u16]) -> Vec<u8> {
        assert!(key.len() < 15 && units.len() < 15);
        let mut out = b"bplist00".to_vec();
        let mut offsets = vec![out.len() as u8];
        out.extend_from_slice(&[0xD1, 1, 2]);
        offsets.push(out.len() as u8);
        out.push(0x50 | key.len() as u8);
        out.extend_from_slice(key.as_bytes());
        offsets.push(out.len() as u8);
        out.push(0x60 | units.len() as u8);
        for u in units {
            out.extend_from_slice(&u.to_be_bytes());
        }
        let table = out.len() as u64;
        out.extend_from_slice(&offsets);
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]);
        out.extend_from_slice(&3u64.to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes());
        out.extend_from_slice(&table.to_be_bytes());
        out
    }

    fn hook(bytes: &[u8]) -> Vec<u8> {
        let mut read = values(bytes, &["LoginHook"]).unwrap();
        assert_eq!(read.len(), 1, "{read:?}");
        read.remove(0).1.unwrap()
    }

    #[test]
    fn two_strings_whose_code_units_differ_never_hash_alike() {
        // A string goes through no conversion that could merge two: unpaired surrogates, the
        // replacement character, and the two Unicode forms of one letter all stay apart.
        let slash = u16::from(b'/');
        let strings: [&[u16]; 6] = [
            &[slash, 0xD800],
            &[slash, 0xDBFF],
            &[slash, 0xDC00],
            &[slash, 0xFFFD],
            &[slash, 0x00E9],
            &[slash, u16::from(b'e'), 0x0301],
        ];
        let read: Vec<Vec<u8>> = strings
            .iter()
            .map(|u| hook(&utf16("LoginHook", u)))
            .collect();
        for (i, a) in read.iter().enumerate() {
            for b in &read[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn one_string_hashes_one_way_whether_the_file_keeps_it_as_ascii_utf16_or_xml() {
        // macOS writes a string in ASCII when it can and in UTF-16 otherwise; XML holds UTF-8.
        let xml = |s: &str| XML_HOOK.replace("/Library/Scripts/example.sh", s);
        let ascii: Vec<u16> = "/x.sh".encode_utf16().collect();
        assert_eq!(
            hook(&utf16("LoginHook", &ascii)),
            hook(xml("/x.sh").as_bytes())
        );
        let accented: Vec<u16> = "/caf\u{e9}.sh".encode_utf16().collect();
        assert_eq!(
            hook(&utf16("LoginHook", &accented)),
            hook(xml("/caf\u{e9}.sh").as_bytes())
        );
    }

    #[test]
    fn different_values_in_a_hook_dictionary_are_not_reported_as_unchanged() {
        let xml = |value: &str| {
            XML_HOOK.replace(
                "<string>/Library/Scripts/example.sh</string>",
                &format!("<dict><key>data</key><data>{value}</data></dict>"),
            )
        };
        assert_ne!(hook(xml("AAEC").as_bytes()), hook(xml("AAED").as_bytes()));
    }

    #[test]
    fn a_value_that_cannot_be_read_is_named_and_the_keys_beside_it_are_still_read() {
        // One value nested too deep does not make the file unread: the hook beside it counts.
        let deep = format!(
            "{}<string>x</string>{}",
            "<array>".repeat(DEPTH + 2),
            "</array>".repeat(DEPTH + 2)
        );
        let file = XML_HOOK.replace(
            "<key>GuestEnabled</key>\n\t<false/>",
            &format!("<key>LogoutHook</key>{deep}"),
        );
        let read = values(file.as_bytes(), &["LoginHook", "LogoutHook"]).unwrap();
        assert_eq!(read.len(), 2, "{read:?}");
        assert_eq!(read[0].0, "LoginHook");
        assert!(read[0].1.is_ok());
        assert_eq!(read[1], ("LogoutHook", Err(TOO_DEEP)));
    }

    /// An invented binary property list whose `LoginHook` is a chain of `d` arrays, each
    /// holding `k` references to the next, k^d leaves in a few hundred bytes, and whose
    /// `LogoutHook` is a short path.
    fn shared(k: u8, d: u8) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = vec![
            vec![0xD2, 1, 2, 3, 4 + d],
            [&[0x59][..], b"LoginHook"].concat(),
            [&[0x5A][..], b"LogoutHook"].concat(),
        ];
        for level in 0..d {
            let mut array = vec![0xA0 | k];
            array.extend(std::iter::repeat_n(3 + level + 1, k as usize));
            objects.push(array);
        }
        objects.push(vec![0xA0]);
        objects.push([&[0x55][..], b"/x.sh"].concat());
        let mut out = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for o in &objects {
            offsets.push(out.len() as u16);
            out.extend_from_slice(o);
        }
        let table = out.len() as u64;
        for o in offsets {
            out.extend_from_slice(&o.to_be_bytes());
        }
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 2, 1]);
        out.extend_from_slice(&(objects.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes());
        out.extend_from_slice(&table.to_be_bytes());
        out
    }

    #[test]
    fn a_small_value_that_refers_to_one_array_many_times_is_named_too_large_and_its_neighbour_is_read()
     {
        // 8^12 leaves in under 200 bytes: walked as a tree it would never end. The walk stops
        // at its budget, says so for that key, and the key beside it is read. The budget is
        // counted in values, not in time: a walk without it does not end, and how many values
        // it allows is pinned by the 11,111 below.
        let file = shared(8, 12);
        assert!(file.len() < 256, "{}", file.len());
        let read = values(&file, &["LoginHook", "LogoutHook"]).unwrap();
        assert_eq!(read[0], ("LoginHook", Err(TOO_LARGE)));
        assert_eq!(read[1].0, "LogoutHook");
        assert!(read[1].1.is_ok());
        // 11,111 values exceed the node budget even though they fit in the byte budget.
        assert!(matches!(hook_of(&shared(10, 4)), Err(TOO_LARGE)));
        // These UTF-16 code units alone would take over one MiB.
        let long = format!("/{}", "x".repeat(600_000));
        let xml = XML_HOOK.replace("/Library/Scripts/example.sh", &long);
        assert!(matches!(hook_of(xml.as_bytes()), Err(TOO_LARGE)));
        // A real hook fits.
        assert!(hook_of(XML_HOOK.as_bytes()).is_ok());
    }

    fn hook_of(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        values(bytes, &["LoginHook"]).unwrap().remove(0).1
    }

    #[test]
    fn canonical_matches_across_reordering_and_binary_and_catches_any_key_value_or_type_change() {
        let base = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>org.example.job</string>
<key>RunAtLoad</key><true/>
<key>ThrottleInterval</key><integer>10</integer>
<key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
</dict></plist>"#;
        // Reordered keys, comments, whitespace and binary encoding match identically.
        let reordered = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- comment -->
<plist version="1.0"><dict>
<key>ThrottleInterval</key><integer>10</integer>
<key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
<key>Label</key><string>org.example.job</string>
<key>RunAtLoad</key><true/>
</dict></plist>"#;
        let expected = canonical(base.as_bytes(), None).unwrap();
        assert_eq!(canonical(reordered.as_bytes(), None).unwrap(), expected);
        assert_eq!(
            canonical(&binary_of(base.as_bytes()), None).unwrap(),
            expected
        );

        // Skipping ProgramArguments matches when only ProgramArguments differs, and still rejects
        // any change elsewhere (extra key, missing key, changed value, changed type).
        let other_args = base.replace("/usr/bin/true", "/usr/bin/false");
        assert_ne!(canonical(other_args.as_bytes(), None).unwrap(), expected);
        let skip_base = canonical(base.as_bytes(), Some("ProgramArguments")).unwrap();
        assert_eq!(
            canonical(other_args.as_bytes(), Some("ProgramArguments")).unwrap(),
            skip_base
        );

        for bad in [
            // Extra key.
            base.replace("</dict>", "<key>Extra</key><true/></dict>"),
            // Missing key.
            base.replace("<key>RunAtLoad</key><true/>", ""),
            // Changed value.
            base.replace("<integer>10</integer>", "<integer>11</integer>"),
            // Different types for equal-looking values: bool vs int, int vs real, int vs string.
            base.replace("<true/>", "<integer>1</integer>"),
            base.replace("<integer>10</integer>", "<real>10.0</real>"),
            base.replace("<integer>10</integer>", "<string>10</string>"),
        ] {
            assert_ne!(canonical(bad.as_bytes(), None).unwrap(), expected, "{bad}");
            assert_ne!(
                canonical(bad.as_bytes(), Some("ProgramArguments")).unwrap(),
                skip_base,
                "{bad}"
            );
        }

        // Unparsable bytes and non-dictionary root are rejected.
        assert_eq!(canonical(b"not a plist", None), Err(NOT_A_PLIST));
        assert_eq!(
            canonical(b"<plist version=\"1.0\"><array/></plist>", None),
            Err(NOT_A_DICTIONARY)
        );
    }

    #[test]
    fn dictionaries_inside_one_give_no_array_and_are_bounded_by_how_many_they_are() {
        let read = |n: usize| {
            let one = |i| {
                format!(
                    "<key>{i:04}</key><dict><key>in</key><dict><key>k</key><array/></dict></dict>"
                )
            };
            let all: String = (0..n).map(one).collect();
            let list = format!("<plist><dict><key>at</key><dict>{all}</dict></dict></plist>");
            inside(list.as_bytes(), "at", &["own"], "in", &["k"])
        };
        // Each costs itself and its two keys, and its own key's four characters.
        let most = BYTES / (RECORD_COST * 3 + 8);
        let all = read(most).unwrap();
        assert_eq!(all.len(), most);
        assert_eq!(all[1].key, "0001");
        assert_eq!(all[1].inner, [("k", Text::Other)]);
        assert!(all[1].own.is_empty());
        assert_eq!(read(most + 1).err(), Some(TOO_LARGE));
    }

    #[test]
    fn a_list_of_records_past_its_one_budget_is_too_large() {
        // Each record is charged for itself and its key, and its text as UTF-16, against one
        // budget for the whole answer.
        let record = "<dict><key>k</key><array><string>abc</string></array></dict>";
        let list = format!(
            "<plist version=\"1.0\"><array>{}</array></plist>",
            record.repeat(3)
        );
        let each = 2 * RECORD_COST + 6;
        let read = records(list.as_bytes(), &["k"], 3 * each).unwrap();
        assert_eq!(read.len(), 3);
        assert_eq!(read[2], [("k", Text::List(vec![Some("abc".into())]))]);
        assert_eq!(
            records(list.as_bytes(), &["k"], 3 * each - 1),
            Err(TOO_LARGE)
        );
        assert_eq!(records(list.as_bytes(), &["k"], 2 * each), Err(TOO_LARGE));
    }
}
