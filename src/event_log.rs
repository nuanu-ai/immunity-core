//! The log of the event level as a reader takes it: the collector's files, the decoder of one
//! line, the typed events a line gives, and what is known of a program start's parent. What is
//! evaluated on them, counted and served is `events`, a layer above.

pub(crate) mod decode;
pub(crate) mod files;
pub(crate) mod parent;
pub(crate) mod types;

/// The events collected beside program starts: the file events, as `eslogger` names them, and last
/// a connection, which the collector's filter takes from a pipe of its own (`CONNECTION_AT`).
pub const FILE_KINDS: [&str; 7] = [
    "create",
    "rename",
    "deleteextattr",
    "gatekeeper_user_override",
    "btm_launch_item_add",
    "openssh_login",
    "connection",
];
/// A fork, as `eslogger` names it: collected for the memory of processes (`parents`), and no event
/// a rule is asked about.
pub const FORK: &str = "fork";
/// Where a connection stands in `FILE_KINDS`. No list of the collector's names it: whether
/// connections are collected is what the lines of the log say (`decode::Line::Attached`).
pub const CONNECTION_AT: usize = 6;
/// A set of `KEEPS`, one bit for each in their order.
pub type Keeps = u8;
pub const IDENTITY: Keeps = 1;
pub const SCRIPT: Keeps = 2;
pub const SIGNATURE: Keeps = 4;
/// The `schema_version`s this reader knows.
const SCHEMA_VERSIONS: [u64; 1] = [1];
