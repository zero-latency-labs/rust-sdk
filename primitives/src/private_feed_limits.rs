//! The command limits of one private feed connection. The server enforces them, and a client
//! that sends many commands at once paces itself by them.

/// How many commands a connection may send at once.
pub const COMMAND_BURST: u32 = 32;

/// How many commands a second a connection may send after the burst.
pub const COMMANDS_PER_SECOND: u32 = 16;

/// The most subscriptions a connection may hold.
pub const MAX_SUBSCRIPTIONS: usize = 64;
