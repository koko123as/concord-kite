//! sing-ebpf `native/force_intercept_policy.h`: force-intercept keys (`sb_force4_key` /
//! `sb_force6_key` are the LPM keys [`crate::abi::Ipv4LpmKey`] / [`crate::abi::Ipv6LpmKey`]) and
//! the port action values of every `*_bypass_port` map.

/// `SB_PORT_PASS`.
pub const PORT_PASS: u8 = 1;
/// `SB_PORT_INTERCEPT`.
pub const PORT_INTERCEPT: u8 = 2;
/// `SB_PORT_DROP_SELECTED`.
pub const PORT_DROP_SELECTED: u8 = 3;
/// `SB_PORT_AFTER_SELECTORS` (OR-ed onto INTERCEPT for `respect_policy`).
pub const PORT_AFTER_SELECTORS: u8 = 4;

/// `force_intercept_policy.h::SB_FORCE_MAPS` key type of `<name>_force4`.
pub type Force4Key = crate::abi::Ipv4LpmKey;
/// `force_intercept_policy.h::SB_FORCE_MAPS` key type of `<name>_force6`.
pub type Force6Key = crate::abi::Ipv6LpmKey;
