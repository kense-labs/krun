use std::path::PathBuf;

use crate::Machine;
use anyhow::{Result, bail};

/// Non-Unix hosts never publish libkrun Unix Core sockets.
pub(crate) fn core_api_socket_paths(_: &Machine) -> Result<Option<(PathBuf, PathBuf)>> {
    Ok(None)
}

pub(crate) fn prepare(
    _: &mut Machine,
    _: Option<&str>,
    _: bool,
    _: Option<&str>,
    _: Option<&str>,
) -> Result<()> {
    bail!("libkrun/HVF requires macOS Apple Silicon")
}
pub(crate) fn start(_: &mut Machine) -> Result<()> {
    bail!("libkrun/HVF requires macOS Apple Silicon")
}
pub(crate) fn stop(_: &mut Machine) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn running(_: &Machine) -> Result<bool> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn delete(_: &mut Machine, _: bool) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn boot(_: &Machine, _: &str) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn exec(_: &Machine, _: bool, _: &[String]) -> Result<i32> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn connect_broker(_: &Machine) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn start_and_connect_broker(_: &mut Machine) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn create_start_and_connect_broker(
    _: &mut Machine,
    _: Option<&str>,
    _: Option<&str>,
    _: bool,
    _: bool,
) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
pub(crate) fn probe(_: bool, _: bool) -> Result<()> {
    bail!("libkrun native probe unavailable on this platform")
}
pub(crate) fn connect_guest_port(_: &Machine, _: u16) -> Result<()> {
    bail!("libkrun/HVF unavailable on this platform")
}
