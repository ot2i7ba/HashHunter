//! Volume Shadow Copy (Windows) — a consistent, read-only snapshot of a live volume, so that
//! even locked/in-use files can be read forensically cleanly.
//!
//! Implemented via PowerShell/WMI (`Win32_ShadowCopy`) — no COM FFI; PowerShell is part of
//! Windows, so the single-EXE deployment is preserved. **Requires administrator rights** and NTFS.
//! Available on Windows only (the module is `#[cfg(windows)]`).

use anyhow::{bail, Result};
use std::process::Command;

/// A created shadow copy. Clean up with [`delete`].
pub struct Snapshot {
    /// VSS shadow ID (GUID string).
    pub id: String,
    /// Device path of the snapshot, e.g. `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7`.
    pub device_path: String,
}

fn powershell(script: &str) -> Result<std::process::Output> {
    Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| anyhow::anyhow!("failed to start PowerShell: {e}"))
}

/// Creates a shadow copy of the volume (e.g. `volume = "C:\\"`).
pub fn create(volume: &str) -> Result<Snapshot> {
    let volume = volume.replace('\'', "''"); // escape single quotes for the PowerShell literal
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         $r=(Get-WmiObject -List Win32_ShadowCopy).Create('{volume}','ClientAccessible'); \
         if($r.ReturnValue -ne 0){{ Write-Error ('ReturnValue='+$r.ReturnValue); exit 1 }}; \
         $sc=Get-CimInstance Win32_ShadowCopy | Where-Object {{ $_.ID -eq $r.ShadowID }}; \
         Write-Output $r.ShadowID; Write-Output $sc.DeviceObject"
    );
    let out = powershell(&script)?;
    if !out.status.success() {
        bail!(
            "VSS shadow copy failed (administrator rights required?): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines = stdout.lines().map(|l| l.trim()).filter(|l| !l.is_empty());
    let id = lines.next().unwrap_or_default().to_string();
    let device_path = lines.next().unwrap_or_default().to_string();
    if id.is_empty() || device_path.is_empty() {
        bail!("VSS: unexpected output during creation: {stdout}");
    }
    Ok(Snapshot { id, device_path })
}

/// Removes a shadow copy (cleanup after the scan).
pub fn delete(id: &str) -> Result<()> {
    let id = id.replace('\'', "''"); // escape single quotes for the PowerShell literal
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Get-CimInstance Win32_ShadowCopy | Where-Object {{ $_.ID -eq '{id}' }} | Remove-CimInstance"
    );
    let out = powershell(&script)?;
    if !out.status.success() {
        bail!(
            "failed to delete VSS shadow copy: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}
