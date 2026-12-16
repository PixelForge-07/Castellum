//! Finds external drives (USB sticks, external disks) that Castellum can use for transfers.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use sysinfo::Disks;

use crate::vault::TRANSFER_FILE_NAME;

#[derive(Clone)]
pub struct Drive {
    /// Name shown to the user (the drive's label where the system provides one).
    pub name: String,
    /// Where the drive is mounted.
    pub mount: PathBuf,
    /// Free space in bytes.
    pub free: u64,
    /// The drive can't be written to.
    pub read_only: bool,
    /// The drive already holds a Castellum transfer file.
    pub has_transfer: bool,
}

impl Drive {
    /// One line of detail for the list, e.g. "/media/me/USB  -  14.2 GB free".
    pub fn detail(&self) -> String {
        let mut text = format!("{}  -  {} free", self.mount.display(), human_size(self.free));
        if self.read_only {
            text.push_str("  -  read-only");
        }
        text
    }
}

/// Lists the drives that look external. If the system can't be queried, the list is empty.
pub fn find_external_drives() -> Vec<Drive> {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return Vec::new();
    };

    let mut found: Vec<Drive> = Vec::new();
    for disk in &disks {
        let mount = disk.mount_point().to_path_buf();

        // Only drives that really are external, and never the one that holds the computer's
        // own files (which includes Castellum's data folder)
        if !(disk.is_removable() || on_external_hardware(disk.name())) || holds_app_data(&mount) {
            continue;
        }
        // The same drive can be listed twice (bind mounts)
        if found.iter().any(|d| d.mount == mount) {
            continue;
        }

        let name = mount
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                let label = disk.name().to_string_lossy().into_owned();
                if label.is_empty() { mount.display().to_string() } else { label }
            });

        found.push(Drive {
            name,
            free: disk.available_space(),
            read_only: disk.is_read_only(),
            has_transfer: mount.join(TRANSFER_FILE_NAME).is_file(),
            mount,
        });
    }
    found
}

/// The drive that holds Castellum's own data folder is the computer's own disk.
fn holds_app_data(mount: &Path) -> bool {
    crate::vault::vault_path().starts_with(mount)
}

/// Linux: is this device a USB drive or removable media? This asks the kernel what the
/// hardware really is, instead of guessing from where the desktop mounted it (internal
/// partitions opened in the file manager are mounted in the same place as USB sticks).
/// If it can't tell, the answer is no, so an unknown drive is never offered.
#[cfg(target_os = "linux")]
fn on_external_hardware(device: &OsStr) -> bool {
    // Follow links such as /dev/mapper/... to the real device, e.g. /dev/dm-0
    let path = Path::new(device);
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let name = match resolved.file_name() {
        Some(n) => n.to_string_lossy().into_owned(),
        None => return false,
    };
    block_device_is_external(&name, 0)
}

#[cfg(target_os = "linux")]
fn block_device_is_external(name: &str, depth: u8) -> bool {
    let Ok(real) = fs::canonicalize(format!("/sys/class/block/{name}")) else {
        return false;
    };

    // Encrypted and LVM volumes sit on top of real devices; look at those
    if depth < 3 {
        if let Ok(entries) = fs::read_dir(real.join("slaves")) {
            let below: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            if !below.is_empty() {
                return below.iter().any(|n| block_device_is_external(n, depth + 1));
            }
        }
    }

    // A partition's folder sits inside its disk's folder
    let disk_dir = if real.join("partition").exists() {
        real.parent().map(Path::to_path_buf).unwrap_or_else(|| real.clone())
    } else {
        real.clone()
    };

    let removable = fs::read_to_string(disk_dir.join("removable"))
        .map(|text| text.trim() == "1")
        .unwrap_or(false);
    let on_usb = real.to_string_lossy().contains("/usb");
    removable || on_usb
}

/// Other systems: only drives the system itself flags as removable are offered.
#[cfg(not(target_os = "linux"))]
fn on_external_hardware(_device: &OsStr) -> bool {
    false
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}