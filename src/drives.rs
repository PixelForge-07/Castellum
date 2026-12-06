//! Finds external drives (USB sticks, external disks) that Castellum can use for transfers.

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

        // Drives flagged removable, plus anything the desktop mounted in the usual place for
        // plugged-in drives (external hard disks often aren't flagged as removable)
        if !(disk.is_removable() || mounted_like_external(&mount)) {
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

/// Where each system normally mounts drives you plug in.
fn mounted_like_external(mount: &Path) -> bool {
    if cfg!(target_os = "linux") {
        mount.starts_with("/media") || mount.starts_with("/run/media")
    } else if cfg!(target_os = "macos") {
        mount.starts_with("/Volumes")
    } else {
        false
    }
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
