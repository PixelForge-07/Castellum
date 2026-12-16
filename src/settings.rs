//! App preferences: theme, interface size and the clipboard timer.
//! Nothing secret in here, so it is stored as plain JSON next to the vault.

use std::{fs, io, path::PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// 0 = Skog, 1 = Sakura, 2 = Light, 3 = Midnight
    pub theme: i32,
    /// Interface size: 85, 100, 115 or 130 percent
    pub ui_scale_percent: i32,
    /// Seconds until a copied username or password is wiped from the clipboard. 0 = never.
    pub clipboard_clear_secs: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { theme: 0, ui_scale_percent: 100, clipboard_clear_secs: 30 }
    }
}

fn settings_path() -> PathBuf {
    crate::vault::vault_path().with_file_name("settings.json")
}

impl Settings {
    /// Reads the saved preferences. A missing or damaged file just gives the defaults.
    pub fn load() -> Settings {
        let Ok(bytes) = fs::read(settings_path()) else {
            return Settings::default();
        };
        let mut settings: Settings = serde_json::from_slice(&bytes).unwrap_or_default();
        settings.sanitize();
        settings
    }

    pub fn save(&self) -> io::Result<()> {
        let path = settings_path();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &path)
    }

    /// Puts anything unexpected (say, a hand-edited file) back to a known value.
    fn sanitize(&mut self) {
        if !(0..=3).contains(&self.theme) {
            self.theme = 0;
        }
        if ![85, 100, 115, 130].contains(&self.ui_scale_percent) {
            self.ui_scale_percent = 100;
        }
        if ![0, 15, 30, 60].contains(&self.clipboard_clear_secs) {
            self.clipboard_clear_secs = 30;
        }
    }
}
