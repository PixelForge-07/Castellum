slint::include_modules!();

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ModelRc, SharedString, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use crate::drives::{self, Drive};
use crate::settings::Settings;
use crate::vault::{self, Entry, KeyChoice, VaultError};

const MIN_PASSWORD_LEN: usize = 12;

/// How long the "copied" message stays on screen.
const TOAST_FOR: Duration = Duration::from_millis(2500);

/// Everything the app remembers while it is running.
#[derive(Default)]
struct AppState {
    /// The vault key. Only exists after a successful login.
    key: Option<Zeroizing<[u8; 32]>>,
    /// All saved logins, kept sorted by website.
    entries: Vec<Entry>,
    /// For each row on screen, the index of its entry in `entries` (search can hide some).
    visible: Vec<usize>,
    /// The drives currently listed in the transfer dialog, in the same order.
    drives: Vec<Drive>,
}

type Shared = Arc<Mutex<AppState>>;

/// Rebuilds the list on screen from `entries`, keeping only rows that match `query`.
fn refresh(w: &MainWindow, st: &mut AppState, query: &str) {
    let query = query.trim().to_lowercase();

    st.visible = st
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            query.is_empty()
                || e.website.to_lowercase().contains(&query)
                || e.username.to_lowercase().contains(&query)
        })
        .map(|(i, _)| i)
        .collect();

    // The screen only gets website and username. Passwords stay in Rust.
    let rows: Vec<PasswordEntry> = st
        .visible
        .iter()
        .map(|&i| PasswordEntry {
            website: st.entries[i].website.as_str().into(),
            username: st.entries[i].username.as_str().into(),
        })
        .collect();

    w.set_passwords(ModelRc::new(VecModel::from(rows)));
    w.set_total_count(st.entries.len() as i32);
}

/// A finished import: the combined list and a message for the user.
struct ImportDone {
    merged: Vec<Entry>,
    message: String,
}

/// A failed import. `needs_key` makes the dialog show the field for the other device's key.
struct ImportFail {
    message: String,
    needs_key: bool,
}

impl ImportFail {
    fn plain(message: impl Into<String>) -> Self {
        ImportFail { message: message.into(), needs_key: false }
    }
    fn key(message: impl Into<String>) -> Self {
        ImportFail { message: message.into(), needs_key: true }
    }
}

/// Writes the encrypted transfer file to a drive.
fn export_to(drive: &Drive, key: &[u8; 32], entries: &[Entry]) -> Result<(), String> {
    // The drive may have been unplugged since the list was made. Writing into a leftover
    // empty mount folder would put the file on the computer's own disk instead.
    let still_there = drives::find_external_drives().iter().any(|d| d.mount == drive.mount);
    if !still_there {
        return Err("That drive is no longer connected. Press Refresh.".to_string());
    }

    vault::export_transfer(&drive.mount.join(vault::TRANSFER_FILE_NAME), key, entries)
        .map_err(|e| e.to_string())
}

/// Imports the passwords from a drive's transfer file into this device's vault.
fn do_import(
    drive: &Drive,
    password: &str,
    key_text: &str,
    existing: &[Entry],
) -> Result<ImportDone, ImportFail> {
    // 1. This device's password proves the person is allowed to change this vault
    let key = vault::unlock_vault(&vault::vault_path(), password)
        .map_err(|e| ImportFail::plain(e.to_string()))?;

    // 2. Which key was the transfer file made with? Same as this device's, or the other one's.
    let path = drive.mount.join(vault::TRANSFER_FILE_NAME);
    let same_key = vault::transfer_is_for_key(&path, &key)
        .map_err(|e| ImportFail::plain(e.to_string()))?;

    let source_key = if same_key {
        key.clone()
    } else if key_text.trim().is_empty() {
        return Err(ImportFail::key(
            "This file was made with a different key. Enter that key below.",
        ));
    } else {
        let Some(typed) = vault::parse_key(key_text) else {
            return Err(ImportFail::key("The key must be 64 hexadecimal digits (0-9 and a-f)."));
        };
        let matches = vault::transfer_is_for_key(&path, &typed)
            .map_err(|e| ImportFail::plain(e.to_string()))?;
        if !matches {
            return Err(ImportFail::key("That key doesn't match this transfer file."));
        }
        typed
    };

    // 3. Decrypt with the file's key, then save everything under this device's own key
    let incoming = vault::import_transfer(&path, &source_key)
        .map_err(|e| ImportFail::plain(e.to_string()))?;
    let (merged, added) = vault::merge_entries(existing, &incoming);
    if added > 0 {
        vault::save_entries(&key, &merged).map_err(|e| ImportFail::plain(e.to_string()))?;
    }

    let skipped = incoming.len() - added;
    let plural = if added == 1 { "" } else { "s" };
    let message = if incoming.is_empty() {
        "The transfer file had no passwords in it.".to_string()
    } else if added == 0 {
        "Nothing new to import. Every password in that file is already here.".to_string()
    } else if skipped == 0 {
        format!("Imported {added} password{plural}.")
    } else {
        format!("Imported {added} new password{plural}. {skipped} were already here.")
    };

    Ok(ImportDone { merged, message })
}

/// Puts `text` on the system clipboard. Returns false if nothing worked.
///
/// First it uses Slint's own clipboard (Windows, macOS, X11, Wayland) and reads it back to
/// make sure the text really arrived. If that fails, on Linux it tries a command-line tool.
fn put_on_clipboard(w: &MainWindow, text: &str) -> bool {
    w.invoke_copy_to_clipboard(text.into());
    let back = w.invoke_read_clipboard();
    w.invoke_reset_clipboard_bridge();
    // Text read through a single-line field has its newlines turned into spaces
    if back.as_str() == text.replace('\n', " ") {
        return true;
    }

    copy_with_helper_tool(text)
}

/// Linux fallback: wl-copy (Wayland), xclip or xsel (X11). The text goes in through the
/// tool's standard input, never on the command line, so it can't show up in `ps`.
/// Why a tool failed is printed to the console (never the text itself).
#[cfg(target_os = "linux")]
fn copy_with_helper_tool(text: &str) -> bool {
    use std::io::Write;
    use std::process::{Command, Stdio};

    const TOOLS: [(&str, &[&str]); 3] = [
        ("wl-copy", &["--type", "text/plain"]),
        ("xclip", &["-selection", "clipboard", "-in", "-target", "UTF8_STRING"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| "(not set)".to_string());
    eprintln!(
        "clipboard helper: WAYLAND_DISPLAY={} DISPLAY={} XDG_RUNTIME_DIR={}",
        env("WAYLAND_DISPLAY"),
        env("DISPLAY"),
        env("XDG_RUNTIME_DIR")
    );

    // On a Wayland session try wl-copy first, otherwise try it last
    let order: [usize; 3] =
        if std::env::var_os("WAYLAND_DISPLAY").is_some() { [0, 1, 2] } else { [1, 2, 0] };

    for i in order {
        let (name, args) = TOOLS[i];

        // Try the plain name first, then the usual install folders in case PATH is stripped
        let candidates =
            [name.to_string(), format!("/usr/bin/{name}"), format!("/usr/local/bin/{name}")];
        let mut spawned = None;
        for program in &candidates {
            match Command::new(program)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null()) // these tools keep running in the background to serve the
                .stderr(Stdio::inherit()) // clipboard, so never wait on their output pipes
                .spawn()
            {
                Ok(child) => {
                    spawned = Some(child);
                    break;
                }
                Err(e) => eprintln!("clipboard helper: could not start {program}: {e}"),
            }
        }
        let Some(mut child) = spawned else { continue };

        // The pipe closes when `stdin` goes out of scope, which tells the tool to go ahead
        let wrote = match child.stdin.take() {
            Some(mut stdin) => match stdin.write_all(text.as_bytes()) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("clipboard helper: {name}: could not send the text: {e}");
                    false
                }
            },
            None => false,
        };

        match child.wait() {
            Ok(status) if status.success() && wrote => return true,
            Ok(status) => eprintln!("clipboard helper: {name} finished with {status}"),
            Err(e) => eprintln!("clipboard helper: {name}: wait failed: {e}"),
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn copy_with_helper_tool(_text: &str) -> bool {
    false
}

/// Overwrites the clipboard with a placeholder if it still holds what we last copied.
/// If the clipboard can't be read back (some desktops only allow that while the window
/// is focused), it is wiped anyway: better safe than sorry.
fn wipe_if_ours(w: &MainWindow, copied: &RefCell<Option<Zeroizing<String>>>) {
    let Some(mine) = copied.borrow_mut().take() else { return };

    // Text read through a single-line field has its newlines turned into spaces
    let current = w.invoke_read_clipboard();
    w.invoke_reset_clipboard_bridge();

    if current.is_empty() || current.as_str() == mine.replace('\n', " ") {
        put_on_clipboard(w, "(cleared)");
    }
}

pub fn run() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;

    // Saved preferences: theme, interface size and the clipboard timer
    let settings = Rc::new(RefCell::new(Settings::load()));
    {
        let s = settings.borrow();
        window.invoke_apply_theme(s.theme);
        window.set_ui_scale_percent(s.ui_scale_percent);
        window.set_clipboard_secs(s.clipboard_clear_secs as i32);
    }
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    window.set_data_folder(
        vault::vault_path()
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .into(),
    );
    // How long copied text stays on the clipboard (0 = never wipe). Shared with the copy buttons.
    let clipboard_secs = Rc::new(Cell::new(settings.borrow().clipboard_clear_secs));

    // Returning user: ask for the password. No vault yet: start at key setup (the default).
    if vault::vault_exists() {
        window.set_screen(Screen::Login);
    }

    // The key chosen on screen 1, held in memory until a password is set on screen 2.
    let pending: Arc<Mutex<Option<KeyChoice>>> = Arc::new(Mutex::new(None));

    let state: Shared = Arc::new(Mutex::new(AppState::default()));

    // ---- Key setup -> Create password ----
    {
        let weak = window.as_weak();
        let pending = pending.clone();
        window.on_continue_clicked(move |use_custom, custom_key| {
            let Some(w) = weak.upgrade() else { return };

            let (choice, shown) = if use_custom {
                if custom_key.is_empty() {
                    return;
                }
                // A custom key isn't echoed back, since the user already knows it
                (KeyChoice::Custom(Zeroizing::new(custom_key.to_string())), String::new())
            } else {
                let key = vault::generate_key();
                let shown = vault::format_key(&key);
                (KeyChoice::Random(key), shown)
            };

            *pending.lock().unwrap() = Some(choice);
            w.set_display_key(shown.into());
            w.set_error_text("".into());
            w.set_screen(Screen::CreatePassword);
        });
    }

    // ---- Create password: save the vault, then go to login ----
    {
        let weak = window.as_weak();
        let pending = pending.clone();
        window.on_create_clicked(move |password, confirm| {
            let Some(w) = weak.upgrade() else { return };

            if password.chars().count() < MIN_PASSWORD_LEN {
                w.set_error_text(format!("Use at least {MIN_PASSWORD_LEN} characters.").into());
                return;
            }
            if password != confirm {
                w.set_error_text("The passwords don't match.".into());
                return;
            }

            w.set_error_text("".into());
            w.set_busy(true);

            let password = Zeroizing::new(password.to_string());
            let weak = weak.clone();
            let pending = pending.clone();

            // Argon2 takes about a second, so keep it off the UI thread
            std::thread::spawn(move || {
                let result = match pending.lock().unwrap().as_ref() {
                    Some(choice) => vault::create_vault(&vault::vault_path(), choice, &password),
                    None => Err(VaultError::NothingToSave),
                };
                if result.is_ok() {
                    *pending.lock().unwrap() = None; // wipe the key from memory
                }

                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match result {
                        Ok(()) => {
                            w.set_display_key("".into());
                            w.set_screen(Screen::Login);
                        }
                        Err(e) => w.set_error_text(e.to_string().into()),
                    }
                });
            });
        });
    }

    // ---- Login: decrypt the vault key, then load the saved passwords ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_login_clicked(move |password| {
            let Some(w) = weak.upgrade() else { return };

            if password.is_empty() {
                w.set_error_text("Enter your password.".into());
                return;
            }

            w.set_error_text("".into());
            w.set_busy(true);

            let password = Zeroizing::new(password.to_string());
            let weak = weak.clone();
            let state = state.clone();

            std::thread::spawn(move || {
                let outcome = (|| -> Result<(Zeroizing<[u8; 32]>, Vec<Entry>), VaultError> {
                    let key = vault::unlock_vault(&vault::vault_path(), &password)?;
                    let entries = vault::load_entries(&key)?;
                    Ok((key, entries))
                })();

                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match outcome {
                        Ok((key, entries)) => {
                            let mut guard = state.lock().unwrap();
                            let st = &mut *guard;
                            st.key = Some(key);
                            st.entries = entries;
                            refresh(&w, st, "");
                            w.set_search_text("".into());
                            w.set_screen(Screen::MainMenu);
                        }
                        Err(e) => w.set_error_text(e.to_string().into()),
                    }
                });
            });
        });
    }

    // ---- Back to key setup: forget the pending key ----
    {
        let weak = window.as_weak();
        let pending = pending.clone();
        window.on_back_clicked(move || {
            *pending.lock().unwrap() = None;
            if let Some(w) = weak.upgrade() {
                w.set_display_key("".into());
                w.set_error_text("".into());
                w.set_screen(Screen::KeySetup);
            }
        });
    }

    // ---- Access key page: show or hide the key ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_toggle_key_visibility(move || {
            let Some(w) = weak.upgrade() else { return };

            // Already showing? Hide it.
            if !w.get_access_key_text().is_empty() {
                w.set_access_key_text("".into());
                return;
            }

            if let Some(key) = state.lock().unwrap().key.as_ref() {
                w.set_access_key_text(vault::format_key_wide(key).into());
            }
        });
    }

    // ---- Search: filter the list as you type ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_search_changed(move |text| {
            let Some(w) = weak.upgrade() else { return };
            let mut guard = state.lock().unwrap();
            refresh(&w, &mut guard, &text);
        });
    }

    // ---- Add password: encrypt and save, then show it in the list ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_save_password_clicked(move |website, username, password| -> bool {
            let Some(w) = weak.upgrade() else { return false };
            let mut guard = state.lock().unwrap();
            let st = &mut *guard;
            let Some(key) = st.key.as_ref() else { return false };

            // Work on a copy, so a failed save leaves everything as it was
            let mut updated = st.entries.clone();
            updated.push(Entry {
                website: website.trim().to_string(),
                username: username.trim().to_string(),
                password: password.to_string(),
            });
            updated.sort_by_key(|e| e.website.to_lowercase());

            if vault::save_entries(key, &updated).is_err() {
                return false;
            }
            st.entries = updated;
            refresh(&w, st, &w.get_search_text());
            true
        });
    }

    // ---- Delete password: remove, save, refresh ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_delete_password_clicked(move |row| -> bool {
            let Some(w) = weak.upgrade() else { return false };
            let mut guard = state.lock().unwrap();
            let st = &mut *guard;

            // `row` is a position in the (possibly filtered) list on screen
            let Some(&idx) = st.visible.get(row as usize) else { return false };
            let Some(key) = st.key.as_ref() else { return false };

            let mut updated = st.entries.clone();
            updated.remove(idx);

            if vault::save_entries(key, &updated).is_err() {
                return false;
            }
            st.entries = updated;
            refresh(&w, st, &w.get_search_text());
            true
        });
    }

    // ---- Reveal: the screen asks for one row's password only while it is showing ----
    {
        let state = state.clone();
        window.on_fetch_secret(move |row| -> SharedString {
            // try_lock: this runs while the screen redraws, so never wait on the lock
            let Ok(st) = state.try_lock() else { return SharedString::default() };
            st.visible
                .get(row as usize)
                .and_then(|&i| st.entries.get(i))
                .map(|e| SharedString::from(e.password.as_str()))
                .unwrap_or_default()
        });
    }

    // ---- Transfer dialog: list the drives that can be used ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_scan_drives(move |for_import| {
            let Some(w) = weak.upgrade() else { return };

            // Exporting needs a drive that can be written to; importing needs one with a transfer file
            let usable: Vec<Drive> = drives::find_external_drives()
                .into_iter()
                .filter(|d| if for_import { d.has_transfer } else { !d.read_only })
                .collect();

            let rows: Vec<DriveInfo> = usable
                .iter()
                .map(|d| DriveInfo { name: d.name.as_str().into(), detail: d.detail().into() })
                .collect();

            state.lock().unwrap().drives = usable;
            w.set_drives(ModelRc::new(VecModel::from(rows)));
            w.set_transfer_error("".into());
            w.set_transfer_success("".into());
            w.set_import_needs_key(false);
        });
    }

    // ---- Export: write an encrypted copy of the passwords to the chosen drive ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_export_to_drive(move |index| {
            let Some(w) = weak.upgrade() else { return };

            let (drive, key, entries) = {
                let st = state.lock().unwrap();
                let Some(drive) = st.drives.get(index as usize) else { return };
                let Some(key) = st.key.as_ref() else { return };
                (drive.clone(), key.clone(), st.entries.clone())
            };

            w.set_transfer_error("".into());
            w.set_transfer_busy(true);

            let weak = weak.clone();
            // Writing to a slow USB stick can take a moment, so keep it off the UI thread
            std::thread::spawn(move || {
                let result = export_to(&drive, &key, &entries);
                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_transfer_busy(false);
                    match result {
                        Ok(()) => w.set_transfer_success(
                            format!("Saved to {}. Eject the drive safely before unplugging it.", drive.name)
                                .into(),
                        ),
                        Err(message) => w.set_transfer_error(message.into()),
                    }
                });
            });
        });
    }

    // ---- Import: read the chosen drive's transfer file into this vault ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_import_from_drive(move |index, password, key_text| {
            let Some(w) = weak.upgrade() else { return };

            if password.is_empty() {
                w.set_transfer_error("Enter this device's password.".into());
                return;
            }

            let (drive, existing) = {
                let st = state.lock().unwrap();
                let Some(drive) = st.drives.get(index as usize) else { return };
                (drive.clone(), st.entries.clone())
            };

            w.set_transfer_error("".into());
            w.set_transfer_busy(true);

            let password = Zeroizing::new(password.to_string());
            let key_text = Zeroizing::new(key_text.to_string());
            let weak = weak.clone();
            let state = state.clone();

            // Argon2 takes about a second, so keep it off the UI thread
            std::thread::spawn(move || {
                let outcome = do_import(&drive, &password, &key_text, &existing);
                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_transfer_busy(false);
                    match outcome {
                        Ok(done) => {
                            let mut guard = state.lock().unwrap();
                            let st = &mut *guard;
                            st.entries = done.merged;
                            refresh(&w, st, &w.get_search_text());
                            w.set_import_needs_key(false);
                            w.set_transfer_success(done.message.into());
                        }
                        Err(fail) => {
                            let show_key = fail.needs_key || w.get_import_needs_key();
                            w.set_import_needs_key(show_key);
                            w.set_transfer_error(fail.message.into());
                        }
                    }
                });
            });
        });
    }

    // ---- Copy buttons: copy one field, clear it after a while ----
    // The clipboard is reached through Slint's own text-field code (the "clipboard bridge"
    // in main.slint), which already works on Windows, macOS, X11 and Wayland.
    let copied: Rc<RefCell<Option<Zeroizing<String>>>> = Rc::new(RefCell::new(None));
    {
        let clear_timer = Rc::new(Timer::default());
        let toast_timer = Rc::new(Timer::default());

        let do_copy = {
            let weak = window.as_weak();
            let state = state.clone();
            let copied = copied.clone();
            let clipboard_secs = clipboard_secs.clone();
            move |row: i32, password: bool| {
                let Some(w) = weak.upgrade() else { return };

                // Look the text up, then release the lock before touching the clipboard
                let text = {
                    let st = state.lock().unwrap();
                    st.visible
                        .get(row as usize)
                        .and_then(|&i| st.entries.get(i))
                        .map(|e| Zeroizing::new(if password { e.password.clone() } else { e.username.clone() }))
                };
                let Some(text) = text else { return };
                let what = if password { "Password" } else { "Username" };

                let message = if text.is_empty() {
                    format!("{what} is empty, nothing to copy")
                } else if put_on_clipboard(&w, &text) {
                    *copied.borrow_mut() = Some(text);

                    let secs = clipboard_secs.get();
                    if secs > 0 {
                        // Starting the timer again replaces any earlier countdown
                        let weak = weak.clone();
                        let copied = copied.clone();
                        clear_timer.start(
                            TimerMode::SingleShot,
                            Duration::from_secs(secs as u64),
                            move || {
                                if let Some(w) = weak.upgrade() {
                                    wipe_if_ours(&w, &copied);
                                }
                            },
                        );
                        format!("{what} copied. Clears in {secs} s")
                    } else {
                        clear_timer.stop();
                        format!("{what} copied")
                    }
                } else if cfg!(target_os = "linux") {
                    "Copy failed. Install wl-clipboard or xclip".to_string()
                } else {
                    "Couldn't reach the clipboard".to_string()
                };

                w.set_toast_text(message.into());
                let weak = weak.clone();
                toast_timer.start(TimerMode::SingleShot, TOAST_FOR, move || {
                    if let Some(w) = weak.upgrade() {
                        w.set_toast_text("".into());
                    }
                });
            }
        };
        let do_copy = Rc::new(do_copy);

        let for_username = do_copy.clone();
        window.on_copy_username_clicked(move |row| for_username(row, false));
        let for_password = do_copy.clone();
        window.on_copy_password_clicked(move |row| for_password(row, true));
    }

    // ---- Settings: remember the choices ----
    {
        let settings = settings.clone();
        window.on_theme_changed(move |index| {
            let mut s = settings.borrow_mut();
            s.theme = index;
            let _ = s.save();
        });
    }
    {
        let settings = settings.clone();
        window.on_scale_changed(move |percent| {
            let mut s = settings.borrow_mut();
            s.ui_scale_percent = percent;
            let _ = s.save();
        });
    }
    {
        let settings = settings.clone();
        let clipboard_secs = clipboard_secs.clone();
        window.on_clipboard_secs_changed(move |secs| {
            let secs = secs.max(0) as u32;
            clipboard_secs.set(secs);
            let mut s = settings.borrow_mut();
            s.clipboard_clear_secs = secs;
            let _ = s.save();
        });
    }

    // ---- Lock now: forget the key and every password, then show the login screen ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        let copied = copied.clone();
        window.on_lock_now(move || {
            let Some(w) = weak.upgrade() else { return };

            wipe_if_ours(&w, &copied);
            {
                let mut guard = state.lock().unwrap();
                guard.key = None;
                guard.entries.clear();
                guard.visible.clear();
                guard.drives.clear();
            }

            w.set_passwords(ModelRc::new(VecModel::from(Vec::<PasswordEntry>::new())));
            w.set_total_count(0);
            w.set_search_text("".into());
            w.set_access_key_text("".into());
            w.set_error_text("".into());
            w.set_toast_text("".into());
            w.set_security_error("".into());
            w.set_security_success("".into());
            w.set_screen(Screen::Login);
        });
    }

    // ---- Change password: the vault key stays the same, only its lock changes ----
    {
        let weak = window.as_weak();
        window.on_change_password_submitted(move |current, new_password, confirm| {
            let Some(w) = weak.upgrade() else { return };

            if current.is_empty() {
                w.set_security_error("Enter your current password.".into());
                return;
            }
            if new_password.chars().count() < MIN_PASSWORD_LEN {
                w.set_security_error(
                    format!("The new password needs at least {MIN_PASSWORD_LEN} characters.").into(),
                );
                return;
            }
            if new_password != confirm {
                w.set_security_error("The new passwords don't match.".into());
                return;
            }

            w.set_security_error("".into());
            w.set_security_busy(true);

            let current = Zeroizing::new(current.to_string());
            let new_password = Zeroizing::new(new_password.to_string());
            let weak = weak.clone();

            // Argon2 runs twice and takes a couple of seconds, so keep it off the UI thread
            std::thread::spawn(move || {
                let result = vault::change_password(&vault::vault_path(), &current, &new_password);
                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_security_busy(false);
                    match result {
                        Ok(()) => w.set_security_success(
                            "Password changed. Use the new one the next time you open Castellum."
                                .into(),
                        ),
                        Err(e) => w.set_security_error(e.to_string().into()),
                    }
                });
            });
        });
    }

    // ---- Change access key: re-encrypt every password under a new key ----
    {
        let weak = window.as_weak();
        let state = state.clone();
        window.on_change_key_submitted(move |use_custom, custom_key, password| {
            let Some(w) = weak.upgrade() else { return };

            if password.is_empty() {
                w.set_security_error("Enter your current password.".into());
                return;
            }
            let choice = if use_custom {
                if custom_key.chars().count() < MIN_PASSWORD_LEN {
                    w.set_security_error(
                        format!("A custom key needs at least {MIN_PASSWORD_LEN} characters.").into(),
                    );
                    return;
                }
                KeyChoice::Custom(Zeroizing::new(custom_key.to_string()))
            } else {
                KeyChoice::Random(vault::generate_key())
            };

            let entries = state.lock().unwrap().entries.clone();
            w.set_security_error("".into());
            w.set_security_busy(true);

            let password = Zeroizing::new(password.to_string());
            let weak = weak.clone();
            let state = state.clone();

            std::thread::spawn(move || {
                let result = vault::change_access_key(
                    &vault::vault_path(),
                    &vault::data_path(),
                    &password,
                    &choice,
                    &entries,
                );
                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_security_busy(false);
                    match result {
                        Ok(new_key) => {
                            state.lock().unwrap().key = Some(new_key);
                            w.set_access_key_text("".into());
                            w.set_security_success(
                                "Your access key was changed and everything was re-encrypted. \
                                 Find the new key on the Access Key page and keep a copy somewhere safe."
                                    .into(),
                            );
                        }
                        Err(e) => w.set_security_error(e.to_string().into()),
                    }
                });
            });
        });
    }

    // Closing the app: don't leave a copied password on the clipboard
    {
        let weak = window.as_weak();
        let copied = copied.clone();
        window.window().on_close_requested(move || {
            if let Some(w) = weak.upgrade() {
                wipe_if_ours(&w, &copied);
            }
            slint::CloseRequestResponse::HideWindow
        });
    }

    window.run()
}