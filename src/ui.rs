slint::include_modules!();

use std::sync::{Arc, Mutex};

use slint::{ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::vault::{self, Entry, KeyChoice, VaultError};

const MIN_PASSWORD_LEN: usize = 12;

/// Everything the app remembers while it is running.
#[derive(Default)]
struct AppState {
    /// The vault key. Only exists after a successful login.
    key: Option<Zeroizing<[u8; 32]>>,
    /// All saved logins, kept sorted by website.
    entries: Vec<Entry>,
    /// For each row on screen, the index of its entry in `entries` (search can hide some).
    visible: Vec<usize>,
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

pub fn run() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;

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

    window.run()
}