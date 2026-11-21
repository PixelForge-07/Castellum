slint::include_modules!();

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::vault::{self, KeyChoice, VaultError};

const MIN_PASSWORD_LEN: usize = 12;

pub fn run() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;

    // TEMPORARY: sample rows to check the layout and scrolling. Delete once real storage exists.
    let sample: Vec<PasswordEntry> = (1..=20)
        .map(|i| PasswordEntry {
            website: format!("example-site-{i}.com").into(),
            username: format!("user_{i}").into(),
            password: format!("not-a-real-password-{i}").into(),
        })
        .collect();

    window.set_passwords(slint::ModelRc::new(slint::VecModel::from(sample)));

    // Returning user: ask for the password. No vault yet: start at key setup (the default).
    if vault::vault_exists() {
        window.set_screen(Screen::Login);
    }

    // The key chosen on screen 1, held in memory until a password is set on screen 2.
    let pending: Arc<Mutex<Option<KeyChoice>>> = Arc::new(Mutex::new(None));

    // The vault key, available only after a successful login.
    let session: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>> = Arc::new(Mutex::new(None));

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

    // ---- Login: decrypt the vault with the password ----
    {
        let weak = window.as_weak();
        let session = session.clone();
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
            let session = session.clone();

            std::thread::spawn(move || {
                let outcome = match vault::unlock_vault(&vault::vault_path(), &password) {
                    Ok(key) => {
                        *session.lock().unwrap() = Some(key);
                        Ok(())
                    }
                    Err(e) => Err(e),
                };

                let _ = weak.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match outcome {
                        Ok(()) => w.set_screen(Screen::MainMenu),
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
        let session = session.clone();
        window.on_toggle_key_visibility(move || {
            let Some(w) = weak.upgrade() else { return };

            // Already showing? Hide it.
            if !w.get_access_key_text().is_empty() {
                w.set_access_key_text("".into());
                return;
            }

            // The vault key only exists in `session` after a successful login
            if let Some(key) = session.lock().unwrap().as_ref() {
                w.set_access_key_text(vault::format_key_wide(key).into());
            }
        });
    }

    window.run()
}