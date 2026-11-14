//!
//! # UI Engine
//!
//! Loads different UI elements when called.
//!
//!
slint::include_modules!();

use crate::vault;

pub fn run() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;
    let weak = window.as_weak();

    window.on_continue_clicked(move |use_custom, custom_key| {
        let Some(w) = weak.upgrade() else { return };

        let key = if use_custom {
            // Stay on this screen if the box is empty
            if custom_key.is_empty() {
                return;
            }
            custom_key.to_string()
        } else {
            vault::generate_key()
        };

        // Debug only. Delete WELL before final iteration
        println!("\n{}\n", key);
        println!("key length: {}", key.len());


        w.set_display_key(key.into());
        w.set_screen(Screen::KeyDisplay);
    });

    window.run()
}