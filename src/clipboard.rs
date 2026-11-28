use std::thread;
use std::time::Duration;

use arboard::Clipboard;

use crate::error::VaultError;

/// Copies `secret` to the system clipboard and schedules an automatic clear after
/// `clear_after_secs` seconds (if the clipboard still holds `secret`).
pub fn copy_with_auto_clear(secret: &str, clear_after_secs: u64) -> Result<(), VaultError> {
    let mut cb = Clipboard::new().map_err(|e| VaultError::Clipboard(e.to_string()))?;
    cb.set_text(secret.to_owned())
        .map_err(|e| VaultError::Clipboard(e.to_string()))?;

    if clear_after_secs > 0 {
        let expected = secret.to_owned();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(clear_after_secs));
            if let Ok(mut cb) = Clipboard::new() {
                if let Ok(current) = cb.get_text() {
                    if current == expected {
                        let _ = cb.set_text(String::new());
                    }
                }
            }
        });
    }
    Ok(())
}
