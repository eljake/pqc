//! `pqc-gui`: a graphical interface for pqc (prototype).

// A Windows release build is a window program, not a console one: without this
// a black console window opens behind it.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod help;
mod job;
mod keys;
mod secret;
mod settings;

/// The name the desktop knows the program by. On Linux it must be the name of
/// the `.desktop` file, so that the window gets the program's icon.
const APP_ID: &str = "io.github.eljake.pqc";

/// The window icon. One that cannot be read is not worth stopping for.
fn window_icon() -> Option<std::sync::Arc<eframe::egui::IconData>> {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png"))
        .ok()
        .map(std::sync::Arc::new)
}

fn main() -> eframe::Result {
    // No core dumps, no ptrace by other processes (see THREAT_MODEL.md).
    pqc::mem::harden();
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_app_id(APP_ID)
        .with_inner_size([660.0, 680.0])
        .with_min_inner_size([520.0, 420.0])
        .with_drag_and_drop(true);
    if let Some(icon) = window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "pqc",
        options,
        Box::new(|cc| {
            app::style(&cc.egui_ctx);
            Ok(Box::new(app::App::default()))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_icon_is_a_readable_256_pixel_image() {
        let icon = window_icon().expect("the icon in assets/ must decode");
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
        // not blank: the padlock is opaque white and the corners are transparent
        assert!(icon.rgba.chunks(4).any(|p| p == [255, 255, 255, 255]));
        assert_eq!(icon.rgba[3], 0, "the corner is transparent");
    }

    #[test]
    fn the_app_id_is_a_valid_desktop_file_name() {
        assert!(APP_ID.split('.').count() >= 3);
        assert!(
            APP_ID
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        );
    }
}
