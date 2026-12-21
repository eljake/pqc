//! `pqc-gui`: a graphical interface for pqc (prototype).

mod app;
mod help;
mod job;
mod keys;

fn main() -> eframe::Result {
    // No core dumps, no ptrace by other processes (see THREAT_MODEL.md).
    pqc::mem::harden();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([660.0, 680.0])
            .with_min_inner_size([520.0, 420.0])
            .with_drag_and_drop(true),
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
