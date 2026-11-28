//! Pure native vector QR code renderer for `egui` (zero external image crates).

use eframe::egui::{self, Color32, Pos2, Rect, Sense, Vec2};
use qrcode::{Color, QrCode};

pub fn paint_qr(ui: &mut egui::Ui, data: &str, size_px: f32) -> Result<(), String> {
    if data.is_empty() {
        return Err("No data to encode".to_string());
    }
    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("QR encode error: {}", e))?;
    let width = code.width();
    let quiet = 2usize;
    let total_modules = width + quiet * 2;
    let (rect, _resp) = ui.allocate_exact_size(Vec2::splat(size_px), Sense::hover());
    let painter = ui.painter_at(rect);

    // Always render high-contrast black-on-white regardless of dark/light UI theme.
    painter.rect_filled(rect, 6.0, Color32::WHITE);
    let cell = size_px / total_modules as f32;
    let origin = rect.min;

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == Color::Dark {
                let min = Pos2::new(
                    origin.x + (x + quiet) as f32 * cell,
                    origin.y + (y + quiet) as f32 * cell,
                );
                let max = Pos2::new(min.x + cell + 0.35, min.y + cell + 0.35);
                painter.rect_filled(Rect::from_min_max(min, max), 0.0, Color32::BLACK);
            }
        }
    }
    Ok(())
}
