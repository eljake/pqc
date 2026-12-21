//! A passphrase field that keeps as few copies of what is typed as it can.
//!
//! egui's own text box keeps an undo history with a copy of the whole text
//! after every edit, for as long as the program runs, and none of it is wiped.
//! This field does not use it. It keeps the passphrase in one fixed buffer
//! that never grows (so it never moves and leaves old copies behind), is
//! locked out of swap where the system allows, wipes every byte it removes at
//! once, and wipes the copies in egui's input events after reading them.
//!
//! What it cannot reach: the copies the operating system and windowing layer
//! make before egui sees the keystrokes, and a pasted passphrase on the system
//! clipboard (copy and cut are never offered). It has no selection, no undo
//! and no input-method composition: characters from an input method arrive
//! once the composition is committed. See THREAT_MODEL.md.

use eframe::egui::{self, Event, ImeEvent, Key, Sense, TextStyle, Vec2};
use zeroize::{Zeroize, Zeroizing};

/// The longest passphrase, in bytes. A fixed size is what keeps the buffer
/// from ever being copied to a new place.
pub const MAX_BYTES: usize = 1024;

/// The text and the cursor. All editing is done here, with no GUI in it.
pub struct SecretBuf {
    buf: Box<[u8]>,
    /// Bytes in use; everything after is zero.
    len: usize,
    /// Byte position of the cursor, always at the start of a character.
    cursor: usize,
}

impl Default for SecretBuf {
    fn default() -> Self {
        SecretBuf::new()
    }
}

impl SecretBuf {
    pub fn new() -> Self {
        let buf = vec![0u8; MAX_BYTES].into_boxed_slice();
        // Best effort; failing (a small memory-lock limit) is not an error.
        pqc::mem::lock(&buf);
        SecretBuf {
            buf,
            len: 0,
            cursor: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Characters, not bytes: what is shown as dots.
    pub fn char_count(&self) -> usize {
        self.as_str().chars().count()
    }

    /// The cursor, in characters from the start.
    pub fn cursor_chars(&self) -> usize {
        self.as_str()[..self.cursor].chars().count()
    }

    /// A copy for the library, which wipes it when it is done.
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        Zeroizing::new(self.as_str().to_owned())
    }

    /// Type `text` at the cursor. Control characters (line breaks from a paste,
    /// say) are dropped. Returns false if some of it did not fit.
    pub fn insert(&mut self, text: &str) -> bool {
        let mut all_fit = true;
        for c in text.chars().filter(|c| !c.is_control()) {
            let n = c.len_utf8();
            if self.len + n > self.buf.len() {
                all_fit = false;
                break;
            }
            self.buf.copy_within(self.cursor..self.len, self.cursor + n);
            let mut one = [0u8; 4];
            c.encode_utf8(&mut one);
            self.buf[self.cursor..self.cursor + n].copy_from_slice(&one[..n]);
            one.zeroize();
            self.cursor += n;
            self.len += n;
        }
        all_fit
    }

    fn is_boundary(&self, at: usize) -> bool {
        at == self.len || self.buf[at] & 0xC0 != 0x80
    }

    fn previous(&self) -> usize {
        let mut at = self.cursor;
        while at > 0 {
            at -= 1;
            if self.is_boundary(at) {
                break;
            }
        }
        at
    }

    fn next(&self) -> usize {
        let mut at = self.cursor;
        while at < self.len {
            at += 1;
            if self.is_boundary(at) {
                break;
            }
        }
        at
    }

    /// Remove `from..to` and wipe the bytes that are freed.
    fn remove(&mut self, from: usize, to: usize) {
        self.buf.copy_within(to..self.len, from);
        let new_len = self.len - (to - from);
        self.buf[new_len..self.len].zeroize();
        self.len = new_len;
        self.cursor = from;
    }

    pub fn backspace(&mut self) {
        if self.cursor > 0 {
            self.remove(self.previous(), self.cursor);
        }
    }

    pub fn delete(&mut self) {
        if self.cursor < self.len {
            self.remove(self.cursor, self.next());
        }
    }

    pub fn left(&mut self) {
        self.cursor = self.previous();
    }

    pub fn right(&mut self) {
        self.cursor = self.next();
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.len;
    }

    pub fn clear(&mut self) {
        self.buf.zeroize();
        self.len = 0;
        self.cursor = 0;
    }

    /// All of the backing memory, for tests that look for left-over bytes.
    #[cfg(test)]
    fn raw(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Draw the field and handle the keyboard while it has focus. `label` is what
/// a screen reader says; it is also the hint shown while the field is empty.
/// Returns whether Enter was pressed in the field.
pub fn secret_field(
    ui: &mut egui::Ui,
    id: egui::Id,
    buf: &mut SecretBuf,
    label: &str,
    take_focus: bool,
) -> bool {
    let font = TextStyle::Body.resolve(ui.style());
    let height = ui.text_style_height(&TextStyle::Body) + 2.0 * ui.spacing().button_padding.y + 2.0;
    let (_, rect) = ui.allocate_space(Vec2::new(ui.available_width(), height));
    let response = ui.interact(rect, id, Sense::click());
    if take_focus || response.clicked() {
        ui.memory_mut(|m| m.request_focus(id));
    }
    let focused = ui.memory(|m| m.has_focus(id));

    let mut submitted = false;
    if focused {
        // Left and right move the cursor here, not the focus.
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                id,
                egui::EventFilter {
                    horizontal_arrows: true,
                    ..Default::default()
                },
            );
        });
        ui.input_mut(|i| {
            for ev in &mut i.events {
                match ev {
                    Event::Text(t) | Event::Paste(t) | Event::Ime(ImeEvent::Commit(t)) => {
                        buf.insert(t);
                        t.zeroize();
                    }
                    Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                        ..
                    } => match key {
                        Key::Backspace if modifiers.command => buf.clear(),
                        Key::Backspace => buf.backspace(),
                        Key::Delete => buf.delete(),
                        Key::ArrowLeft if modifiers.command => buf.home(),
                        Key::ArrowLeft => buf.left(),
                        Key::ArrowRight if modifiers.command => buf.end(),
                        Key::ArrowRight => buf.right(),
                        Key::Home => buf.home(),
                        Key::End => buf.end(),
                        Key::Enter => submitted = true,
                        _ => {}
                    },
                    _ => {}
                }
            }
            // egui keeps a second copy of the same events: wipe that too.
            for ev in &mut i.raw.events {
                if let Event::Text(t) | Event::Paste(t) | Event::Ime(ImeEvent::Commit(t)) = ev {
                    t.zeroize();
                }
            }
        });
    }

    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::PasswordInput, true, label));

    if ui.is_rect_visible(rect) {
        let visuals = ui.visuals();
        let stroke = if focused {
            visuals.selection.stroke
        } else {
            visuals.widgets.inactive.bg_stroke
        };
        let (fill, radius) = (
            visuals.extreme_bg_color,
            visuals.widgets.inactive.corner_radius,
        );
        let (text_color, hint_color, cursor_stroke) = (
            visuals.text_color(),
            visuals.weak_text_color(),
            visuals.text_cursor.stroke,
        );
        let painter = ui.painter();
        painter.rect(rect, radius, fill, stroke, egui::StrokeKind::Inside);
        let inner = rect.shrink2(Vec2::new(6.0, 0.0));
        let painter = painter.with_clip_rect(inner);
        let n = buf.char_count();
        if n == 0 {
            let hint = painter.layout_no_wrap(label.to_string(), font.clone(), hint_color);
            let at = egui::pos2(inner.left(), inner.center().y - hint.size().y / 2.0);
            painter.galley(at, hint, hint_color);
        } else {
            // The dots are all the same width, so the cursor is a fraction of the row.
            let dots = painter.layout_no_wrap("•".repeat(n), font, text_color);
            let width = dots.size().x;
            let cursor_x = width * buf.cursor_chars() as f32 / n as f32;
            let shift = (cursor_x - (inner.width() - 2.0)).max(0.0);
            let at = egui::pos2(inner.left() - shift, inner.center().y - dots.size().y / 2.0);
            painter.galley(at, dots, text_color);
            if focused {
                let x = inner.left() - shift + cursor_x;
                painter.vline(x, inner.y_range().shrink(3.0), cursor_stroke);
            }
        }
        if focused && n == 0 {
            painter.vline(inner.left(), inner.y_range().shrink(3.0), cursor_stroke);
        }
    }

    submitted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(s: &str) -> SecretBuf {
        let mut b = SecretBuf::new();
        assert!(b.insert(s));
        b
    }

    /// Everything past the text is zero: nothing removed is left behind.
    fn nothing_left_over(b: &SecretBuf) -> bool {
        b.raw()[b.len..].iter().all(|&x| x == 0)
    }

    #[test]
    fn typing_moves_the_cursor_and_edits_in_the_middle() {
        let mut b = typed("hello");
        assert_eq!(
            (b.as_str(), b.cursor_chars(), b.char_count()),
            ("hello", 5, 5)
        );
        b.left();
        b.left();
        b.insert("XY");
        assert_eq!(b.as_str(), "helXYlo");
        assert_eq!(b.cursor_chars(), 5);
        b.backspace();
        assert_eq!(b.as_str(), "helXlo");
        b.delete();
        assert_eq!(b.as_str(), "helXo");
        b.home();
        b.delete();
        b.backspace(); // nothing before the start
        assert_eq!(b.as_str(), "elXo");
        b.end();
        b.delete(); // nothing after the end
        assert_eq!(b.as_str(), "elXo");
        assert!(nothing_left_over(&b));
    }

    #[test]
    fn characters_of_several_bytes_are_one_step() {
        let mut b = typed("aé€😀z");
        assert_eq!((b.char_count(), b.cursor_chars()), (5, 5));
        b.left(); // before z
        b.left(); // before 😀
        b.backspace(); // removes €
        assert_eq!(b.as_str(), "aé😀z");
        b.delete(); // removes 😀
        assert_eq!(b.as_str(), "aéz");
        b.home();
        b.right();
        b.right();
        assert_eq!(b.cursor_chars(), 2);
        b.insert("ü");
        assert_eq!(b.as_str(), "aéüz");
        assert!(nothing_left_over(&b));
    }

    #[test]
    fn what_is_removed_is_wiped_at_once() {
        let mut b = typed("correct horse battery staple");
        let marker = b"battery";
        assert!(b.raw().windows(marker.len()).any(|w| w == marker));
        for _ in 0..7 {
            b.left(); // back over " staple"
        }
        for _ in 0..8 {
            b.backspace(); // removes " battery"
        }
        assert_eq!(b.as_str(), "correct horse staple");
        assert!(!b.raw().windows(marker.len()).any(|w| w == marker));
        assert!(nothing_left_over(&b));
        b.clear();
        assert!(b.raw().iter().all(|&x| x == 0) && b.is_empty());
        assert_eq!(b.cursor_chars(), 0);
    }

    #[test]
    fn the_buffer_never_moves_and_has_a_limit() {
        let mut b = SecretBuf::new();
        let at = b.raw().as_ptr();
        for _ in 0..50 {
            b.insert("0123456789");
            b.backspace();
            b.left();
        }
        assert_eq!(b.raw().as_ptr(), at, "a moved buffer leaves copies behind");
        b.clear();
        assert!(b.insert(&"a".repeat(MAX_BYTES)));
        assert!(!b.insert("b"), "full");
        assert_eq!(b.as_str().len(), MAX_BYTES);
        // a character that does not fit whole is not split
        b.backspace();
        assert!(!b.insert("€"));
        assert!(std::str::from_utf8(b.raw()).is_ok());
        assert!(nothing_left_over(&b));
    }

    #[test]
    fn control_characters_are_dropped() {
        let mut b = SecretBuf::new();
        b.insert("pass\nword\r\n\t\u{7}\u{0}x");
        assert_eq!(b.as_str(), "passwordx");
    }

    #[test]
    fn a_copy_for_the_library_is_exactly_the_text() {
        let b = typed("a passphrase");
        assert_eq!(&*b.to_secret_string(), "a passphrase");
        assert_eq!(&*SecretBuf::new().to_secret_string(), "");
    }

    // ---- the widget, driven by real egui input without a window ----

    fn key(key: Key, command: bool) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers {
                command,
                ..Default::default()
            },
        }
    }

    /// Run one frame with `events`; the field takes focus on the first frame.
    fn frame(
        ctx: &egui::Context,
        buf: &mut SecretBuf,
        events: Vec<Event>,
        first: bool,
    ) -> (bool, Vec<Event>) {
        let id = *ID.get_or_init(|| egui::Id::unique("secret-test"));
        let mut out = (false, Vec::new());
        let raw = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut done = ctx.run_ui(raw, |ui| {
            out.0 = secret_field(ui, id, buf, "Passphrase", first);
            // what egui still holds of this frame's input, after the field
            out.1 = ui.input(|i| i.raw.events.clone());
            out.1.extend(ui.input(|i| i.events.clone()));
        });
        // nothing is drawn here, so there is nobody to hand the textures to
        done.textures_delta.clear();
        out
    }

    static ID: std::sync::OnceLock<egui::Id> = std::sync::OnceLock::new();

    #[test]
    fn the_field_takes_typing_paste_and_editing_keys() {
        let ctx = egui::Context::default();
        let mut b = SecretBuf::new();
        frame(&ctx, &mut b, vec![], true); // gets focus
        frame(&ctx, &mut b, vec![Event::Text("abc".into())], false);
        assert_eq!(b.as_str(), "abc");
        frame(&ctx, &mut b, vec![Event::Paste("-pasted\n".into())], false);
        assert_eq!(b.as_str(), "abc-pasted");
        frame(
            &ctx,
            &mut b,
            vec![key(Key::Backspace, false), key(Key::ArrowLeft, false)],
            false,
        );
        assert_eq!((b.as_str(), b.cursor_chars()), ("abc-paste", 8));
        frame(
            &ctx,
            &mut b,
            vec![Event::Ime(ImeEvent::Commit("é".into()))],
            false,
        );
        assert_eq!(b.as_str(), "abc-pastée");
        frame(
            &ctx,
            &mut b,
            vec![key(Key::Home, false), key(Key::Delete, false)],
            false,
        );
        assert_eq!(b.as_str(), "bc-pastée");
        // Cmd+Backspace clears the lot
        frame(&ctx, &mut b, vec![key(Key::Backspace, true)], false);
        assert!(b.is_empty());
        assert!(nothing_left_over(&b));
        // Enter is reported and types nothing
        let (submitted, _) = frame(&ctx, &mut b, vec![key(Key::Enter, false)], false);
        assert!(submitted && b.is_empty());
    }

    #[test]
    fn typed_text_is_wiped_from_the_input_events_after_it_is_read() {
        let ctx = egui::Context::default();
        let mut b = SecretBuf::new();
        frame(&ctx, &mut b, vec![], true);
        let secret = "hunter2-hunter2";
        let (_, seen) = frame(
            &ctx,
            &mut b,
            vec![
                Event::Text(secret.into()),
                Event::Paste(secret.into()),
                Event::Ime(ImeEvent::Commit(secret.into())),
            ],
            false,
        );
        assert_eq!(b.as_str(), secret.repeat(3));
        let leaked = seen.iter().any(|e| match e {
            Event::Text(t) | Event::Paste(t) | Event::Ime(ImeEvent::Commit(t)) => !t.is_empty(),
            _ => false,
        });
        assert!(
            !leaked,
            "a copy of the passphrase is still in egui's events"
        );
    }

    #[test]
    fn screen_readers_see_a_labelled_password_input_and_never_the_text() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut b = SecretBuf::new();
        let id = *ID.get_or_init(|| egui::Id::unique("secret-test"));
        let secret = "correct-horse-battery-staple";
        let mut update = None;
        for (i, events) in [vec![], vec![Event::Text(secret.into())], vec![]]
            .into_iter()
            .enumerate()
        {
            let raw = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| {
                secret_field(ui, id, &mut b, "Passphrase", i == 0);
            });
            update = out.platform_output.accesskit_update.take().or(update);
            out.textures_delta.clear();
        }
        assert_eq!(b.as_str(), secret);
        let tree = update.expect("an accessibility tree");
        let field: Vec<_> = tree
            .nodes
            .iter()
            .filter(|(_, n)| n.role() == egui::accesskit::Role::PasswordInput)
            .collect();
        assert_eq!(field.len(), 1, "exactly one password input");
        assert_eq!(field[0].1.label(), Some("Passphrase"));
        // nothing in the whole tree holds the passphrase, or part of it
        let dump = format!("{:?}", tree.nodes);
        assert!(
            !dump.contains("horse") && !dump.contains("staple"),
            "the text leaked into the tree"
        );
    }

    #[test]
    fn a_field_without_focus_ignores_the_keyboard() {
        let ctx = egui::Context::default();
        let mut b = SecretBuf::new();
        // never given focus
        frame(&ctx, &mut b, vec![Event::Text("nope".into())], false);
        let (_, seen) = frame(&ctx, &mut b, vec![Event::Text("nope".into())], false);
        assert!(b.is_empty());
        // The control for the wiping test: the test can see events that were
        // not wiped, so an empty list there really means they were wiped.
        assert!(
            seen.iter()
                .any(|e| matches!(e, Event::Text(t) if t == "nope"))
        );
    }
}
