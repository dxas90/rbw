//! Finding the CTAP hybrid QR code (a `FIDO:/` URL) in a picture or in the
//! frames of a camera. The URL is a session secret: it is never logged and
//! lives in zeroizing memory.
use std::{
    io::Cursor,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use image::{imageops, GrayImage, ImageFormat, Rgb, RgbImage};
use zeroize::Zeroizing;

const PREFIX: &str = "FIDO:/";
// A phone screenshot is about 1080x2340; refuse pictures that cannot be one.
const MAX_SIDE: u32 = 8192;

/// Where a QR code was read in a picture: its four corners, clockwise from
/// the top left, and whether it is a passkey request (`FIDO:/`).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Sighting {
    corners: [(f32, f32); 4],
    fido: bool,
}

impl Sighting {
    /// From the three corners of the code the decoder reports (around its
    /// finder patterns), in whatever order: the parallelogram through them,
    /// with a little room around the code.
    fn new(points: &[rxing::Point], fido: bool) -> Option<Self> {
        let finders = [points.first()?, points.get(1)?, points.get(2)?]
            .map(|point| (point.x, point.y));
        let side = |i: usize| {
            let (a, b) = (finders[(i + 1) % 3], finders[(i + 2) % 3]);
            (a.0 - b.0).hypot(a.1 - b.1)
        };
        // The corner between the other two faces the longest side.
        let corner = (0..3).max_by(|&i, &j| side(i).total_cmp(&side(j)))?;
        let c = finders[corner];
        let a = finders[(corner + 1) % 3];
        let b = finders[(corner + 2) % 3];
        let opposite = (a.0 + b.0 - c.0, a.1 + b.1 - c.1);
        // Clockwise on the screen, where y grows downwards.
        let turn =
            (a.0 - c.0).mul_add(b.1 - c.1, -((a.1 - c.1) * (b.0 - c.0)));
        let mut cycle = if turn >= 0.0 {
            [c, a, opposite, b]
        } else {
            [c, b, opposite, a]
        };
        let top_left = (0..4).min_by(|&i, &j| {
            (cycle[i].0 + cycle[i].1).total_cmp(&(cycle[j].0 + cycle[j].1))
        })?;
        cycle.rotate_left(top_left);
        let centre = (a.0.midpoint(b.0), a.1.midpoint(b.1));
        let grow = |(x, y): (f32, f32)| {
            (
                (x - centre.0).mul_add(1.06, centre.0),
                (y - centre.1).mul_add(1.06, centre.1),
            )
        };
        Some(Self {
            corners: cycle.map(grow),
            fido,
        })
    }
}

/// A QR code read in a picture: the URL when it is a passkey request, and
/// where it is.
type Read = (Option<Zeroizing<String>>, Option<Sighting>);

fn scan(image: &GrayImage) -> Option<Read> {
    let result = rxing::helpers::detect_in_luma(
        image.as_raw().clone(),
        image.width(),
        image.height(),
        Some(rxing::BarcodeFormat::QR_CODE),
    )
    .ok()?;
    let text = Zeroizing::new(result.getText().trim().to_owned());
    let fido = text.starts_with(PREFIX);
    let sighting = Sighting::new(result.getPoints(), fido);
    Some((fido.then_some(text), sighting))
}

/// Chrome on Android draws the code as light dots on a dark background, so
/// the picture is tried as it is and inverted.
fn find(image: &GrayImage) -> Option<Read> {
    match scan(image) {
        Some(read @ (Some(_), _)) => Some(read),
        other => {
            let mut light_on_dark = image.clone();
            imageops::invert(&mut light_on_dark);
            scan(&light_on_dark)
                .filter(|(url, _)| url.is_some())
                .or(other)
        }
    }
}

const PASSKEY_GREEN: Rgb<u8> = Rgb([0x3d, 0xdc, 0x84]);
const OTHER_AMBER: Rgb<u8> = Rgb([0xf5, 0xb0, 0x41]);

/// The camera's grey picture in colour, with the corners of a QR code that
/// was read marked as phone scanners do: green for a passkey request, amber
/// for any other code.
fn picture(gray: &GrayImage, sighting: Option<&Sighting>) -> RgbImage {
    let mut rgb = RgbImage::from_fn(gray.width(), gray.height(), |x, y| {
        let value = gray.get_pixel(x, y)[0];
        Rgb([value, value, value])
    });
    if let Some(sighting) = sighting {
        let color = if sighting.fido {
            PASSKEY_GREEN
        } else {
            OTHER_AMBER
        };
        // Picture sides are far below f32's exact integer range.
        #[allow(clippy::as_conversions, clippy::cast_precision_loss)]
        let thickness =
            (rgb.width().max(rgb.height()) as f32 / 160.0).max(2.0);
        let corners = sighting.corners;
        for (index, &corner) in corners.iter().enumerate() {
            for neighbour in
                [corners[(index + 1) % 4], corners[(index + 3) % 4]]
            {
                // A quarter of each side from every corner.
                let end = (
                    (neighbour.0 - corner.0).mul_add(0.25, corner.0),
                    (neighbour.1 - corner.1).mul_add(0.25, corner.1),
                );
                draw_line(&mut rgb, corner, end, thickness, color);
            }
        }
    }
    rgb
}

#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "pixel coordinates, clamped to the picture"
)]
fn draw_line(
    image: &mut RgbImage,
    from: (f32, f32),
    to: (f32, f32),
    thickness: f32,
    color: Rgb<u8>,
) {
    let length = (to.0 - from.0).hypot(to.1 - from.1);
    let steps = length.ceil().max(1.0) as u32;
    let half = thickness / 2.0;
    let (width, height) = (image.width() as f32, image.height() as f32);
    for step in 0..=steps {
        let t = step as f32 / steps as f32;
        let x = (to.0 - from.0).mul_add(t, from.0);
        let y = (to.1 - from.1).mul_add(t, from.1);
        let left = (x - half).clamp(0.0, width) as u32;
        let right = (x + half).clamp(0.0, width) as u32;
        let top = (y - half).clamp(0.0, height) as u32;
        let bottom = (y + half).clamp(0.0, height) as u32;
        for py in top..bottom {
            for px in left..right {
                image.put_pixel(px, py, color);
            }
        }
    }
}

fn decode_picture(bytes: &[u8]) -> anyhow::Result<GrayImage> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .context("could not read the picture")?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    reader.limits(limits);
    Ok(reader
        .decode()
        .context("not a PNG or JPEG picture")?
        .to_luma8())
}

/// The URL of the QR code in a PNG or JPEG file, such as a screenshot.
pub fn from_image_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let image = decode_picture(&bytes)?;
    find(&image).and_then(|(url, _)| url).with_context(|| {
        format!("no FIDO QR code found in {}", path.display())
    })
}

/// Where the camera pictures are shown while looking for the code.
pub enum Preview {
    Window(rbw::unlock_ui::Preview),
    Kitty(KittyPreview),
    /// The full-screen terminal interface, with kitty graphics drawn into it
    /// when the terminal has them, else half blocks.
    Screen(rbw::unlock_ui::TuiScreen, Option<KittyPreview>),
}

impl Preview {
    /// The window or screen, to keep it for the rest of the sign-in; a
    /// terminal preview ends here instead.
    pub fn into_surface(self) -> Option<crate::hybrid_passkey::Surface> {
        match self {
            Self::Window(window) => {
                Some(crate::hybrid_passkey::Surface::Window(window))
            }
            Self::Screen(screen, _) => {
                Some(crate::hybrid_passkey::Surface::Screen(screen))
            }
            Self::Kitty(_) => None,
        }
    }

    /// The cameras to choose from, the one in use, and what went wrong
    /// with the one before.
    fn set_cameras(
        &mut self,
        cameras: &[String],
        current: usize,
        note: Option<&str>,
    ) {
        match self {
            Self::Window(window) => {
                window.set_cameras(cameras, current, note);
            }
            Self::Screen(screen, _) => {
                screen.set_cameras(cameras, current, note);
            }
            Self::Kitty(_) => {
                // Lines: the note, then the rows the pictures go to are
                // drawn again from the place saved.
                if let Some(note) = note {
                    eprint!("\x1b8\r\x1b[1A\x1b[2K{note}\x1b8");
                }
            }
        }
    }

    /// Keep it responsive while no picture comes. Fails once the user
    /// cancelled.
    fn tick(&mut self) -> anyhow::Result<()> {
        match self {
            Self::Window(window) => window.tick(),
            Self::Screen(screen, _) => screen.tick(),
            Self::Kitty(kitty) => {
                anyhow::ensure!(!kitty.cancelled(), "camera scan cancelled");
                Ok(())
            }
        }
    }

    fn show(&mut self, picture: &RgbImage) -> anyhow::Result<()> {
        match self {
            Self::Window(window) => window.show(
                picture.width(),
                picture.height(),
                picture.as_raw(),
            ),
            Self::Kitty(kitty) => kitty.show(picture),
            Self::Screen(screen, Some(kitty)) => {
                if screen.choosing_camera() && !kitty.placeholders {
                    // Drawn over the screen, the picture would cover the
                    // list of cameras.
                    kitty.clear();
                    return screen.tick();
                }
                match kitty.show_at(picture, screen.picture_cells())? {
                    Some((id, cells)) => screen.placeholder(id, cells),
                    None => screen.drawn(),
                }
                screen.tick()
            }
            Self::Screen(screen, None) => {
                let (_, _, columns, rows) = screen.picture_cells();
                let small = imageops::thumbnail(
                    picture,
                    u32::from(columns.max(1)),
                    u32::from(rows.max(1)) * 2,
                );
                screen.show(small.width(), small.height(), small.as_raw())
            }
        }
    }
}

/// Camera pictures drawn into the terminal with the kitty graphics protocol
/// (`kitty`, `WezTerm`, `Ghostty`), in a box of rows reserved below the cursor
/// and redrawn in place. Inside tmux the commands go through its passthrough
/// (`set -g allow-passthrough on`).
pub struct KittyPreview {
    last: Option<Instant>,
    tmux: bool,
    // The picture on screen (image id 1 or 2, 0 before the first) and the
    // stacking order of the next one. A new picture goes on top of the old
    // one, which is removed only then: no blank moment between the two.
    shown: u32,
    layer: i32,
    // The terminal settings from before echo was switched off.
    settings: Option<rustix::termios::Termios>,
    // Drawn into the full-screen interface: through the terminal itself
    // (stderr is not the terminal then), at a place it gives.
    tty: Option<std::fs::File>,
    // Through tmux into the full-screen interface: the pictures are sent as
    // virtual placements and the interface draws Unicode placeholders where
    // they go. tmux moves the real cursor as it likes, so a picture placed
    // at the cursor would land anywhere on the screen.
    placeholders: bool,
}

// Picture ids for placeholders: their cells' colour is the id, from the
// 256-colour palette, past the 16 colours tmux may turn into others.
const PLACEHOLDER_IDS: [u8; 2] = [40, 41];

const SEARCH_INTERVAL: Duration = Duration::from_millis(200);
// How long a code that was read stays marked on the pictures, and how long
// the passkey's code is shown marked before the sign-in goes on.
const MARK_FOR: Duration = Duration::from_millis(600);
const MARK_FOUND_FOR: Duration = Duration::from_millis(450);
const KITTY_COLUMNS: u32 = 48;
const KITTY_ROWS: u16 = 14;
const KITTY_WIDTH: u32 = 480;
const KITTY_HEIGHT: u32 = 270;
const KITTY_INTERVAL: Duration = Duration::from_millis(33);
// Through tmux every picture crosses one more layer: fewer of them.
const KITTY_INTERVAL_TMUX: Duration = Duration::from_millis(100);

/// `Some(wrap)` when graphics commands can reach the terminal: `wrap` inside
/// tmux (which has to be told to pass them on), else plain. `None` when tmux
/// would swallow them.
fn graphics_path() -> Option<bool> {
    if std::env::var_os("TMUX").is_none() {
        return Some(false);
    }
    let output = std::process::Command::new("tmux")
        .args(["show-options", "-gv", "allow-passthrough"])
        .output()
        .ok()?;
    matches!(String::from_utf8_lossy(&output.stdout).trim(), "on" | "all")
        .then_some(true)
}

impl KittyPreview {
    /// Whether the terminal looks like one that draws kitty graphics.
    fn looks_capable() -> bool {
        let env = |name: &str| std::env::var(name).unwrap_or_default();
        env("TERM").contains("kitty")
            || env("TERM") == "xterm-ghostty"
            || std::env::var_os("KITTY_WINDOW_ID").is_some()
            || matches!(env("TERM_PROGRAM").as_str(), "WezTerm" | "ghostty")
    }

    /// Whether `open` would draw in this terminal.
    pub fn available(force: bool) -> bool {
        use std::io::IsTerminal as _;
        std::io::stderr().is_terminal()
            && graphics_path()
                .is_some_and(|tmux| force || tmux || Self::looks_capable())
    }

    /// `force`: the user asked for the terminal interface, so try it even when
    /// the terminal is not recognized (inside tmux, `TERM` says nothing about
    /// the real terminal).
    pub fn open(force: bool) -> Option<Self> {
        use std::io::{IsTerminal as _, Write as _};
        if !std::io::stderr().is_terminal() {
            return None;
        }
        let tmux = graphics_path()?;
        if !force && !tmux && !Self::looks_capable() {
            return None;
        }
        // Typed characters would be echoed and move the cursor, and with it
        // the picture: switch echo off until the preview is closed.
        let settings = rustix::termios::tcgetattr(std::io::stdin()).ok();
        if let Some(settings) = &settings {
            let mut quiet = settings.clone();
            // No echo, and keys arrive at once instead of at Enter, Ctrl-C
            // included: `q` and Ctrl-C then end the scan cleanly.
            quiet.local_modes.remove(
                rustix::termios::LocalModes::ECHO
                    | rustix::termios::LocalModes::ECHONL
                    | rustix::termios::LocalModes::ICANON
                    | rustix::termios::LocalModes::ISIG,
            );
            quiet.special_codes[rustix::termios::SpecialCodeIndex::VMIN] = 0;
            quiet.special_codes[rustix::termios::SpecialCodeIndex::VTIME] = 0;
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Now,
                &quiet,
            );
        }
        // Reserve the rows, come back to the top of them and remember that
        // place: every picture is drawn from there.
        let mut err = std::io::stderr().lock();
        if settings.is_some() {
            writeln!(err, "Press q or Ctrl-C to cancel.").ok()?;
        }
        write!(
            err,
            "{}\x1b[{KITTY_ROWS}A\x1b7",
            "\n".repeat(usize::from(KITTY_ROWS))
        )
        .ok()?;
        err.flush().ok()?;
        Some(Self {
            last: None,
            tmux,
            shown: 0,
            layer: 0,
            settings,
            tty: None,
            placeholders: false,
        })
    }

    /// For the full-screen interface: pictures go to the terminal at the
    /// place `show_at` is given; keys and the screen are the interface's.
    /// Check `available` before stderr stops being the terminal.
    pub fn embedded() -> Option<Self> {
        let tty = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/tty")
            .ok()?;
        let tmux = graphics_path()?;
        Some(Self {
            last: None,
            tmux,
            shown: 0,
            layer: 0,
            settings: None,
            tty: Some(tty),
            placeholders: tmux,
        })
    }

    /// The stream the graphics commands go to.
    fn out(&self) -> Box<dyn std::io::Write + '_> {
        match &self.tty {
            Some(tty) => Box::new(tty),
            None => Box::new(std::io::stderr().lock()),
        }
    }

    /// Draw `picture` into the cells `(column, row, width, height)`, as
    /// large as fits there with its shape kept (a cell is about twice as
    /// tall as wide). With placeholders, the picture's id and cells, for
    /// the interface to draw.
    fn show_at(
        &mut self,
        picture: &RgbImage,
        (column, row, width, height): (u16, u16, u16, u16),
    ) -> anyhow::Result<Option<(u8, (u16, u16, u16, u16))>> {
        use std::io::Write as _;
        if width == 0 || height == 0 || picture.width() == 0 {
            return Ok(None);
        }
        let (w, h) =
            (u64::from(picture.width()), u64::from(picture.height()));
        let columns =
            u64::from(width).min(u64::from(height) * 2 * w / h).max(1);
        let rows = (columns * h / (w * 2)).clamp(1, u64::from(height));
        let columns = u16::try_from(columns).unwrap_or(width);
        let rows = u16::try_from(rows).unwrap_or(height);
        let left = column + (width - columns) / 2;
        let top = row + (height - rows) / 2;
        if self.placeholders {
            let sent =
                self.place(picture, u32::from(columns), rows, false)?;
            return Ok(sent.map(|id| (id, (left, top, columns, rows))));
        }
        // The place is set before each picture; `C=1` keeps the cursor.
        write!(self.out(), "\x1b[{};{}H", top + 1, left + 1)?;
        self.place(picture, u32::from(columns), rows, false)?;
        Ok(None)
    }

    /// Take the pictures off the screen; the next one is drawn afresh.
    fn clear(&mut self) {
        use std::io::Write as _;
        if self.shown == 0 {
            return;
        }
        let mut err = Vec::new();
        let ids = if self.placeholders {
            PLACEHOLDER_IDS.map(u32::from)
        } else {
            [1, 2]
        };
        for id in ids {
            let _ =
                self.command(&mut err, &format!("a=d,d=I,i={id},q=2"), b"");
        }
        self.shown = 0;
        let mut out = self.out();
        let _ = out.write_all(&err);
        let _ = out.flush();
    }

    /// One graphics command (an APC sequence), wrapped for tmux when needed.
    fn command(
        &self,
        err: &mut impl std::io::Write,
        control: &str,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let mut sequence = Vec::with_capacity(payload.len() + 64);
        sequence.extend_from_slice(b"\x1b_G");
        sequence.extend_from_slice(control.as_bytes());
        if !payload.is_empty() {
            sequence.push(b';');
            sequence.extend_from_slice(payload);
        }
        sequence.extend_from_slice(b"\x1b\\");
        if self.tmux {
            err.write_all(b"\x1bPtmux;")?;
            for byte in sequence {
                if byte == 0x1b {
                    err.write_all(&[0x1b])?;
                }
                err.write_all(&[byte])?;
            }
            err.write_all(b"\x1b\\")
        } else {
            err.write_all(&sequence)
        }
    }

    /// Whether the user pressed `q`, Escape or Ctrl-C meanwhile.
    fn cancelled(&self) -> bool {
        if self.settings.is_none() {
            return false;
        }
        let mut keys = [0_u8; 32];
        let mut stop = false;
        while let Ok(count @ 1..) =
            rustix::io::read(std::io::stdin(), &mut keys)
        {
            let keys = &keys[..count];
            stop |= keys
                .iter()
                .any(|key| matches!(key, b'q' | b'Q' | 0x03 | 0x1b));
            if keys.iter().any(|key| matches!(key, b'c' | b'C')) {
                rbw::unlock_ui::request_camera(
                    rbw::unlock_ui::CameraRequest::Next,
                );
            }
        }
        stop
    }

    fn show(&mut self, picture: &RgbImage) -> anyhow::Result<()> {
        anyhow::ensure!(!self.cancelled(), "camera scan cancelled");
        self.place(picture, KITTY_COLUMNS, KITTY_ROWS, true)?;
        Ok(())
    }

    /// Send one picture, `columns` × `rows` cells large, from the cursor
    /// (`saved`: from the place saved when the preview opened), or as a
    /// virtual placement for placeholders. The id of the picture sent;
    /// `None` when it is too soon for the next one.
    fn place(
        &mut self,
        picture: &RgbImage,
        columns: u32,
        rows: u16,
        saved: bool,
    ) -> anyhow::Result<Option<u8>> {
        use base64::Engine as _;
        use std::io::Write as _;
        let interval = if self.tmux {
            KITTY_INTERVAL_TMUX
        } else {
            KITTY_INTERVAL
        };
        if self.last.is_some_and(|last| last.elapsed() < interval) {
            return Ok(None);
        }
        self.last = Some(Instant::now());
        let small = imageops::thumbnail(picture, KITTY_WIDTH, KITTY_HEIGHT);
        let rgb = small.as_raw();
        // Grey pictures (all but the marks) shrink a lot: less to push through
        // the terminal (and tmux), which is what limits the frame rate.
        let mut packed = flate2::write::ZlibEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        );
        packed.write_all(rgb)?;
        let data = base64::engine::general_purpose::STANDARD
            .encode(packed.finish()?);
        // All of it in one write.
        let mut err = Vec::with_capacity(data.len() + 512);
        if saved {
            // Back to the saved place, wherever the cursor wandered off to.
            err.write_all(b"\x1b8")?;
        }
        let ids = if self.placeholders {
            PLACEHOLDER_IDS.map(u32::from)
        } else {
            [1, 2]
        };
        let id = if self.shown == ids[0] { ids[1] } else { ids[0] };
        self.layer += 1;
        let layer = self.layer;
        let chunks: Vec<&[u8]> = data.as_bytes().chunks(4096).collect();
        for (index, chunk) in chunks.iter().enumerate() {
            let more = u8::from(index + 1 < chunks.len());
            let control = if index == 0 && self.placeholders {
                // A virtual placement: the cells holding placeholders
                // show it. Sent again under the same id, it replaces
                // the picture from two frames ago, which no cell shows
                // any more.
                format!(
                    "a=T,f=24,s={},v={},i={id},U=1,o=z,\
                     c={columns},r={rows},q=2,m={more}",
                    small.width(),
                    small.height(),
                )
            } else if index == 0 {
                format!(
                    "a=T,f=24,s={},v={},i={id},p=1,z={layer},o=z,\
                     c={columns},r={rows},C=1,q=2,m={more}",
                    small.width(),
                    small.height(),
                )
            } else {
                format!("m={more}")
            };
            self.command(&mut err, &control, chunk)?;
        }
        if self.shown != 0 && !self.placeholders {
            // `I`: also free the old picture's data.
            self.command(
                &mut err,
                &format!("a=d,d=I,i={},q=2", self.shown),
                b"",
            )?;
        }
        self.shown = id;
        let mut out = self.out();
        out.write_all(&err)?;
        out.flush()?;
        Ok(u8::try_from(id).ok())
    }
}

impl Drop for KittyPreview {
    fn drop(&mut self) {
        use std::io::Write as _;
        let mut err = Vec::new();
        if self.tty.is_none() {
            err.extend_from_slice(b"\x1b8");
        }
        let ids = if self.placeholders {
            PLACEHOLDER_IDS.map(u32::from)
        } else {
            [1, 2]
        };
        for id in ids {
            let _ =
                self.command(&mut err, &format!("a=d,d=I,i={id},q=2"), b"");
        }
        if self.tty.is_none() {
            let _ = write!(err, "\x1b[{KITTY_ROWS}B\r");
        }
        let mut out = self.out();
        let _ = out.write_all(&err);
        let _ = out.flush();
        if let Some(settings) = &self.settings {
            // What was typed meanwhile is not for the shell.
            let _ = rustix::termios::tcflush(
                std::io::stdin(),
                rustix::termios::QueueSelector::IFlush,
            );
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Now,
                settings,
            );
        }
    }
}

/// Watch a V4L2 camera until a QR code with a FIDO URL is in view.
///
/// With a `preview`, every picture is shown to the user as it is looked at,
/// and the user can pick another camera (`c`, the window's list). A camera
/// that gives no picture is left for the one before, with a word why.
pub fn from_camera(
    device: &str,
    timeout: Duration,
    mut preview: Option<&mut Preview>,
) -> anyhow::Result<Zeroizing<String>> {
    let mut cameras = cameras();
    if !cameras.iter().any(|(path, _)| path == device) {
        // Named by hand or in the settings: first, as it is.
        cameras.insert(0, (device.to_owned(), String::new()));
    }
    let labels: Vec<String> = cameras
        .iter()
        .map(|(path, name)| {
            if name.is_empty() {
                path.clone()
            } else {
                format!("{name} ({path})")
            }
        })
        .collect();
    let mut current = cameras
        .iter()
        .position(|(path, _)| path == device)
        .unwrap_or(0);
    // The last camera that gave pictures, and those that gave none.
    let mut working: Option<usize> = None;
    let mut failed: Vec<usize> = Vec::new();
    let mut note: Option<String> = None;
    // A request from before the scan is not for it.
    rbw::unlock_ui::take_camera_request();
    loop {
        if let Some(preview) = preview.as_mut() {
            preview.set_cameras(&labels, current, note.as_deref());
        }
        // Each camera gets the whole time: switching means someone is there.
        let deadline = Instant::now() + timeout;
        match watch(&cameras[current].0, deadline, preview.as_deref_mut())? {
            Watched::Found(url) => return Ok(url),
            Watched::Switch(request) => {
                working = Some(current);
                note = None;
                current = match request {
                    rbw::unlock_ui::CameraRequest::Pick(index)
                        if index < cameras.len() =>
                    {
                        index
                    }
                    _ => (current + 1) % cameras.len(),
                };
            }
            Watched::Failed { error, pictures } => {
                if pictures {
                    working = Some(current);
                }
                failed.push(current);
                let Some(back) =
                    fall_back(working, &failed, current, cameras.len())
                else {
                    return Err(error.context(format!(
                        "no camera gave pictures ({} last)",
                        labels[current]
                    )));
                };
                note = Some(format!(
                    "{} gave no picture ({error:#}); back to {}.",
                    labels[current], labels[back]
                ));
                current = back;
            }
        }
    }
}

/// The cameras the scan can read, as path and name, in the order of their
/// paths: capture devices with MJPEG or YUYV pictures. Not an infrared one,
/// and not the raw nodes of a camera that needs a media pipeline set up
/// first (Intel IPU6 laptops have dozens): those carry `I/O MC`.
fn cameras() -> Vec<(String, String)> {
    use linuxvideo::format::PixelFormat;
    use linuxvideo::CapabilityFlags;
    let Ok(devices) = linuxvideo::list() else {
        return Vec::new();
    };
    let mut cameras: Vec<(String, String)> = devices
        .filter_map(Result::ok)
        .filter_map(|device| {
            let capabilities = device.capabilities().ok()?;
            let flags = capabilities.device_capabilities();
            (flags.contains(CapabilityFlags::VIDEO_CAPTURE)
                && !flags.contains(CapabilityFlags::IO_MC))
            .then_some(())?;
            device
                .formats(linuxvideo::BufType::VIDEO_CAPTURE)
                .filter_map(Result::ok)
                .any(|format| {
                    let pixels = format.pixel_format();
                    pixels == PixelFormat::MJPG || pixels == PixelFormat::YUYV
                })
                .then_some(())?;
            Some((
                device.path().ok()?.to_string_lossy().into_owned(),
                capabilities.card().to_owned(),
            ))
        })
        .collect();
    cameras.sort_by(|(a, _), (b, _)| {
        (a.len(), a.as_str()).cmp(&(b.len(), b.as_str()))
    });
    cameras
}

/// The camera to go back to after `current` failed: the last one that gave
/// pictures, else the first one not yet `failed`.
fn fall_back(
    working: Option<usize>,
    failed: &[usize],
    current: usize,
    count: usize,
) -> Option<usize> {
    working
        .filter(|at| *at != current)
        .or_else(|| (0..count).find(|at| !failed.contains(at)))
}

enum Watched {
    Found(Zeroizing<String>),
    /// The user asked for another camera.
    Switch(rbw::unlock_ui::CameraRequest),
    /// The camera failed; `pictures`: it gave some before.
    Failed {
        error: anyhow::Error,
        pictures: bool,
    },
}

// How long a camera may take for its first picture.
const FIRST_PICTURE: Duration = Duration::from_secs(8);

/// Watch one camera until the code is in view, the user asks for another
/// camera, it fails, or `deadline`. The pictures come from a thread of
/// their own: a camera that hangs does not take the window with it.
fn watch(
    device: &str,
    deadline: Instant,
    mut preview: Option<&mut Preview>,
) -> anyhow::Result<Watched> {
    let (sender, pictures) = std::sync::mpsc::sync_channel(1);
    let path = device.to_owned();
    std::thread::spawn(move || capture(&path, &sender));
    let started = Instant::now();
    let mut seen_any = false;
    // Looking for the QR code costs far more than showing the picture: do it
    // a few times a second, so the preview keeps its pace.
    let mut last_search: Option<Instant> = None;
    // The last code read, marked on the pictures for a moment.
    let mut seen: Option<(Sighting, Instant)> = None;
    while Instant::now() < deadline {
        if let Some(request) = rbw::unlock_ui::take_camera_request() {
            return Ok(Watched::Switch(request));
        }
        let image = match pictures.recv_timeout(Duration::from_millis(16)) {
            Ok(Ok(image)) => image,
            Ok(Err(error)) => {
                return Ok(Watched::Failed {
                    error,
                    pictures: seen_any,
                })
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Ok(Watched::Failed {
                    error: anyhow::anyhow!("the camera stopped"),
                    pictures: seen_any,
                })
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Some(preview) = preview.as_mut() {
                    preview.tick()?;
                }
                if !seen_any && started.elapsed() > FIRST_PICTURE {
                    return Ok(Watched::Failed {
                        error: anyhow::anyhow!(
                            "nothing within {} s",
                            FIRST_PICTURE.as_secs()
                        ),
                        pictures: false,
                    });
                }
                continue;
            }
        };
        seen_any = true;
        let mut url = None;
        if preview.is_none()
            || last_search.is_none_or(|at| at.elapsed() >= SEARCH_INTERVAL)
        {
            last_search = Some(Instant::now());
            if let Some((read, sighting)) = find(&image) {
                url = read;
                seen = sighting.map(|sighting| (sighting, Instant::now()));
            }
        }
        if let Some(preview) = preview.as_mut() {
            let mark = seen
                .as_ref()
                .filter(|(_, at)| at.elapsed() < MARK_FOR)
                .map(|(sighting, _)| sighting);
            let picture = picture(&image, mark);
            preview.show(&picture)?;
            // The code that was found stays marked a moment, as on a
            // phone, before the preview gives way.
            let hold = Instant::now() + MARK_FOUND_FOR;
            while url.is_some() && Instant::now() < hold {
                std::thread::sleep(Duration::from_millis(16));
                preview.show(&picture)?;
            }
        }
        if let Some(url) = url {
            return Ok(Watched::Found(url));
        }
    }
    anyhow::bail!("no FIDO QR code came into view of {device}")
}

/// Send the camera's pictures, as grey images, until nobody takes them.
/// One waits at most: a slow reader gets the newest, not a backlog.
fn capture(
    device: &str,
    pictures: &std::sync::mpsc::SyncSender<anyhow::Result<GrayImage>>,
) {
    use linuxvideo::format::{PixFormat, PixelFormat};
    let opened = (|| {
        let camera = linuxvideo::Device::open(Path::new(device))
            .with_context(|| format!("could not open the camera {device}"))?;
        let capture = camera
            .video_capture(PixFormat::new(1280, 720, PixelFormat::MJPG))
            .with_context(|| {
                format!("could not set up the camera {device}")
            })?;
        let format = capture.format();
        let (width, height) = (format.width(), format.height());
        let mjpeg = format.pixel_format() == PixelFormat::MJPG;
        anyhow::ensure!(
            mjpeg || format.pixel_format() == PixelFormat::YUYV,
            "the camera offers neither MJPEG nor YUYV pictures"
        );
        Ok((capture.into_stream()?, width, height, mjpeg))
    })();
    let (mut stream, width, height, mjpeg) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            let _ = pictures.send(Err(error));
            return;
        }
    };
    let mut gone = false;
    while !gone {
        let taken = stream.dequeue(|frame| {
            let image = if mjpeg {
                // Cameras drop frames while they start up.
                image::load_from_memory_with_format(&frame, ImageFormat::Jpeg)
                    .ok()
                    .map(|image| image.to_luma8())
            } else {
                GrayImage::from_raw(
                    width,
                    height,
                    frame.iter().step_by(2).copied().collect(),
                )
            };
            if let Some(image) = image {
                gone = matches!(
                    pictures.try_send(Ok(image)),
                    Err(std::sync::mpsc::TrySendError::Disconnected(_))
                );
            }
            Ok(())
        });
        if let Err(error) = taken {
            let _ = pictures.send(Err(error.into()));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_picture, fall_back, find, picture, PASSKEY_GREEN, PREFIX,
    };
    use image::{GrayImage, ImageFormat, Luma};

    fn url() -> String {
        format!("{PREFIX}{}", "1234567890".repeat(18))
    }

    /// Dark modules as `dark`, everything else (also the quiet zone) `light`.
    /// `dots`: the style of Chrome on Android, where data modules are round
    /// and the three finder patterns stay solid.
    fn render(
        text: &str,
        scale: u8,
        dark: u8,
        light: u8,
        dots: bool,
    ) -> GrayImage {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let width = code.width();
        let quiet = 4_u32;
        let scale = u32::from(scale);
        let side = (u32::try_from(width).unwrap() + 2 * quiet) * scale;
        let mut image = GrayImage::from_pixel(side, side, Luma([light]));
        for (index, color) in code.to_colors().into_iter().enumerate() {
            if color != qrcode::Color::Dark {
                continue;
            }
            let (mx, my) = (index % width, index / width);
            let finder = (my < 7 && (mx < 7 || mx >= width - 7))
                || (mx < 7 && my >= width - 7);
            let (mx, my) =
                (u32::try_from(mx).unwrap(), u32::try_from(my).unwrap());
            for dy in 0..scale {
                for dx in 0..scale {
                    if dots && !finder {
                        let half =
                            f32::from(u8::try_from(scale).unwrap()) / 2.0;
                        let fx = f32::from(u8::try_from(dx).unwrap()) - half;
                        let fy = f32::from(u8::try_from(dy).unwrap()) - half;
                        if fx.hypot(fy) > half * 0.72 {
                            continue;
                        }
                    }
                    image.put_pixel(
                        (mx + quiet) * scale + dx,
                        (my + quiet) * scale + dy,
                        Luma([dark]),
                    );
                }
            }
        }
        image
    }

    fn found(image: &GrayImage) -> bool {
        find(image)
            .and_then(|(url, _)| url)
            .is_some_and(|found| *found == url())
    }

    #[test]
    fn a_failed_camera_falls_back() {
        // Back to the one that gave pictures.
        assert_eq!(fall_back(Some(0), &[2], 2, 3), Some(0));
        // None worked yet: the first one not tried.
        assert_eq!(fall_back(None, &[0], 0, 3), Some(1));
        assert_eq!(fall_back(None, &[0, 1], 1, 3), Some(2));
        // All failed.
        assert_eq!(fall_back(None, &[0, 1, 2], 2, 3), None);
    }

    #[test]
    fn dark_on_light_is_found() {
        assert!(found(&render(&url(), 6, 0, 255, false)));
    }

    #[test]
    fn light_on_dark_is_found() {
        assert!(found(&render(&url(), 6, 255, 0, false)));
    }

    #[test]
    fn light_dots_on_dark_are_found() {
        let dotted = render(&url(), 10, 255, 0, true);
        assert!(found(&dotted));
    }

    #[test]
    fn other_codes_are_ignored() {
        let other = render("https://example.com/not-fido", 6, 0, 255, false);
        let (url, sighting) = find(&other).unwrap();
        assert!(url.is_none());
        // Still marked, in the colour of other codes.
        assert!(!sighting.unwrap().fido);
    }

    #[test]
    fn the_code_read_is_framed_and_marked() {
        let image = render(&url(), 6, 0, 255, false);
        let (_, sighting) = find(&image).unwrap();
        let sighting = sighting.unwrap();
        assert!(sighting.fido);
        let [top_left, top_right, bottom_right, bottom_left] =
            sighting.corners;
        assert!(top_left.0 < top_right.0 && top_left.1 < bottom_left.1);
        assert!(
            bottom_right.0 > bottom_left.0 && bottom_right.1 > top_right.1
        );
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let (x, y) = (top_left.0.max(0.0) as u32, top_left.1.max(0.0) as u32);
        let marked = picture(&image, Some(&sighting));
        assert_eq!(
            *marked.get_pixel(x, y),
            PASSKEY_GREEN,
            "{sighting:?} {}x{}",
            image.width(),
            image.height()
        );
        let plain = picture(&image, None);
        assert_ne!(*plain.get_pixel(x, y), PASSKEY_GREEN);
    }

    #[test]
    fn pictures_come_from_png_and_nothing_else() {
        let image = render(&url(), 6, 0, 255, false);
        let mut png = Vec::new();
        image
            .write_to(&mut std::io::Cursor::new(&mut png), ImageFormat::Png)
            .unwrap();
        assert!(found(&decode_picture(&png).unwrap()));
        assert!(decode_picture(b"FIDO:/not a picture").is_err());
    }
}
