//! The full-screen terminal interface of a passkey request from another
//! device (`--ui tui`): the same steps as the GTK window, a strip of them at
//! the top, the camera's pictures, then a checklist and the end. The unlock,
//! the approval and the choice of passkey are drawn in the same screen: they
//! see `hosted()` and keep its strip at the top.
use super::terminal::{ACCENT, BG, BORDER, CARD, ERROR, INK, MUTED};
use super::{Choice, Progress, StepState};
use anyhow::Context as _;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::{
    cursor::{Hide, Show},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap},
    Frame, Terminal,
};
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const GREEN: Color = Color::Rgb(134, 239, 172);
const LIGHT: Color = Color::Rgb(214, 204, 255);
const SPINNER: [&str; 10] =
    ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const CARD_WIDTH: u16 = 76;

static HOSTED: AtomicBool = AtomicBool::new(false);
// The steps for a dialog drawn in the screen, to keep them at its top.
static STRIP: std::sync::Mutex<Option<Progress>> =
    std::sync::Mutex::new(None);

// A dialog drew over the screen: draw all of it again, not only what
// changed.
static REPAINT: AtomicBool = AtomicBool::new(false);

pub(super) fn repaint_later() {
    REPAINT.store(true, Ordering::SeqCst);
}

/// Whether a request's screen is open: a dialog then draws into it instead
/// of opening and closing a screen of its own.
pub(super) fn hosted() -> bool {
    HOSTED.load(Ordering::SeqCst)
}

/// Draw the steps of the open request at the top of `frame`, for a dialog
/// drawn in its screen. Returns the rows it took.
pub(super) fn draw_hosted_strip(frame: &mut Frame<'_>) -> u16 {
    let progress = STRIP.lock().ok().and_then(|strip| strip.clone());
    let Some(progress) = progress else {
        return 0;
    };
    let area = frame.area();
    if area.height < 22 {
        return 0;
    }
    let width = area.width.saturating_sub(4).min(CARD_WIDTH);
    let strip =
        Rect::new(area.x + (area.width - width) / 2, area.y + 1, width, 2);
    draw_strip(frame, strip, &progress);
    3
}

/// What the screen shows below the strip.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Camera,
    Status,
}

/// The screen of a request, open for its whole length.
pub struct TuiScreen {
    terminal: Terminal<CrosstermBackend<File>>,
    input: File,
    original: libc::termios,
    progress: Progress,
    page: Page,
    hint: String,
    // When the screen opened: the spinner turns with the time, not with
    // how often it is drawn.
    started: Instant,
    cancel: bool,
    // A camera picture drawn with half blocks, when the terminal draws no
    // graphics itself: its width and height in pixels and RGB bytes.
    picture: Option<(u32, u32, Vec<u8>)>,
    // The cells of the picture, for graphics drawn over the screen.
    picture_area: Rect,
    graphics: bool,
    // Kitty graphics through tmux: the picture's id and cells, drawn as
    // Unicode placeholders.
    placeholder: Option<(u8, Rect)>,
    // The cameras, the one in use, what went wrong with the one before,
    // and the line marked in the open list of them.
    cameras: Vec<String>,
    current: usize,
    note: Option<String>,
    chooser: Option<usize>,
    // No picture of this camera yet.
    waiting: bool,
    footer: Option<String>,
}

impl TuiScreen {
    /// Take over the terminal. `hint` is what the camera page says.
    pub fn open(hint: &str) -> anyhow::Result<Self> {
        let input = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/tty")
            .context("the terminal interface needs a controlling terminal")?;
        let output =
            OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        // SAFETY: the termios output points to initialized, writable storage.
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(input.as_raw_fd(), &raw mut original) }
            != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("could not read terminal settings");
        }
        let mut raw = original;
        // SAFETY: raw points to our termios copy; fd is a live terminal.
        unsafe {
            libc::cfmakeraw(&raw mut raw);
        }
        if unsafe {
            libc::tcsetattr(
                input.as_raw_fd(),
                libc::TCSAFLUSH,
                &raw const raw,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("could not set up the terminal");
        }
        let mut screen = Self {
            terminal: match Terminal::new(CrosstermBackend::new(output)) {
                Ok(terminal) => terminal,
                Err(error) => {
                    // SAFETY: the settings read from this same terminal.
                    unsafe {
                        libc::tcsetattr(
                            input.as_raw_fd(),
                            libc::TCSAFLUSH,
                            &raw const original,
                        );
                    }
                    return Err(error.into());
                }
            },
            input,
            original,
            progress: Progress::default(),
            page: Page::Camera,
            hint: hint.to_owned(),
            started: Instant::now(),
            cancel: false,
            picture: None,
            picture_area: Rect::default(),
            graphics: false,
            placeholder: None,
            cameras: Vec::new(),
            current: 0,
            note: None,
            chooser: None,
            waiting: true,
            footer: None,
        };
        execute!(screen.terminal.backend_mut(), EnterAlternateScreen, Hide)?;
        screen.terminal.clear()?;
        HOSTED.store(true, Ordering::SeqCst);
        screen.draw()?;
        Ok(screen)
    }

    /// Show the camera page; `graphics`: pictures are drawn over it by the
    /// terminal (kitty graphics), not with half blocks.
    pub fn camera(&mut self, graphics: bool) {
        self.page = Page::Camera;
        self.graphics = graphics;
        self.picture = None;
        self.placeholder = None;
        self.waiting = true;
        let _ = self.draw();
    }

    /// The cameras to choose from (`c` opens the list), the one in use,
    /// and what went wrong with the one before.
    pub fn set_cameras(
        &mut self,
        cameras: &[String],
        current: usize,
        note: Option<&str>,
    ) {
        self.cameras = cameras.to_vec();
        self.current = current;
        self.note = note.map(str::to_owned);
        self.chooser = None;
        self.picture = None;
        self.placeholder = None;
        self.waiting = true;
        let _ = self.draw();
    }

    /// Whether the camera list covers the picture: graphics drawn over the
    /// screen must make way for it.
    pub fn choosing_camera(&self) -> bool {
        self.chooser.is_some()
    }

    /// A picture was drawn over the screen (kitty graphics): no more
    /// waiting for the camera.
    pub fn drawn(&mut self) {
        self.waiting = false;
    }

    /// The picture `id`, sent with `U=1` (a virtual placement), goes into
    /// the cells `(column, row, width, height)`: placeholders are drawn
    /// there from the next frame on.
    pub fn placeholder(
        &mut self,
        id: u8,
        (x, y, width, height): (u16, u16, u16, u16),
    ) {
        self.placeholder = Some((id, Rect::new(x, y, width, height)));
        self.waiting = false;
    }

    /// Where the picture goes, in cells: column, row, width, height.
    pub fn picture_cells(&self) -> (u16, u16, u16, u16) {
        let area = self.picture_area;
        (area.x, area.y, area.width, area.height)
    }

    /// One camera picture (8-bit RGB), drawn with half blocks. Fails once
    /// the user cancelled.
    pub fn show(
        &mut self,
        width: u32,
        height: u32,
        rgb: &[u8],
    ) -> anyhow::Result<()> {
        if !self.graphics {
            self.picture = Some((width, height, rgb.to_vec()));
            self.waiting = false;
        }
        self.tick()
    }

    /// Show where the request stands.
    pub fn progress(&mut self, progress: &Progress) {
        self.progress = progress.clone();
        if let Ok(mut strip) = STRIP.lock() {
            *strip = Some(progress.clone());
        }
        self.page = Page::Status;
        let _ = self.draw();
    }

    /// Read the keys and redraw. Fails once the user cancelled (`q`,
    /// Escape, Ctrl+C).
    pub fn tick(&mut self) -> anyhow::Result<()> {
        let mut keys = [0_u8; 64];
        loop {
            match self.input.read(&mut keys) {
                Ok(0) => {
                    self.cancel = true;
                    break;
                }
                Ok(count) => {
                    let keys = &keys[..count];
                    if keys.contains(&0x03) {
                        self.cancel = true;
                    } else if let Some(line) = self.chooser {
                        self.choose_camera(keys, line);
                    } else if self.page == Page::Camera
                        && self.cameras.len() > 1
                        && keys.iter().any(|key| matches!(key, b'c' | b'C'))
                    {
                        self.chooser = Some(self.current);
                    } else if keys.iter().any(|key| matches!(key, b'q' | b'Q'))
                        // A lone Escape, not the start of an arrow key.
                        || keys == [0x1b]
                    {
                        self.cancel = true;
                    }
                }
                Err(_) => break,
            }
        }
        self.draw()?;
        anyhow::ensure!(!self.cancel, "cancelled");
        Ok(())
    }

    /// Keys while the camera list is open: arrows (or j/k) move, Enter or
    /// a digit picks, Escape, `q` or `c` closes it.
    fn choose_camera(&mut self, keys: &[u8], line: usize) {
        let last = self.cameras.len().saturating_sub(1);
        let pick = match keys {
            b"\x1b[A" | b"\x1bOA" | b"k" => {
                self.chooser = Some(line.saturating_sub(1));
                None
            }
            b"\x1b[B" | b"\x1bOB" | b"j" => {
                self.chooser = Some((line + 1).min(last));
                None
            }
            b"\r" | b"\n" => Some(line),
            [digit @ b'1'..=b'9'] => {
                let index = usize::from(digit - b'1');
                (index <= last).then_some(index)
            }
            b"\x1b" | b"q" | b"Q" | b"c" | b"C" => {
                self.chooser = None;
                None
            }
            _ => None,
        };
        if let Some(index) = pick {
            self.chooser = None;
            if index != self.current {
                super::request_camera(super::CameraRequest::Pick(index));
            }
        }
    }

    /// Stay for `duration` at most, or until the user presses a key that
    /// cancels, counting down at the bottom.
    pub fn linger(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            self.footer = Some(format!(
                "Closes in {} s · q closes now",
                left.as_secs() + u64::from(left.subsec_nanos() > 0)
            ));
            if self.tick().is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn draw(&mut self) -> anyhow::Result<()> {
        if REPAINT.swap(false, Ordering::SeqCst) {
            self.terminal.clear()?;
        }
        let (progress, page) = (&self.progress, self.page);
        let tick = u64::try_from(self.started.elapsed().as_millis() / 80)
            .unwrap_or(0);
        let camera = Camera {
            hint: &self.hint,
            label: self.cameras.get(self.current).map(String::as_str),
            switchable: self.cameras.len() > 1,
            cameras: &self.cameras,
            chooser: self.chooser,
            note: self.note.as_deref(),
            waiting: self.waiting,
            picture: self.picture.as_ref(),
            placeholder: self.placeholder,
        };
        let footer = self.footer.as_deref();
        let mut picture_area = Rect::default();
        self.terminal.draw(|frame| {
            picture_area =
                draw_screen(frame, progress, page, &camera, footer, tick);
        })?;
        self.picture_area = picture_area;
        Ok(())
    }
}

impl Drop for TuiScreen {
    fn drop(&mut self) {
        HOSTED.store(false, Ordering::SeqCst);
        if let Ok(mut strip) = STRIP.lock() {
            *strip = None;
        }
        let _ =
            execute!(self.terminal.backend_mut(), Show, LeaveAlternateScreen);
        // SAFETY: original belongs to this live terminal. What was typed
        // meanwhile is not for the shell.
        unsafe {
            libc::tcsetattr(
                self.input.as_raw_fd(),
                libc::TCSAFLUSH,
                &raw const self.original,
            );
        }
    }
}

/// The card in the middle of the screen, as tall as there is room for.
fn card_area(area: Rect) -> Rect {
    let width = area.width.saturating_sub(4).min(CARD_WIDTH);
    let height = area.height.saturating_sub(2).min(30);
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

fn card_frame(frame: &mut Frame<'_>, card: Rect, done: Option<bool>) {
    frame.render_widget(Clear, card);
    frame.render_widget(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(match done {
                Some(true) => GREEN,
                Some(false) => ERROR,
                None => BORDER,
            }))
            .style(Style::default().bg(CARD)),
        card,
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                "◇  RBW",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  Passkey via QR code", Style::default().fg(MUTED)),
        ])),
        Rect::new(card.x + 3, card.y + 1, card.width.saturating_sub(6), 1),
    );
}

/// The steps as segments: a bar each, its name below.
fn draw_strip(frame: &mut Frame<'_>, area: Rect, progress: &Progress) {
    let count = u16::try_from(progress.steps.len()).unwrap_or(1).max(1);
    let gap = 2;
    let segment = area.width.saturating_sub(gap * (count - 1)) / count;
    for (index, step) in (0..count).zip(&progress.steps) {
        let x = area.x + index * (segment + gap);
        let (bar, name) = match step.state {
            StepState::Done => (ACCENT, INK),
            StepState::Active => (LIGHT, INK),
            StepState::Failed => (ERROR, ERROR),
            StepState::Todo => (BORDER, MUTED),
        };
        frame.render_widget(
            Paragraph::new("━".repeat(usize::from(segment)))
                .style(Style::default().fg(bar)),
            Rect::new(x, area.y, segment, 1),
        );
        frame.render_widget(
            Paragraph::new(step.short.as_str()).style(
                Style::default().fg(name).add_modifier(
                    if step.state == StepState::Active {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    },
                ),
            ),
            Rect::new(x, area.y + 1, segment, 1),
        );
    }
}

/// Draw the whole screen; returns where the camera picture goes.
/// The list of cameras, over the middle of the picture.
fn draw_camera_list(
    frame: &mut Frame<'_>,
    area: Rect,
    cameras: &[String],
    marked: usize,
) {
    let widest = cameras
        .iter()
        .map(|camera| camera.chars().count())
        .max()
        .unwrap_or(0);
    let width = u16::try_from(widest + 10)
        .unwrap_or(u16::MAX)
        .max(30)
        .min(area.width);
    let height = u16::try_from(cameras.len() + 4)
        .unwrap_or(u16::MAX)
        .min(area.height);
    if width < 12 || height < 5 {
        return;
    }
    let list = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, list);
    frame.render_widget(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(ACCENT))
            .title(" Camera ")
            .style(Style::default().bg(CARD)),
        list,
    );
    let mut lines: Vec<Line<'_>> = cameras
        .iter()
        .enumerate()
        .map(|(index, camera)| {
            let number = if index < 9 {
                format!("{} ", index + 1)
            } else {
                "  ".to_owned()
            };
            if index == marked {
                Line::styled(
                    format!("› {number}{camera}"),
                    Style::default().fg(LIGHT).add_modifier(Modifier::BOLD),
                )
            } else {
                Line::styled(
                    format!("  {number}{camera}"),
                    Style::default().fg(INK),
                )
            }
        })
        .collect();
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "↑/↓ · Enter uses it · Esc closes",
        Style::default().fg(MUTED),
    ));
    frame.render_widget(
        Paragraph::new(lines),
        Rect::new(
            list.x + 2,
            list.y + 1,
            list.width.saturating_sub(4),
            list.height.saturating_sub(2),
        ),
    );
}

/// What the camera page shows.
struct Camera<'a> {
    hint: &'a str,
    label: Option<&'a str>,
    switchable: bool,
    cameras: &'a [String],
    // The open list of cameras: the line marked.
    chooser: Option<usize>,
    // What went wrong with the camera before.
    note: Option<&'a str>,
    // No picture yet: says the camera is starting.
    waiting: bool,
    // Drawn with half blocks.
    picture: Option<&'a (u32, u32, Vec<u8>)>,
    // Drawn by the terminal, from placeholders.
    placeholder: Option<(u8, Rect)>,
}

fn draw_screen(
    frame: &mut Frame<'_>,
    progress: &Progress,
    page: Page,
    camera: &Camera<'_>,
    footer: Option<&str>,
    tick: u64,
) -> Rect {
    let area = frame.area();
    frame
        .render_widget(Block::default().style(Style::default().bg(BG)), area);
    let card = card_area(area);
    if card.width < 24 || card.height < 10 {
        frame.render_widget(
            Paragraph::new("The terminal is too small. q cancels.")
                .style(Style::default().fg(MUTED)),
            area,
        );
        return Rect::default();
    }
    let done = progress.outcome;
    card_frame(frame, card, done);
    let inner = Rect::new(
        card.x + 3,
        card.y + 3,
        card.width.saturating_sub(6),
        card.height.saturating_sub(5),
    );
    let footer_area = Rect::new(inner.x, card.bottom() - 2, inner.width, 1);
    let mut picture_area = Rect::default();
    match (page, done) {
        (Page::Camera, _) => {
            let mut top = inner.y;
            if !progress.steps.is_empty() {
                draw_strip(
                    frame,
                    Rect::new(inner.x, top, inner.width, 2),
                    progress,
                );
                top += 3;
            }
            let (line, color) =
                camera.note.map_or((camera.hint, INK), |note| (note, ERROR));
            frame.render_widget(
                Paragraph::new(line)
                    .style(Style::default().fg(color))
                    .wrap(Wrap { trim: true }),
                Rect::new(inner.x, top, inner.width, 1),
            );
            top += 2;
            picture_area = Rect::new(
                inner.x,
                top,
                inner.width,
                footer_area.y.saturating_sub(top + 1),
            );
            if camera.waiting {
                let label = camera.label.map_or_else(
                    || "Starting the camera\u{2026}".to_owned(),
                    |label| format!("Starting {label}\u{2026}"),
                );
                let spinner = SPINNER
                    [usize::try_from(tick).unwrap_or(0) % SPINNER.len()];
                let middle = picture_area.y + picture_area.height / 2;
                frame.render_widget(
                    Paragraph::new(format!("{spinner}  {label}"))
                        .style(Style::default().fg(MUTED))
                        .alignment(ratatui::layout::Alignment::Center),
                    Rect::new(
                        picture_area.x,
                        middle.min(picture_area.bottom().saturating_sub(1)),
                        picture_area.width,
                        u16::from(picture_area.height > 0),
                    ),
                );
            }
            if let Some((id, cells)) = camera.placeholder {
                super::placeholder::draw(
                    frame.buffer_mut(),
                    id,
                    cells.intersection(picture_area),
                );
            }
            if let Some((width, height, rgb)) = camera.picture {
                frame.render_widget(
                    Paragraph::new(half_blocks(
                        *width,
                        *height,
                        rgb,
                        picture_area.width,
                        picture_area.height,
                    )),
                    picture_area,
                );
            }
            let mut keys = String::new();
            if let Some(label) = camera.label {
                keys.push_str(label);
                keys.push_str(" · ");
            }
            if camera.switchable {
                keys.push_str("c chooses the camera · ");
            }
            keys.push_str("q cancels");
            frame.render_widget(
                Paragraph::new(keys).style(Style::default().fg(MUTED)),
                footer_area,
            );
            if let Some(line) = camera.chooser {
                draw_camera_list(frame, picture_area, camera.cameras, line);
            }
        }
        (Page::Status, Some(true)) => {
            let lines = vec![
                Line::styled(
                    "✓",
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                ),
                Line::raw(""),
                Line::styled(
                    progress.title.as_str(),
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                ),
                Line::raw(""),
                Line::styled(
                    progress.detail.as_str(),
                    Style::default().fg(INK),
                ),
            ];
            let height = 7.min(inner.height);
            frame.render_widget(
                Paragraph::new(lines)
                    .alignment(ratatui::layout::Alignment::Center)
                    .wrap(Wrap { trim: true }),
                Rect::new(
                    inner.x,
                    inner.y + inner.height.saturating_sub(height) / 2,
                    inner.width,
                    height,
                ),
            );
            frame.render_widget(
                Paragraph::new(footer.unwrap_or_default())
                    .style(Style::default().fg(MUTED)),
                footer_area,
            );
        }
        (Page::Status, _) => {
            let mut lines = vec![Line::styled(
                progress.title.as_str(),
                Style::default().fg(INK).add_modifier(Modifier::BOLD),
            )];
            if !progress.subtitle.is_empty() {
                lines.push(Line::styled(
                    progress.subtitle.as_str(),
                    Style::default().fg(MUTED),
                ));
            }
            lines.push(Line::raw(""));
            for step in &progress.steps {
                let (mark, color) = match step.state {
                    StepState::Done => ("✓", GREEN),
                    StepState::Failed => ("✗", ERROR),
                    StepState::Active => (
                        SPINNER[usize::try_from(tick).unwrap_or(0)
                            % SPINNER.len()],
                        ACCENT,
                    ),
                    StepState::Todo => ("○", MUTED),
                };
                let label = match step.state {
                    StepState::Todo => Style::default().fg(MUTED),
                    StepState::Active => {
                        Style::default().fg(INK).add_modifier(Modifier::BOLD)
                    }
                    StepState::Done | StepState::Failed => {
                        Style::default().fg(INK)
                    }
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{mark}  "),
                        Style::default().fg(color),
                    ),
                    Span::styled(step.label.as_str(), label),
                ]));
                if let Some(detail) = &step.detail {
                    lines.push(Line::styled(
                        format!("   {detail}"),
                        Style::default().fg(MUTED),
                    ));
                }
            }
            if done == Some(false) && !progress.detail.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::styled(
                    progress.detail.as_str(),
                    Style::default().fg(ERROR),
                ));
            }
            frame.render_widget(
                Paragraph::new(lines).wrap(Wrap { trim: false }),
                Rect::new(
                    inner.x,
                    inner.y,
                    inner.width,
                    footer_area.y.saturating_sub(inner.y + 1),
                ),
            );
            frame.render_widget(
                Paragraph::new(footer.unwrap_or_else(|| {
                    if done.is_some() {
                        "q closes"
                    } else {
                        "q cancels"
                    }
                }))
                .style(Style::default().fg(MUTED)),
                footer_area,
            );
        }
    }
    picture_area
}

/// A picture as rows of half blocks (two pixels per cell, one above the
/// other), fitted into `columns` × `rows` cells with its aspect kept.
fn half_blocks(
    width: u32,
    height: u32,
    rgb: &[u8],
    columns: u16,
    rows: u16,
) -> Vec<Line<'static>> {
    if width == 0 || height == 0 || columns == 0 || rows == 0 {
        return Vec::new();
    }
    let (width, height) = (u64::from(width), u64::from(height));
    // A cell is about twice as tall as wide: one cell is two pixel rows.
    let (columns_u, pixel_rows) = (u64::from(columns), u64::from(rows) * 2);
    let (out_width, out_height) = if width * pixel_rows > height * columns_u {
        (columns_u, (height * columns_u / width).max(1))
    } else {
        ((width * pixel_rows / height).max(1), pixel_rows)
    };
    let pad = usize::try_from((columns_u - out_width) / 2).unwrap_or(0);
    let pixel = |x: u64, y: u64| -> Color {
        let source_x = (x * width / out_width).min(width - 1);
        let source_y = (y * height / out_height).min(height - 1);
        let at = usize::try_from((source_y * width + source_x) * 3)
            .unwrap_or(usize::MAX);
        match rgb.get(at..at + 3) {
            Some(&[r, g, b]) => Color::Rgb(r, g, b),
            _ => BG,
        }
    };
    (0..out_height.div_ceil(2))
        .map(|row| {
            let mut spans = vec![Span::raw(" ".repeat(pad))];
            spans.extend((0..out_width).map(|x| {
                let top = pixel(x, row * 2);
                let bottom = if row * 2 + 1 < out_height {
                    pixel(x, row * 2 + 1)
                } else {
                    CARD
                };
                Span::styled("▀", Style::default().fg(top).bg(bottom))
            }));
            Line::from(spans)
        })
        .collect()
}

/// Ask which of `choices` to use, in the open screen. Arrows or j/k move,
/// Enter picks, a digit picks that line, Escape or q cancels.
pub(super) fn choose(
    heading: &str,
    choices: &[Choice],
) -> anyhow::Result<usize> {
    let chosen = choose_here(heading, choices);
    repaint_later();
    chosen
}

fn choose_here(heading: &str, choices: &[Choice]) -> anyhow::Result<usize> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/tty")
        .context("there is no terminal to ask on")?;
    let output = OpenOptions::new().write(true).open("/dev/tty")?;
    let mut terminal = Terminal::new(CrosstermBackend::new(output))?;
    terminal.clear()?;
    let mut selected = 0_usize;
    loop {
        terminal.draw(|frame| {
            let top = draw_hosted_strip(frame);
            let area = frame.area();
            let mut card = card_area(area);
            card.y = card.y.max(area.y + top);
            card.height =
                card.height.min(area.bottom().saturating_sub(card.y));
            card_frame(frame, card, None);
            let mut lines = vec![
                Line::styled(
                    "Choose a passkey",
                    Style::default().fg(INK).add_modifier(Modifier::BOLD),
                ),
                Line::styled(heading, Style::default().fg(MUTED)),
                Line::raw(""),
            ];
            for (index, choice) in choices.iter().enumerate() {
                let current = index == selected;
                let style = if current {
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(INK)
                };
                lines.push(Line::from(vec![
                    Span::styled(if current { "› " } else { "  " }, style),
                    Span::styled(
                        format!("{}  {}", index + 1, choice.title),
                        style,
                    ),
                ]));
                if let Some(detail) = &choice.detail {
                    lines.push(Line::styled(
                        format!("     {detail}"),
                        Style::default().fg(MUTED),
                    ));
                }
            }
            frame.render_widget(
                Paragraph::new(lines).wrap(Wrap { trim: false }),
                Rect::new(
                    card.x + 3,
                    card.y + 3,
                    card.width.saturating_sub(6),
                    card.height.saturating_sub(5),
                ),
            );
            frame.render_widget(
                Paragraph::new("↑/↓ choose · Enter uses it · q cancels")
                    .style(Style::default().fg(MUTED)),
                Rect::new(
                    card.x + 3,
                    card.bottom().saturating_sub(2),
                    card.width.saturating_sub(6),
                    1,
                ),
            );
        })?;
        let mut keys = [0_u8; 16];
        let count = match input.read(&mut keys) {
            Ok(0) => anyhow::bail!("passkey choice cancelled"),
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(16));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        match &keys[..count] {
            b"\x1b" | b"q" | b"Q" | b"\x03" => {
                anyhow::bail!("passkey choice cancelled")
            }
            b"\r" | b"\n" => return Ok(selected),
            b"\x1b[A" | b"\x1bOA" | b"k" => {
                selected = selected.saturating_sub(1);
            }
            b"\x1b[B" | b"\x1bOB" | b"j" => {
                selected = (selected + 1).min(choices.len() - 1);
            }
            [digit @ b'1'..=b'9'] => {
                let index = usize::from(digit - b'1');
                if index < choices.len() {
                    return Ok(index);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn steps() -> Progress {
        let step =
            |short: &str, label: &str, state| super::super::ProgressStep {
                short: short.to_owned(),
                label: label.to_owned(),
                detail: None,
                state,
            };
        Progress {
            steps: vec![
                step("Unlock", "Vault unlocked", StepState::Done),
                step("Scan", "QR code read", StepState::Done),
                step("Connect", "Connected", StepState::Done),
                step(
                    "Approve",
                    "Waiting for your approval",
                    StepState::Active,
                ),
                step("Sign", "Sign with your passkey", StepState::Todo),
            ],
            title: "Signing in on the other device".to_owned(),
            subtitle: "example.org · Example (alice)".to_owned(),
            outcome: None,
            detail: String::new(),
        }
    }

    fn text(terminal: &Terminal<TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        buffer
            .content()
            .chunks(usize::from(buffer.area.width))
            .map(|row| {
                row.iter()
                    .map(ratatui::buffer::Cell::symbol)
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn status_page_shows_steps_and_checklist() {
        let mut terminal = Terminal::new(TestBackend::new(90, 30)).unwrap();
        terminal
            .draw(|frame| {
                draw_screen(
                    frame,
                    &steps(),
                    Page::Status,
                    &camera("", None),
                    None,
                    0,
                );
            })
            .unwrap();
        let text = text(&terminal);
        assert!(text.contains("Signing in on the other device"));
        assert!(text.contains("✓  Vault unlocked"));
        assert!(text.contains("Waiting for your approval"));
        assert!(text.contains("○  Sign with your passkey"));
    }

    #[test]
    fn camera_page_keeps_the_strip_and_fits_the_picture() {
        let mut terminal = Terminal::new(TestBackend::new(90, 30)).unwrap();
        let picture = (64, 36, vec![200; 64 * 36 * 3]);
        let mut area = Rect::default();
        let mut shown = camera("Hold the QR code up", Some(&picture));
        shown.label = Some("Front camera (/dev/video0)");
        shown.switchable = true;
        terminal
            .draw(|frame| {
                area = draw_screen(
                    frame,
                    &steps(),
                    Page::Camera,
                    &shown,
                    None,
                    0,
                );
            })
            .unwrap();
        let text = text(&terminal);
        assert!(text.contains("Approve"));
        assert!(text.contains("Hold the QR code up"));
        assert!(text.contains("▀"));
        assert!(text.contains(
            "Front camera (/dev/video0) · c chooses the camera · q cancels"
        ));
        assert!(area.width > 0 && area.height > 0);
    }

    #[test]
    fn the_camera_page_says_it_waits_for_the_first_picture() {
        let mut terminal = Terminal::new(TestBackend::new(90, 30)).unwrap();
        let mut shown = camera("hint", None);
        shown.label = Some("Desk camera (/dev/video2)");
        terminal
            .draw(|frame| {
                draw_screen(frame, &steps(), Page::Camera, &shown, None, 0);
            })
            .unwrap();
        assert!(
            text(&terminal).contains("Starting Desk camera (/dev/video2)")
        );
    }

    #[test]
    fn placeholders_stay_inside_the_picture() {
        let mut terminal = Terminal::new(TestBackend::new(90, 30)).unwrap();
        let mut shown = camera("hint", None);
        shown.placeholder = Some((40, Rect::new(0, 0, 200, 200)));
        let mut area = Rect::default();
        terminal
            .draw(|frame| {
                area = draw_screen(
                    frame,
                    &steps(),
                    Page::Camera,
                    &shown,
                    None,
                    0,
                );
            })
            .unwrap();
        let buffer = terminal.backend().buffer();
        assert!(buffer[(area.x, area.y)].symbol().starts_with('\u{10EEEE}'));
        assert!(!buffer[(0, 0)].symbol().starts_with('\u{10EEEE}'));
    }

    fn camera<'a>(
        hint: &'a str,
        picture: Option<&'a (u32, u32, Vec<u8>)>,
    ) -> Camera<'a> {
        Camera {
            hint,
            label: None,
            switchable: false,
            cameras: &[],
            chooser: None,
            note: None,
            waiting: picture.is_none(),
            picture,
            placeholder: None,
        }
    }

    #[test]
    fn the_camera_list_marks_a_line_and_a_failure_is_said() {
        let mut terminal = Terminal::new(TestBackend::new(90, 30)).unwrap();
        let cameras = [
            "Insta360 Link (/dev/video0)".to_owned(),
            "Desk camera (/dev/video4)".to_owned(),
        ];
        let mut shown = camera("hint", None);
        shown.cameras = &cameras;
        shown.chooser = Some(1);
        shown.note = Some("Desk camera (/dev/video4) gave no picture");
        terminal
            .draw(|frame| {
                draw_screen(frame, &steps(), Page::Camera, &shown, None, 0);
            })
            .unwrap();
        let text = text(&terminal);
        assert!(text.contains("1 Insta360 Link (/dev/video0)"));
        assert!(text.contains("› 2 Desk camera (/dev/video4)"));
        assert!(text.contains("gave no picture"));
    }

    #[test]
    fn tiny_screens_do_not_panic() {
        for (width, height) in [(1, 1), (10, 5), (30, 12), (200, 8)] {
            let mut terminal =
                Terminal::new(TestBackend::new(width, height)).unwrap();
            for page in [Page::Camera, Page::Status] {
                terminal
                    .draw(|frame| {
                        draw_screen(
                            frame,
                            &steps(),
                            page,
                            &camera("hint", Some(&(4, 4, vec![0; 48]))),
                            None,
                            3,
                        );
                    })
                    .unwrap();
            }
        }
    }
}
