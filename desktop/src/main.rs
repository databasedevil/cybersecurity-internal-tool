#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod bridge;
#[cfg(feature = "standalone")]
mod runtime;
use bridge::{Request, Source};
use eframe::egui::{self, Color32 as Color, RichText, Ui};
use serde_json::Value;
use std::{path::Path, thread, time::Duration};

const MINT: Color = Color::from_rgb(111, 230, 190);
const INK: Color = Color::from_rgb(17, 20, 24);
const PANEL: Color = Color::from_rgb(28, 33, 39);
const ERROR: Color = Color::from_rgb(255, 151, 143);

fn main() -> eframe::Result {
    #[cfg(feature = "standalone")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--self-test")
    {
        let result = thread::spawn(bridge::self_test).join();
        runtime::cleanup();
        std::process::exit(if matches!(result, Ok(Ok(()))) { 0 } else { 1 });
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100., 800.])
            .with_min_inner_size([440., 480.]),
        ..Default::default()
    };
    eframe::run_native(
        "Artifact Fetcher",
        options,
        Box::new(|cc| {
            let mut v = egui::Visuals::dark();
            v.panel_fill = INK;
            v.extreme_bg_color = INK;
            v.selection.bg_fill = Color::from_rgb(34, 85, 74);
            v.selection.stroke.color = MINT;
            v.widgets.noninteractive.fg_stroke.color = Color::from_gray(212);
            cc.egui_ctx.set_visuals(v);
            cc.egui_ctx.style_mut(|s| {
                s.spacing.item_spacing = egui::vec2(10., 8.);
                s.spacing.button_padding = egui::vec2(12., 7.);
                s.text_styles.get_mut(&egui::TextStyle::Body).unwrap().size = 15.;
                s.text_styles
                    .get_mut(&egui::TextStyle::Button)
                    .unwrap()
                    .size = 15.;
            });
            let mut app = App::default();
            #[cfg(not(feature = "standalone"))]
            {
                let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
                app.req.config = root.join("sources.example.json").display().to_string();
                app.req.workspace = root.join("workspace").display().to_string();
            }
            #[cfg(feature = "standalone")]
            if let Err(err) = initialize_data(&mut app.req) {
                app.config_error = Some(format!("Cannot initialize user data: {err}"));
                return Ok(Box::new(app));
            }
            app.start(Job::Reload);
            Ok(Box::new(app))
        }),
    )
}

#[cfg(feature = "standalone")]
fn initialize_data(req: &mut Request) -> std::io::Result<()> {
    use std::{
        fs,
        io::{Error, ErrorKind, Write},
        path::PathBuf,
    };
    let data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "LOCALAPPDATA must be an absolute path",
            )
        })?
        .join("ArtifactFetcher");
    let config = data.join("sources.json");
    req.config = config.display().to_string();
    req.workspace = data.join("workspace").display().to_string();
    fs::create_dir_all(&data)?;
    match fs::File::create_new(config) {
        Ok(mut file) => file.write_all(include_bytes!("../../sources.example.json")),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(all(feature = "standalone", not(test)))]
impl Drop for App {
    fn drop(&mut self) {
        // The worker may still be extracting or running the CLI when the window closes.
        if let Some((_, worker)) = self.worker.take() {
            let _ = worker.join();
        }
        runtime::cleanup();
    }
}

#[derive(Clone, Copy)]
enum Job {
    Reload,
    History,
    Fetch,
}
struct Output {
    sources: Option<Result<Vec<Source>, String>>,
    fetched: Option<Result<Value, String>>,
    history: Result<Vec<Value>, String>,
}

#[derive(Default)]
struct App {
    req: Request,
    sources: Vec<Source>,
    release: bool,
    audit: bool,
    rows: Vec<Value>,
    config_error: Option<String>,
    history_error: Option<String>,
    result: Option<Result<Value, String>>,
    worker: Option<(Job, thread::JoinHandle<Output>)>,
}

impl App {
    fn select(&mut self, source: String) {
        self.req = Request {
            config_sha256: self
                .sources
                .iter()
                .find(|s| s.alias == source)
                .map(|s| s.config_sha256.clone())
                .unwrap_or_default(),
            source,
            config: self.req.config.clone(),
            workspace: self.req.workspace.clone(),
            ..Default::default()
        };
        self.release = false;
        self.result = None;
    }
    fn load_sources(&mut self, list: Vec<Source>) {
        self.sources = list;
        self.select(
            self.sources
                .first()
                .map(|s| s.alias.clone())
                .unwrap_or_default(),
        );
        self.config_error = self
            .sources
            .is_empty()
            .then(|| "No sources in this configuration.".into());
    }
    fn start(&mut self, job: Job) {
        if self.worker.is_some() {
            return;
        }
        if matches!(job, Job::Reload) {
            self.sources.clear();
            self.select(String::new());
            self.config_error = None;
        }
        if matches!(job, Job::Fetch) {
            let digest = &self.req.config_sha256;
            if digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                || !self
                    .sources
                    .iter()
                    .any(|s| s.alias == self.req.source && s.config_sha256 == *digest)
            {
                self.result = Some(Err(
                    "Reload the source configuration before fetching.".into()
                ));
                return;
            }
            self.result = None
        }
        self.history_error = None;
        self.rows.clear();
        let req = self.req.clone();
        self.worker = Some((
            job,
            thread::spawn(move || {
                let workspace = req.workspace.clone();
                Output {
                    sources: matches!(job, Job::Reload).then(|| bridge::sources(&req.config)),
                    fetched: matches!(job, Job::Fetch).then(|| bridge::fetch(req)),
                    history: bridge::history(&workspace),
                }
            }),
        ));
    }
    fn poll(&mut self, ctx: &egui::Context) {
        let Some((_, handle)) = &self.worker else {
            return;
        };
        if !handle.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        let (_, handle) = self.worker.take().unwrap();
        let Ok(out) = handle.join() else {
            self.result = Some(Err(
                "Background task stopped unexpectedly. Reload to check the workspace.".into(),
            ));
            self.history_error = Some("History unavailable. Refresh to retry.".into());
            return;
        };
        match out.sources {
            Some(Ok(list)) => self.load_sources(list),
            Some(Err(e)) => self.config_error = Some(e),
            None => {}
        }
        if out.fetched.is_some() {
            self.result = out.fetched
        }
        match out.history {
            Ok(rows) => self.rows = rows,
            Err(e) => self.history_error = Some(e),
        }
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        section(ui, "CONNECTIONS");
        for config in [true, false] {
            let (title, path) = if config {
                ("Source configuration", &self.req.config)
            } else {
                ("Workspace", &self.req.workspace)
            };
            ui.label(RichText::new(title).strong());
            let name = Path::new(path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            if ui
                .add_sized(
                    [ui.available_width(), 34.],
                    egui::Button::new(format!("Browse   /   {name}")).truncate(),
                )
                .on_hover_text(path)
                .clicked()
            {
                let dialog = rfd::FileDialog::new();
                let picked = if config {
                    dialog.add_filter("JSON", &["json"]).pick_file()
                } else {
                    dialog.pick_folder()
                };
                if let Some(p) = picked {
                    if config {
                        self.req.config = p.display().to_string();
                        self.start(Job::Reload)
                    } else {
                        self.req.workspace = p.display().to_string();
                        self.result = None;
                        self.start(Job::History)
                    }
                    return;
                }
            }
            ui.add(egui::Label::new(RichText::new(path).small().weak()).wrap());
        }
        ui.add_space(10.);
        ui.separator();
        ui.horizontal(|ui| {
            section(ui, "SOURCES");
            if ui.button("Reload").clicked() {
                self.start(Job::Reload)
            }
        });
        if let Some(e) = &self.config_error {
            ui.colored_label(ERROR, e);
        }
        let mut chosen = None;
        for s in &self.sources {
            let selected = self.req.source == s.alias;
            let label = format!("{}    /    {}", s.kind.to_uppercase(), s.alias);
            if ui
                .add_sized(
                    [ui.available_width(), 38.],
                    egui::Button::new(RichText::new(label).color(if selected {
                        MINT
                    } else {
                        Color::LIGHT_GRAY
                    }))
                    .selected(selected)
                    .truncate(),
                )
                .on_hover_text(format!("{}\n{}", s.alias, s.url))
                .clicked()
                && !selected
            {
                chosen = Some(s.alias.clone())
            }
        }
        if let Some(alias) = chosen {
            self.select(alias);
            self.audit = false
        }
    }

    fn form(&mut self, ui: &mut Ui) {
        let Some(s) = self.sources.iter().find(|s| s.alias == self.req.source) else {
            ui.label("Choose a trusted source configuration to begin.");
            return;
        };
        let kind = s.kind.as_str();
        ui.label(RichText::new(&s.alias).size(23.).strong());
        ui.add(egui::Label::new(RichText::new(&s.url).monospace().color(MINT)).wrap());
        ui.add_space(8.);
        let before = self.release;
        if matches!(kind, "github" | "gitlab") {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.release, false, "Repository file");
                ui.selectable_value(&mut self.release, true, "Release asset");
            });
        }
        let r = &mut self.req;
        let mut changed = before != self.release;
        if changed {
            r.path.clear();
            r.asset.clear();
            r.sha256.clear();
            r.reference.clear();
        }
        if kind != "raw" {
            changed |= field(
                ui,
                if self.release {
                    "Release tag"
                } else {
                    "Tag or full commit SHA"
                },
                &mut r.reference,
                "v1.2.3",
            );
            changed |= if self.release {
                field(ui, "Asset filename", &mut r.asset, "package.zip")
            } else {
                field(ui, "Repository path", &mut r.path, "rules/default.yaml")
            };
        }
        let required = self.release || kind == "raw";
        changed |= field(
            ui,
            if required {
                "Expected SHA-256   /   Required"
            } else {
                "Expected SHA-256   /   Optional"
            },
            &mut r.sha256,
            "64 hexadecimal characters",
        );
        changed |= field(
            ui,
            "Token environment variable   /   Optional",
            &mut r.token_env,
            "Variable name only, never paste a token",
        );
        if changed {
            self.result = None
        }
        let issue = validate(r, kind, self.release);
        ui.add_space(6.);
        if ui
            .add_enabled(
                issue.is_none(),
                egui::Button::new(RichText::new("Fetch artifact").strong().color(INK))
                    .fill(MINT)
                    .min_size(egui::vec2(160., 40.)),
            )
            .clicked()
        {
            self.start(Job::Fetch)
        }
        if let Some(msg) = issue {
            ui.weak(msg);
        }
        if let Some(result) = &self.result {
            ui.separator();
            match result {
                Ok(v) => {
                    section(ui, "STAGED");
                    summary(ui, v);
                }
                Err(e) => {
                    ui.colored_label(ERROR, e);
                }
            }
        }
    }
    fn history(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.heading(format!("Audit history  /  {}", self.rows.len()));
            if ui.button("Refresh").clicked() {
                self.start(Job::History)
            }
        });
        if let Some(e) = &self.history_error {
            ui.colored_label(ERROR, e);
        } else if self.rows.is_empty() && self.worker.is_none() {
            ui.weak("No staged artifacts recorded in this workspace.");
        }
        for (i, row) in self.rows.iter().enumerate() {
            ui.separator();
            let title = format!(
                "{}    /    {}",
                row["source"].as_str().unwrap_or("?"),
                row["fetchedAt"].as_str().unwrap_or("?")
            );
            egui::CollapsingHeader::new(title)
                .id_salt((i, row["id"].as_str()))
                .show(ui, |ui| {
                    summary(ui, row);
                    if let Ok(json) = serde_json::to_string_pretty(row) {
                        ui.add(
                            egui::Label::new(RichText::new(json).monospace())
                                .wrap()
                                .selectable(true),
                        );
                    }
                });
        }
    }
}

fn validate(r: &Request, kind: &str, release: bool) -> Option<&'static str> {
    if kind != "raw"
        && (r.reference.trim().is_empty()
            || if release {
                r.asset.trim().is_empty()
            } else {
                r.path.trim().is_empty()
            })
    {
        return Some("Enter a reference and file name or path.");
    }
    if (release || kind == "raw" || !r.sha256.is_empty())
        && (r.sha256.len() != 64 || !r.sha256.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Some("Enter a valid 64-character SHA-256 digest.");
    }
    if !r.token_env.is_empty()
        && !r
            .token_env
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
    {
        return Some("Use an environment variable name only.");
    }
    None
}
fn section(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).size(12.).strong().color(MINT));
}
fn field(ui: &mut Ui, title: &str, value: &mut String, hint: &str) -> bool {
    ui.label(title);
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .margin(9)
            .desired_width(f32::INFINITY),
    )
    .changed()
}
fn summary(ui: &mut Ui, v: &Value) {
    if v["sha256Verified"] == true {
        ui.colored_label(MINT, "SHA-256 verified");
    } else {
        ui.label("SHA-256 match unconfirmed");
    }
    for key in ["localPath", "sha256"] {
        if let Some(text) = v[key].as_str() {
            ui.add(
                egui::Label::new(RichText::new(text).monospace())
                    .wrap()
                    .selectable(true),
            );
        }
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll(ctx);
        let wide = ctx.screen_rect().width() >= 820.;
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::new().fill(PANEL).inner_margin(16))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Artifact Fetcher").size(21.).strong());
                    ui.separator();
                    ui.selectable_value(&mut self.audit, false, "Fetch");
                    ui.selectable_value(&mut self.audit, true, "History");
                    if let Some((job, _)) = &self.worker {
                        ui.spinner();
                        ui.colored_label(
                            MINT,
                            match job {
                                Job::Fetch => "Fetching and checking integrity...",
                                Job::Reload => "Loading sources...",
                                Job::History => "Reading history...",
                            },
                        );
                    }
                });
            });
        if wide {
            egui::SidePanel::left("sources")
                .resizable(false)
                .exact_width(275.)
                .frame(egui::Frame::new().fill(PANEL).inner_margin(18))
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add_enabled_ui(self.worker.is_none(), |ui| self.sidebar(ui));
                    });
                });
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(INK)
                    .inner_margin(if wide { 28 } else { 14 }),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(self.audit)
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(840.));
                        if !wide {
                            ui.collapsing("Sources and workspace", |ui| {
                                ui.add_enabled_ui(self.worker.is_none(), |ui| self.sidebar(ui));
                            });
                        }
                        egui::Frame::new()
                            .fill(PANEL)
                            .corner_radius(12)
                            .inner_margin(20)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.add_enabled_ui(self.worker.is_none(), |ui| {
                                    if self.audit {
                                        self.history(ui)
                                    } else {
                                        self.form(ui)
                                    }
                                });
                            });
                    });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reload_and_selection_bind_fetch_to_the_loaded_digest() {
        let source = |alias: &str, digest: &str| Source {
            alias: alias.into(),
            kind: "raw".into(),
            url: "https://example.invalid".into(),
            config_sha256: digest.repeat(64),
        };
        let mut app = App::default();
        app.load_sources(vec![source("one", "a"), source("two", "b")]);
        assert_eq!(app.req.source, "one");
        assert_eq!(app.req.config_sha256, "a".repeat(64));
        app.select("two".into());
        assert_eq!(app.req.config_sha256, "b".repeat(64));
        app.req.token_env = "PRIVATE_TOKEN".into();
        app.load_sources(vec![source("two", "c")]);
        assert!(app.req.token_env.is_empty());
        assert_eq!(app.req.config_sha256, "c".repeat(64));
        app.req.config_sha256 = "b".repeat(64);
        app.start(Job::Fetch);
        assert!(app.worker.is_none() && matches!(app.result, Some(Err(_))));
        app.load_sources(vec![source("two", "")]);
        app.start(Job::Fetch);
        assert!(app.worker.is_none() && matches!(app.result, Some(Err(_))));
    }
    #[test]
    fn changing_source_clears_sensitive_and_artifact_fields() {
        let mut app = App::default();
        app.req.workspace = "workspace".into();
        app.req.token_env = "PRIVATE_TOKEN".into();
        app.req.asset = "old.zip".into();
        app.release = true;
        app.result = Some(Err("old".into()));
        app.select("new".into());
        assert_eq!(app.req.workspace, "workspace");
        assert!(
            app.req.asset.is_empty()
                && app.req.token_env.is_empty()
                && !app.release
                && app.result.is_none()
        );
    }
    #[test]
    fn checksum_rules_follow_mode() {
        let mut r = Request {
            reference: "v1".into(),
            path: "file".into(),
            ..Default::default()
        };
        assert!(validate(&r, "git", false).is_none());
        r.path.clear();
        r.asset = "file".into();
        assert!(validate(&r, "github", true).is_some());
        assert!(validate(&Request::default(), "raw", false).is_some());
        r.sha256 = "a".repeat(64);
        assert!(validate(&r, "github", true).is_none());
        r.token_env = "invalid name".into();
        assert!(validate(&r, "github", true).is_some());
    }
}
