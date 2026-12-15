#![windows_subsystem = "windows"]
#[cfg(test)]
mod gui_tests;
mod ui;

use aips::{
    archive::{Archive, Session, Source},
    cases::{Filter, Review},
};
use anyhow::{Context, Result};
use eframe::egui::{self, ViewportCommand};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};

fn main() {
    if let Err(err) = start() {
        eprintln!("{err:#}");
        rfd::MessageDialog::new()
            .set_title("AIPS")
            .set_level(rfd::MessageLevel::Error)
            .set_description(format!("{err:#}"))
            .show();
    }
}

fn start() -> Result<()> {
    let root = std::env::current_exe()?
        .parent()
        .context("실행 파일 위치 오류")?
        .to_owned();
    #[cfg(target_os = "linux")]
    let root = if root.ends_with("build-d-work") {
        root.parent().context("프로젝트 위치 오류")?.to_owned()
    } else {
        root
    };
    let folder = PathBuf::from(
        std::env::var_os("LOCALAPPDATA").context("Windows 사용자 폴더를 확인하세요.")?,
    )
    .join("AIPS/review");
    let archive = Archive { root, folder };
    let sources = archive.list()?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240., 810.])
            .with_min_inner_size([960., 620.]),
        ..Default::default()
    };
    eframe::run_native(
        "AIPS  ·  경고 검토",
        options,
        Box::new(move |cc| {
            ui::theme(&cc.egui_ctx)?;
            let mut app = App {
                archive,
                sources,
                view: None,
                loading: None,
                notice: None,
            };
            app.load(app.sources[0].1.clone(), &cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("창을 열 수 없습니다. {e}"))
}

struct App {
    archive: Archive,
    sources: Vec<(String, Source)>,
    view: Option<View>,
    loading: Option<Receiver<Result<View>>>,
    notice: Option<(Instant, String)>,
}

struct View {
    session: Session,
    filter: Filter,
    rows: Vec<usize>,
    selected: Option<usize>,
    draft: Review,
    evidence: Option<usize>,
    jump: bool,
    completed: usize,
    urgent: usize,
    warnings: String,
}

fn confirm(text: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title("AIPS")
        .set_description(text)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}

impl View {
    fn new(session: Session) -> Self {
        let warnings = ui::warnings(&session.run);
        let mut view = Self {
            session,
            filter: Filter::default(),
            rows: Vec::new(),
            selected: None,
            draft: Review::default(),
            evidence: None,
            jump: true,
            completed: 0,
            urgent: 0,
            warnings,
        };
        view.refresh(None);
        view
    }

    fn refresh(&mut self, preferred: Option<u64>) {
        use aips::cases::Priority;
        let reviews = &self.session.state.reviews;
        self.completed = 0;
        self.urgent = 0;
        for c in &self.session.cases {
            if reviews.get(&c.id).is_some_and(|r| r.status.done()) {
                self.completed += 1;
            } else if c.priority == Priority::High {
                self.urgent += 1;
            }
        }
        self.rows = self.filter.rows(&self.session.cases, reviews);
        let idx = self
            .rows
            .iter()
            .copied()
            .find(|&i| Some(self.session.cases[i].id) == preferred)
            .or_else(|| self.rows.first().copied());
        self.select(idx);
        self.jump = true;
    }

    fn saved(&self) -> Review {
        self.selected
            .and_then(|i| self.session.state.reviews.get(&self.session.cases[i].id))
            .cloned()
            .unwrap_or_default()
    }
    fn guard(&self) -> bool {
        self.draft == self.saved() || confirm("저장하지 않은 검토 내용을 버릴까요?")
    }
    fn select(&mut self, index: Option<usize>) {
        self.selected = index;
        self.draft = self.saved();
        self.evidence = None;
    }
}

impl App {
    fn load(&mut self, source: Source, ctx: &egui::Context) {
        if self.loading.is_some() || self.view.as_ref().is_some_and(|v| !v.guard()) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.loading = Some(rx);
        self.notice = None;
        let archive = self.archive.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(archive.open(source).map(View::new));
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) {
        let Some(rx) = &self.loading else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("자료를 읽는 중 중단됐습니다.")),
        };
        self.loading = None;
        match result {
            Ok(view) => {
                self.view = Some(view);
                match self.archive.list() {
                    Ok(s) => self.sources = s,
                    Err(e) => self.error(e),
                }
            }
            Err(e) => self.error(e),
        }
    }

    fn error(&mut self, e: anyhow::Error) {
        rfd::MessageDialog::new()
            .set_title("AIPS · 처리 실패")
            .set_level(rfd::MessageLevel::Error)
            .set_description(format!("{e:#}"))
            .show();
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll();
        if ctx.input(|i| i.viewport().close_requested())
            && (self.loading.is_some() || self.view.as_ref().is_some_and(|v| !v.guard()))
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if self.loading.is_some() {
                self.notice = Some((
                    Instant::now(),
                    "자료 처리가 끝난 뒤 닫을 수 있습니다.".into(),
                ));
            }
        }
        if let Some(source) = self.header(ctx) {
            self.load(source, ctx);
        }
        if self.loading.is_some() {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.spinner();
                });
            });
        } else if let Some(view) = &mut self.view {
            match view.draw(ctx) {
                Ok(Some(msg)) => self.notice = Some((Instant::now(), msg.into())),
                Err(e) => self.error(e),
                _ => {}
            }
        } else {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.label("자료 목록에서 다른 자료를 선택하거나 파일을 열어 주세요.");
                });
            });
        }
        if let Some((when, msg)) = &self.notice
            && when.elapsed() < Duration::from_secs(4)
        {
            egui::Area::new("notice".into())
                .order(egui::Order::Tooltip)
                .anchor(egui::Align2::CENTER_BOTTOM, [0., -18.])
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(ui::INK)
                        .inner_margin(12)
                        .corner_radius(8)
                        .show(ui, |ui| {
                            ui.colored_label(egui::Color32::WHITE, msg);
                        });
                });
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}
