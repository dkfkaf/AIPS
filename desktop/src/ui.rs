use super::{App, View, confirm};
use aips::{
    archive::Source,
    cases::{Filter, Priority, Sort, Status},
    events::Run,
};
use anyhow::Result;
use eframe::egui::*;
use egui_extras::{Column, TableBuilder};
use std::{fs, path::PathBuf};

pub const INK: Color32 = Color32::from_rgb(24, 43, 65);
const MUTED: Color32 = Color32::from_rgb(86, 106, 128);
const TEAL: Color32 = Color32::from_rgb(0, 113, 104);
const SOFT: Color32 = Color32::from_rgb(222, 244, 240);
const CANVAS: Color32 = Color32::from_rgb(241, 245, 249);
const LINE: Color32 = Color32::from_rgb(219, 228, 237);
const RED: Color32 = Color32::from_rgb(186, 56, 41);
const WHITE: Color32 = Color32::WHITE;
const STATUSES: [Status; 5] = [
    Status::New,
    Status::Checking,
    Status::Escalate,
    Status::Benign,
    Status::Closed,
];

pub fn theme(ctx: &Context) -> Result<()> {
    let mut fonts = FontDefinitions::default();
    let path = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:/Windows".into()))
        .join("Fonts/malgun.ttf");
    fonts.font_data.insert(
        "korean".into(),
        FontData::from_owned(fs::read(path)?).into(),
    );
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push("korean".into());
    }
    ctx.set_fonts(fonts);
    let mut style = Style {
        visuals: Visuals::light(),
        ..Default::default()
    };
    let v = &mut style.visuals;
    v.panel_fill = WHITE;
    v.window_fill = WHITE;
    v.extreme_bg_color = CANVAS;
    v.override_text_color = Some(INK);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, LINE);
    v.widgets.inactive.weak_bg_fill = CANVAS;
    v.widgets.inactive.bg_fill = CANVAS;
    v.widgets.hovered.weak_bg_fill = SOFT;
    v.widgets.hovered.bg_stroke = Stroke::new(1_f32, TEAL);
    v.selection.bg_fill = SOFT;
    v.selection.stroke = Stroke::new(1_f32, TEAL);
    style.spacing.interact_size.y = 30.;
    style.spacing.button_padding = vec2(10., 5.);
    style.spacing.item_spacing = vec2(8., 6.);
    for (key, size) in [
        (TextStyle::Body, 14.),
        (TextStyle::Button, 14.),
        (TextStyle::Small, 12.),
        (TextStyle::Heading, 20.),
    ] {
        style.text_styles.insert(key, FontId::proportional(size));
    }
    ctx.set_style(style);
    Ok(())
}

fn muted(s: impl Into<String>) -> RichText {
    RichText::new(s).size(13.).color(MUTED)
}
fn primary(text: &str) -> Button<'static> {
    Button::new(RichText::new(text.to_owned()).color(WHITE).strong())
        .fill(TEAL)
        .corner_radius(6)
}
fn badge(ui: &mut Ui, p: Priority) {
    let (fg, bg) = match p {
        Priority::High => (RED, Color32::from_rgb(255, 235, 230)),
        Priority::Medium => (
            Color32::from_rgb(146, 85, 10),
            Color32::from_rgb(255, 243, 214),
        ),
        Priority::Low => (TEAL, SOFT),
    };
    Frame::new()
        .fill(bg)
        .inner_margin(Margin::symmetric(9, 4))
        .corner_radius(5)
        .show(ui, |ui| {
            ui.label(RichText::new(p.label()).color(fg).size(13.));
        });
}

fn stamp(us: Option<i64>, full: bool) -> String {
    let Some(t) = us
        .and_then(|us| time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000).ok())
        .and_then(|t| t.checked_add(time::Duration::hours(9)))
    else {
        return "시각 미상".into();
    };
    let clock = format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second());
    if full {
        format!("{}  {clock}", t.date())
    } else {
        clock
    }
}

pub fn warnings(run: &Run) -> String {
    let mut warnings = Vec::new();
    for (key, n) in &run.problems {
        let label = match key.as_str() {
            "malformed" => "손상된 줄",
            "truncated" => "잘린 마지막 줄",
            "missing_ids" => "누락 번호",
            "duplicate" => "중복 제외",
            "engine_errors" => "엔진 오류",
            "invalid_alert" => "잘못된 경고",
            "missing_stats" => "종료 통계 없음",
            "incomplete" => "불완전한 기록",
            "unverified" => "판정 미확인",
            _ => key,
        };
        warnings.push(format!("{label} {n}건"));
    }
    for (k, label) in [
        ("flows_rejected", "연결 추적 제외"),
        ("reassembly_rejected", "TCP 재조립 거절"),
    ] {
        if let Some(n) = run.stats[k].as_u64().filter(|n| *n > 0) {
            warnings.push(format!("{label} {n}건"));
        }
    }
    warnings.join("   ·   ")
}

fn logo(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(28., 32.), Sense::hover());
    let point = |x, y| rect.min + vec2(x, y);
    ui.painter().add(Shape::convex_polygon(
        vec![
            point(14., 0.),
            point(27., 5.),
            point(25., 20.),
            point(14., 31.),
            point(3., 20.),
            point(1., 5.),
        ],
        Color32::from_rgb(71, 214, 184),
        Stroke::NONE,
    ));
    ui.painter().add(Shape::line(
        vec![point(7., 14.), point(12., 19.), point(21., 10.)],
        Stroke::new(3_f32, INK),
    ));
    ui.label(RichText::new("AIPS").strong().size(23.).color(WHITE));
    ui.add_space(6.);
    ui.label(RichText::new("경고 검토").size(16.).color(WHITE));
}

fn help() {
    rfd::MessageDialog::new().set_title("경고 검토 안내")
        .set_description(concat!(
            "완료된 JSONL을 열거나 준비된 구간을 선택하세요. PCAP은 WSL의 Rust 엔진으로 분석합니다.\n\n",
            "PCAP은 경고와 해당 판정, 진단별 첫 사례와 건수를 남깁니다. 모든 패킷의 기록이 필요하면 전체 JSONL을 여세요.\n\n",
            "같은 연결과 룰에서 10초 이내로 이어진 경고를 최대 60초까지 묶습니다. ",
            "원본 보기에서 메모 없는 미검토 묶음을 분리할 수 있습니다.\n\n",
            "오탐 확인과 검토 완료는 검토 기록으로 이동합니다. 경고는 공격 확정을 뜻하지 않습니다. ",
            "이 화면은 AI와 패킷 차단을 실행하지 않습니다."
        )).show();
}

impl App {
    fn controls(&self, ui: &mut Ui) -> Option<Source> {
        let mut source = None;
        if ui
            .add_sized([116., 34.], primary("파일 불러오기"))
            .clicked()
        {
            source = rfd::FileDialog::new()
                .set_directory(&self.archive.root)
                .add_filter("MiniIPS", &["jsonl", "pcap", "pcapng"])
                .pick_file()
                .map(Source::File);
        }
        let name = self
            .view
            .as_ref()
            .map_or("자료 선택", |v| v.session.state.name.as_str());
        ComboBox::from_id_salt("source")
            .selected_text(name)
            .width(220.)
            .truncate()
            .show_ui(ui, |ui| {
                for (name, s) in &self.sources {
                    if ui.selectable_label(false, name).clicked() {
                        source = Some(s.clone());
                    }
                }
            });
        ui.label(RichText::new("자료").color(WHITE));
        if ui.button("도움말").clicked() {
            help();
        }
        source
    }

    pub fn header(&self, ctx: &Context) -> Option<Source> {
        let mut source = None;
        TopBottomPanel::top("header")
            .frame(
                Frame::new()
                    .fill(INK)
                    .inner_margin(Margin::symmetric(20, 13)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    logo(ui);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(self.loading.is_none(), |ui| {
                            source = self.controls(ui);
                        });
                    });
                });
            });
        source
    }
}
fn count(n: usize) -> String {
    if n < 1000 {
        n.to_string()
    } else {
        format!("{},{:03}", n / 1000, n % 1000)
    }
}

impl View {
    fn summary(&self, ctx: &Context) {
        let run = &self.session.run;
        let total = self.session.cases.len();
        let alerts = run.alerts.len();
        TopBottomPanel::top("summary")
            .frame(
                Frame::new()
                    .fill(CANVAS)
                    .inner_margin(Margin::symmetric(18, 12)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let name = if self.session.state.demo {
                        "예시 데이터 · 합성 경고".to_string()
                    } else {
                        format!("실행 {}", &run.id[..10])
                    };
                    ui.label(RichText::new(name).color(TEAL).strong());
                    if run.stats["log_profile"] == "review-v1" {
                        ui.label(muted("  /  PCAP 검토용   ·   한국 시간"))
                            .on_hover_ui(|ui| {
                                if let Some(peak) = run.stats["flows_peak_active"].as_u64() {
                                    ui.label(format!("최대 동시 연결 {peak}개"));
                                }
                                if let Some(bytes) = run.stats["tcp_peak_memory_bytes"].as_u64() {
                                    ui.label(format!(
                                        "TCP 버퍼 최대 사용량 {:.1} MiB",
                                        bytes as f64 / 1048576.0
                                    ));
                                }
                                ui.label(format!(
                                    "검토용 로그에서 생략한 기록 {}건",
                                    run.stats["log_events_filtered"]
                                ));
                                if let Some(reasons) =
                                    run.stats["diagnostics_by_reason"].as_object()
                                {
                                    for (reason, n) in reasons {
                                        ui.label(format!("{reason}   {n}건"));
                                    }
                                }
                            });
                    } else {
                        ui.label(muted(format!(
                            "  /  {}   ·   한국 시간",
                            run.mode.to_uppercase()
                        )));
                    }
                    if let Some(hash) = &run.rules_sha256 {
                        ui.label(muted(format!(
                            "  ·   룰 {}",
                            hash.chars().take(10).collect::<String>()
                        )));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(muted("오프라인 검토   ·   AI 미사용"));
                    });
                });
                ui.columns(4, |cols| {
                    let reduction = if alerts == 0 {
                        "경고 없음".to_owned()
                    } else {
                        format!("{:.1}% 감소", 100. * (1. - total as f64 / alerts as f64))
                    };
                    for (col, (key, value, hint, color)) in cols.iter_mut().zip([
                        ("원본 경고", alerts, "룰 적중".into(), INK),
                        ("검토 항목", total, reduction, INK),
                        ("우선 확인", self.urgent, "미완료".into(), RED),
                        (
                            "검토 완료",
                            self.completed,
                            format!("전체 {}건", count(total)),
                            TEAL,
                        ),
                    ]) {
                        Frame::new()
                            .fill(WHITE)
                            .corner_radius(8)
                            .stroke(Stroke::new(1_f32, LINE))
                            .inner_margin(Margin::symmetric(15, 10))
                            .show(col, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(muted(key));
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(count(value)).size(25.).strong().color(color),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(muted(hint));
                                    });
                                });
                            });
                    }
                });
                if !self.warnings.is_empty() {
                    ui.colored_label(RED, format!("기록 확인 필요    {}", self.warnings));
                }
            });
    }

    fn filters(&mut self, ui: &mut Ui) {
        let mut f = self.filter.clone();
        ui.horizontal(|ui| {
            for (done, title) in [(false, "검토 대기"), (true, "검토 기록")] {
                if ui
                    .selectable_label(f.history == done, RichText::new(title).size(16.).strong())
                    .clicked()
                    && f.history != done
                {
                    f = Filter {
                        history: done,
                        sort: if done { Sort::Latest } else { Sort::Priority },
                        ..Default::default()
                    };
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(muted(format!("{}건", count(self.rows.len()))));
            });
        });
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut f.search)
                    .hint_text("경고명, IP, SID, 메모 검색")
                    .desired_width((ui.available_width() - 338.).max(150.))
                    .margin(Margin::symmetric(9, 6)),
            );
            ComboBox::from_id_salt("level")
                .width(98.)
                .selected_text(f.priority.map_or("중요도 전체", Priority::label))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.priority, None, "중요도 전체");
                    for p in [Priority::High, Priority::Medium, Priority::Low] {
                        ui.selectable_value(&mut f.priority, Some(p), p.label());
                    }
                });
            ComboBox::from_id_salt("status")
                .width(98.)
                .selected_text(f.status.map_or("상태 전체", Status::label))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.status, None, "상태 전체");
                    for s in STATUSES {
                        if s.done() == f.history {
                            ui.selectable_value(&mut f.status, Some(s), s.label());
                        }
                    }
                });
            let sorts = [
                (Sort::Priority, "중요도순"),
                (Sort::Latest, "최신순"),
                (Sort::Count, "반복순"),
            ];
            ComboBox::from_id_salt("sort")
                .width(96.)
                .selected_text(sorts[f.sort as usize].1)
                .show_ui(ui, |ui| {
                    for (s, label) in sorts {
                        ui.selectable_value(&mut f.sort, s, label);
                    }
                });
        });
        if f != self.filter && self.guard() {
            self.filter = f;
            self.refresh(None);
        }
    }

    fn table(&mut self, ui: &mut Ui) {
        self.filters(ui);
        ui.separator();
        if self.rows.is_empty() {
            ui.add_space(38.);
            ui.vertical_centered(|ui| {
                ui.label(if self.session.run.alerts.is_empty() {
                    "이 기록에는 룰 경고가 없습니다."
                } else {
                    "조건에 맞는 항목이 없습니다."
                });
            });
            return;
        }
        ui.style_mut().interaction.selectable_labels = false;
        let mut clicked = None;
        let mut t = TableBuilder::new(ui)
            .striped(false)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(66.))
            .column(Column::remainder().clip(true))
            .column(Column::exact(52.))
            .column(Column::exact(82.))
            .column(Column::exact(75.));
        if self.jump {
            t = t.scroll_to_row(
                self.rows
                    .iter()
                    .position(|&i| Some(i) == self.selected)
                    .unwrap_or_default(),
                Some(Align::TOP),
            );
            self.jump = false;
        }
        t.header(26., |mut head| {
            for label in [
                "중요도",
                "경고명  /  출발지",
                "횟수",
                "마지막 시각",
                "검토 상태",
            ] {
                head.col(|ui| {
                    ui.label(muted(label));
                });
            }
        })
        .body(|body| {
            body.rows(55., self.rows.len(), |mut row| {
                let i = self.rows[row.index()];
                let c = &self.session.cases[i];
                let e = &self.session.run.alerts[c.indices[0]].event;
                row.set_selected(Some(i) == self.selected);
                row.col(|ui| {
                    ui.allocate_ui(vec2(50., 26.), |ui| badge(ui, c.priority));
                });
                row.col(|ui| {
                    ui.vertical(|ui| {
                        ui.add_space(8.);
                        ui.spacing_mut().item_spacing.y = 2.;
                        let message = e["message"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("룰 경고");
                        ui.add(Label::new(RichText::new(message).strong()).truncate())
                            .on_hover_text(message);
                        ui.add(Label::new(muted(&c.src)).truncate());
                    });
                });
                row.col(|ui| {
                    ui.label(count(c.indices.len()));
                });
                row.col(|ui| {
                    ui.label(stamp(c.last, false))
                        .on_hover_text(stamp(c.last, true));
                });
                row.col(|ui| {
                    let status = self
                        .session
                        .state
                        .reviews
                        .get(&c.id)
                        .map(|r| r.status)
                        .unwrap_or_default();
                    ui.colored_label(
                        if status == Status::New { MUTED } else { TEAL },
                        status.label(),
                    );
                });
                if row
                    .response()
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    clicked = Some(i);
                }
            })
        });
        if clicked.is_some() && self.selected != clicked && self.guard() {
            self.select(clicked);
        }
    }

    fn detail(&mut self, ui: &mut Ui) -> bool {
        let Some(i) = self.selected else {
            ui.label(muted("검토할 항목을 선택하세요."));
            return false;
        };
        let c = &self.session.cases[i];
        let a = &self.session.run.alerts[c.indices[0]];
        let e = &a.event;
        ui.horizontal(|ui| {
            ui.heading("사건 상세");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(muted(format!("#{}", c.id)));
            });
        });
        ui.separator();
        ui.horizontal(|ui| {
            badge(ui, c.priority);
            ui.label(muted(format!(
                "SID {}    ·    {}    ·    {}건",
                e["sid"],
                e["protocol"].as_str().unwrap_or("-").to_uppercase(),
                c.indices.len()
            )));
        });
        ui.label(
            RichText::new(e["message"].as_str().unwrap_or("룰 경고"))
                .size(18.)
                .strong(),
        );
        let why = if e["action"] == "drop" {
            "차단 룰 적중"
        } else {
            match c.priority {
                Priority::High => "우선 확인 룰",
                Priority::Medium => "검토 대상 룰",
                Priority::Low => "일반 관찰 룰",
            }
        };
        ui.label(muted(format!(
            "{why}    ·    연결 {}",
            e["flow_id"]
                .as_u64()
                .map_or_else(|| "미상".into(), |v| v.to_string())
        )));
        ui.add_space(4.);
        Grid::new("facts")
            .num_columns(2)
            .spacing([20., 8.])
            .show(ui, |ui| {
                for (k, v) in [
                    ("출발지", c.src.clone()),
                    ("목적지", c.dst.clone()),
                    ("최초 시각", stamp(c.first, true)),
                    ("최종 시각", stamp(c.last, true)),
                    ("판정", a.outcome.label().into()),
                ] {
                    ui.label(muted(k));
                    ui.label(v);
                    ui.end_row();
                }
            });
        ui.add_space(4.);
        if ui
            .add_sized(
                [ui.available_width(), 32.],
                Button::new(format!("원본 경고 {}건 보기", c.indices.len())),
            )
            .clicked()
        {
            self.evidence = Some(0);
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("검토 결과").strong());
            ComboBox::from_id_salt("review")
                .width(135.)
                .selected_text(self.draft.status.label())
                .show_ui(ui, |ui| {
                    for s in STATUSES {
                        ui.selectable_value(&mut self.draft.status, s, s.label());
                    }
                });
        });
        ui.add(
            TextEdit::multiline(&mut self.draft.note)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .char_limit(1000)
                .hint_text("판단 근거를 메모하세요")
                .margin(8),
        );
        let dirty = self.saved() != self.draft;
        ui.horizontal(|ui| {
            ui.label(muted(if dirty { "저장 전" } else { "검토 메모" }));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(muted(format!("{} / 1000", self.draft.note.chars().count())));
            });
        });
        ui.add_enabled_ui(dirty, |ui| {
            ui.add_sized([ui.available_width(), 35.], primary("검토 결과 저장"))
                .clicked()
        })
        .inner
    }

    fn originals(&mut self, ctx: &Context) -> Result<bool> {
        let (Some(i), Some(mut offset)) = (self.selected, self.evidence) else {
            return Ok(false);
        };
        let c = &self.session.cases[i];
        let mut split = false;
        let modal = Modal::new("evidence".into()).show(ctx, |ui| {
            ui.set_width(615.);
            ui.horizontal(|ui| {
                ui.heading("원본 경고 및 판정");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("닫기").clicked() {
                        ui.close();
                    }
                });
            });
            let n = c.indices.len();
            ui.horizontal(|ui| {
                if ui.add_enabled(offset > 0, Button::new("이전")).clicked() {
                    offset -= 1;
                }
                let mut pos = offset + 1;
                ui.add(DragValue::new(&mut pos).range(1..=n));
                offset = pos - 1;
                ui.label(format!("/ {n}건"));
                if ui
                    .add_enabled(offset + 1 < n, Button::new("다음"))
                    .clicked()
                {
                    offset += 1;
                }
                if offset > 0
                    && !self.session.state.reviews.contains_key(&c.id)
                    && ui.button("이 경고부터 분리").clicked()
                {
                    split = true;
                }
            });
            let a = &self.session.run.alerts[c.indices[offset]];
            ui.label(muted(format!(
                "이벤트 #{}    ·    패킷 {}    ·    {}",
                a.event["event_id"],
                a.event["packet_number"],
                a.outcome.label()
            )));
            ScrollArea::both()
                .id_salt((i, offset))
                .max_height(ctx.content_rect().height() * 0.57)
                .show(ui, |ui| {
                    ui.monospace(serde_json::to_string_pretty(a).unwrap_or_default());
                });
        });
        self.evidence = (!modal.should_close()).then_some(offset);
        if split
            && self.guard()
            && confirm("이 경고부터 새 사건으로 분리할까요? 분리한 사건은 다시 합쳐지지 않습니다.")
        {
            let id = c.id;
            self.session.split(i, offset)?;
            self.refresh(Some(id));
            return Ok(true);
        }
        Ok(false)
    }

    pub fn draw(&mut self, ctx: &Context) -> Result<Option<&'static str>> {
        self.summary(ctx);
        let side = (ctx.content_rect().width() * 0.315).clamp(320., 405.);
        let save = SidePanel::right("detail")
            .resizable(false)
            .exact_width(side)
            .frame(
                Frame::new()
                    .fill(WHITE)
                    .stroke(Stroke::new(1_f32, LINE))
                    .inner_margin(16),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt(self.selected)
                    .show(ui, |ui| self.detail(ui))
                    .inner
            })
            .inner;
        CentralPanel::default()
            .frame(Frame::new().fill(WHITE).inner_margin(16))
            .show(ctx, |ui| self.table(ui));
        if save && let Some(i) = self.selected {
            let id = self.session.cases[i].id;
            let done = self.draft.status.done();
            self.session.review(i, self.draft.clone())?;
            self.refresh(Some(id));
            return Ok(Some(if done {
                "저장했습니다. 검토 기록에서 확인하세요."
            } else {
                "검토 결과를 저장했습니다."
            }));
        }
        if self.originals(ctx)? {
            return Ok(Some("사건을 분리했습니다."));
        }
        Ok(None)
    }
}
