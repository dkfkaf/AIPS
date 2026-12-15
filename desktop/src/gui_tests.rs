use super::{Archive, Source, View, ui};
use eframe::egui;

// Default 1240 × 810 viewport after the 59-point app header.
#[test]
#[ignore = "requires the Windows Malgun Gothic font via SystemRoot"]
fn review_gestures() {
    use egui::{Event, Modifiers, PointerButton, RawInput, pos2};
    let context = egui::Context::default();
    ui::theme(&context).unwrap();
    let root = std::env::current_dir().unwrap();
    let d = tempfile::tempdir_in(&root).unwrap();
    let archive = Archive {
        root,
        folder: d.path().to_owned(),
    };
    let mut view = View::new(archive.open(Source::Demo).unwrap());
    let frame = |v: &mut View, events| {
        let raw = RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                pos2(0., 59.),
                egui::vec2(1240., 751.),
            )),
            events,
            ..Default::default()
        };
        let _ = context.run(raw, |ctx| {
            v.draw(ctx).unwrap();
        });
    };
    let click = |v: &mut View, x, y| {
        let pos = pos2(x, y);
        for pressed in [true, false] {
            frame(
                v,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    },
                ],
            );
        }
        frame(v, vec![]);
    };
    for _ in 0..5 {
        frame(&mut view, vec![]);
    }
    assert_eq!(view.selected, Some(11));
    click(&mut view, 155., 410.);
    assert_eq!(view.selected, Some(10));
    click(&mut view, 955., 650.);
    frame(&mut view, vec![Event::Text("확인 완료".into())]);
    assert_eq!(view.draft.note, "확인 완료");
    frame(&mut view, vec![]);
    click(&mut view, 990., 748.);
    assert_eq!(view.session.state.version, 1);
    assert_eq!(
        archive.open(Source::Demo).unwrap().state.reviews[&view.session.cases[10].id].note,
        "확인 완료"
    );
    click(&mut view, 100., 258.);
    frame(&mut view, vec![Event::Text("확인 완료".into())]);
    assert_eq!(view.rows, vec![10]);
    frame(&mut view, vec![]);
    click(&mut view, 995., 555.);
    assert_eq!(view.evidence, Some(0));
}
