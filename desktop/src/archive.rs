use crate::{
    cases::{Case, Review, group},
    events::Run,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

pub const SAMPLES: [(&str, &str); 6] = [
    ("train-benign", "수요일 정상 구간"),
    ("train-goldeneye", "수요일 GoldenEye 구간"),
    ("validation-benign", "목요일 정상 구간"),
    ("validation-web-brute-force", "목요일 웹 공격 구간"),
    ("test-benign", "금요일 정상 구간"),
    ("test-ddos", "금요일 DDoS 구간"),
];

#[derive(Deserialize, Serialize, Clone)]
pub struct State {
    pub id: String,
    pub name: String,
    pub demo: bool,
    pub created: u64,
    pub reviews: HashMap<u64, Review>,
    pub splits: BTreeSet<u64>,
    pub version: u64,
}

pub struct Session {
    pub run: Run,
    pub state: State,
    pub cases: Vec<Case>,
    dir: PathBuf,
}

#[derive(Clone)]
pub struct Archive {
    pub root: PathBuf,
    pub folder: PathBuf,
}

#[derive(Clone)]
pub enum Source {
    Saved(String),
    Sample(usize),
    File(PathBuf),
    Demo,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_reader(BufReader::new(File::open(path)?))
        .with_context(|| format!("저장 형식 오류 · {}", path.display()))
}

fn save(dir: &Path, file: &str, data: &impl Serialize) -> Result<()> {
    let mut temp = NamedTempFile::new_in(dir)?;
    let mut writer = BufWriter::new(&mut temp);
    serde_json::to_writer(&mut writer, data)?;
    writer.flush()?;
    drop(writer);
    temp.as_file().sync_all()?;
    temp.persist(dir.join(file))?;
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Archive {
    pub fn list(&self) -> Result<Vec<(String, Source)>> {
        fs::create_dir_all(&self.folder)?;
        let mut saved = vec![];
        for entry in fs::read_dir(&self.folder)? {
            let path = entry?.path();
            let Some(id) = path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| valid_id(s))
            else {
                continue;
            };
            if let Ok(state) = read::<State>(&path.join("state.json"))
                && state.id == id
            {
                saved.push(state);
            }
        }
        saved.sort_by_key(|s| (s.demo, std::cmp::Reverse(s.created)));
        let mut entries: Vec<_> = saved
            .iter()
            .map(|s| {
                (
                    format!(
                        "{} · {}",
                        s.name,
                        if s.demo { "연습용" } else { &s.id[..6] }
                    ),
                    Source::Saved(s.id.clone()),
                )
            })
            .collect();
        if !saved.iter().any(|s| s.demo) {
            entries.push(("예시 데이터 · 연습용".into(), Source::Demo));
        }
        for (i, (key, name)) in SAMPLES.iter().enumerate() {
            if self.sample_path(key).is_file() && !saved.iter().any(|s| s.name == *name) {
                entries.push((format!("{name} · 실측"), Source::Sample(i)));
            }
        }
        Ok(entries)
    }

    fn sample_path(&self, key: &str) -> PathBuf {
        self.root
            .join("build-d-work/runs")
            .join(format!("{key}.json"))
    }

    pub fn open(&self, source: Source) -> Result<Session> {
        let (run, name, demo) = match source {
            Source::Saved(id) => return self.load(&id),
            Source::Demo => (
                serde_json::from_str(include_str!("../demo.json"))?,
                "예시 데이터".into(),
                true,
            ),
            Source::Sample(i) => {
                #[derive(Deserialize)]
                struct Sample {
                    run: Run,
                }
                let (key, name) = SAMPLES.get(i).context("구간을 찾지 못했습니다.")?;
                (
                    read::<Sample>(&self.sample_path(key))?.run,
                    (*name).into(),
                    false,
                )
            }
            Source::File(path) => {
                let name = path
                    .file_name()
                    .context("파일 이름이 없습니다.")?
                    .to_string_lossy()
                    .into_owned();
                (crate::import::import(&self.root, &path)?, name, false)
            }
        };
        ensure!(valid_id(&run.id), "실행 ID 오류");
        let dir = self.folder.join(&run.id);
        if dir.exists() {
            return self.load(&run.id);
        }
        run.validate()?;
        fs::create_dir_all(&self.folder)?;
        let temp = tempfile::tempdir_in(&self.folder)?;
        let state = State {
            id: run.id.clone(),
            name,
            demo,
            created: now(),
            reviews: HashMap::new(),
            splits: BTreeSet::new(),
            version: 0,
        };
        save(temp.path(), "evidence.json", &run)?;
        save(temp.path(), "state.json", &state)?;
        fs::rename(temp.path(), &dir)?;
        let cases = group(&run.alerts, &state.splits);
        Ok(Session {
            dir,
            state,
            run,
            cases,
        })
    }

    fn load(&self, id: &str) -> Result<Session> {
        ensure!(valid_id(id), "실행 ID 오류");
        let dir = self.folder.join(id);
        let state: State = read(&dir.join("state.json"))?;
        let run: Run = read(&dir.join("evidence.json"))?;
        ensure!(state.id == id && run.id == id, "저장된 실행 ID가 다릅니다.");
        run.validate()?;
        let cases = group(&run.alerts, &state.splits);
        Ok(Session {
            dir,
            state,
            run,
            cases,
        })
    }
}

impl Session {
    fn commit(&mut self, mut next: State) -> Result<()> {
        let lock = File::options()
            .create(true)
            .append(true)
            .open(self.dir.join("review.lock"))?;
        lock.try_lock().context("다른 창에서 저장 중입니다.")?;
        let current: State = read(&self.dir.join("state.json"))?;
        ensure!(
            current.id == next.id && current.version == next.version,
            "다른 창에서 수정했습니다. 자료를 다시 열어 주세요."
        );
        next.version = next.version.checked_add(1).context("버전 오류")?;
        save(&self.dir, "state.json", &next)?;
        self.state = next;
        Ok(())
    }

    pub fn review(&mut self, index: usize, mut edit: Review) -> Result<()> {
        ensure!(
            edit.note.chars().count() <= 1000,
            "메모는 1,000자까지 저장합니다."
        );
        let id = self.cases.get(index).context("사건을 찾지 못했습니다.")?.id;
        let mut next = self.state.clone();
        if edit.status == Default::default() && edit.note.is_empty() {
            next.reviews.remove(&id);
        } else {
            edit.at = now();
            next.reviews.insert(id, edit);
        }
        self.commit(next)
    }

    pub fn split(&mut self, index: usize, offset: usize) -> Result<()> {
        let c = self.cases.get(index).context("사건을 찾지 못했습니다.")?;
        ensure!(
            offset > 0 && offset < c.indices.len() && !self.state.reviews.contains_key(&c.id),
            "메모 없는 미검토 묶음의 두 번째 경고부터 분리할 수 있습니다."
        );
        let id = self.run.alerts[c.indices[offset]].event["event_id"]
            .as_u64()
            .context("이벤트 ID 오류")?;
        let mut next = self.state.clone();
        // Fix every existing boundary so a later review cannot be absorbed.
        next.splits.extend(self.cases.iter().map(|case| case.id));
        next.splits.insert(id);
        self.commit(next)?;
        self.cases = group(&self.run.alerts, &self.state.splits);
        Ok(())
    }
}
