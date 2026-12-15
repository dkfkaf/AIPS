use crate::events::{Run, read_run};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, Seek},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

pub fn import(root: &Path, path: &Path) -> Result<Run> {
    let meta = path.metadata()?;
    ensure!(
        meta.is_file() && (1..=2_147_483_648).contains(&meta.len()),
        "비어 있지 않은 2 GiB 이하 파일을 선택하세요."
    );
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "jsonl" => read_run(BufReader::new(File::open(path)?)),
        "pcap" | "pcapng" => replay(root, path),
        _ => bail!("JSONL, PCAP 또는 PCAPNG 파일을 선택하세요."),
    }
}

#[cfg(windows)]
fn engine(root: &Path, path: &Path) -> Result<(Command, String)> {
    use std::os::windows::process::CommandExt;
    let path = path.to_str().context("파일 경로 오류")?.replace('\\', "/");
    ensure!(
        path.get(1..3) == Some(":/") && path.as_bytes()[0].is_ascii_alphabetic(),
        "PCAP은 로컬 드라이브에서 열어 주세요."
    );
    let input = format!("/mnt/{}{}", path[..1].to_ascii_lowercase(), &path[2..]);
    let system = std::env::var_os("SystemRoot").context("Windows 폴더를 찾지 못했습니다.")?;
    let mut cmd = Command::new(Path::new(&system).join("System32/wsl.exe"));
    cmd.args(["-d", "Ubuntu-24.04", "--cd"])
        .arg(root)
        .arg("--exec")
        .creation_flags(0x08000000);
    Ok((cmd, input))
}

fn replay(root: &Path, path: &Path) -> Result<Run> {
    let binary = [
        "./build-rust-work/target/release/miniips",
        "./rust/target/release/miniips",
    ]
    .into_iter()
    .find(|p| root.join(p).is_file())
    .context("프로젝트 폴더에 Linux miniips 릴리스가 필요합니다.")?;
    let rules = "rules/d1-review.json";
    let digest = Sha256::digest(fs::read(root.join(rules))?);
    #[cfg(windows)]
    let (mut cmd, input) = {
        let (mut c, i) = engine(root, path)?;
        c.arg(binary);
        (c, i)
    };
    #[cfg(not(windows))]
    let (mut cmd, input) = (Command::new(root.join(binary)), path.to_owned());
    let mut output = tempfile::tempfile()?;
    let mut child = cmd
        .current_dir(root)
        .args(["--mode", "pcap", "--input"])
        .arg(input)
        .args([
            "--rules",
            rules,
            "--log",
            "-",
            "--log-profile",
            "review",
            "--max-flows",
            "20000",
            "--tcp-grow",
        ])
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(Stdio::null())
        .spawn()
        .context("오프라인 엔진을 시작하지 못했습니다. WSL Ubuntu-24.04를 확인하세요.")?;
    let Some(status) = child.wait_timeout(Duration::from_secs(900))? else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("PCAP 분석 제한 시간 15분을 초과했습니다.");
    };
    ensure!(
        status.success(),
        "오프라인 분석 실패 · PCAP 형식과 WSL Ubuntu-24.04 환경을 확인하세요."
    );
    output.rewind()?;
    let mut run = read_run(BufReader::new(output))?;
    // Distinct captures can produce identical review summaries (e.g. zero alerts).
    let mut identity = Sha256::new();
    identity.update(b"pcap-review-v1");
    identity.update(digest);
    identity.update(run.id.as_bytes());
    std::io::copy(&mut BufReader::new(File::open(path)?), &mut identity)?;
    run.id = format!("{:x}", identity.finalize());
    run.rules_sha256 = Some(format!("{digest:x}"));
    Ok(run)
}
