//! What a run costs beside its time. Numbers of the process, so that other work on the machine is not counted.

use crate::R;
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use sysinfo::{Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

pub const GB: u64 = 1 << 30;

#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize, Debug)]
pub struct Cost {
    /// Most memory of its own at once: on Windows what is committed, on Linux what is resident and not a file.
    pub own: u64,
    /// Most memory at once with the parts of mapped files that were in memory, which the system can take back.
    pub resident: u64,
    pub written: u64,
    pub cpu_ms: u64,
}

struct Process {
    system: System,
    pid: Pid,
}

impl Process {
    fn now(&mut self) -> Cost {
        let what = ProcessRefreshKind::nothing()
            .with_memory()
            .with_cpu()
            .with_disk_usage();
        self.system
            .refresh_processes_specifics(ProcessesToUpdate::Some(&[self.pid]), false, what);
        let Some(p) = self.system.process(self.pid) else {
            return Cost::default();
        };
        Cost {
            own: own(p.virtual_memory()),
            resident: p.memory(),
            written: p.disk_usage().total_written_bytes,
            cpu_ms: p.accumulated_cpu_time(),
        }
    }
}

/// What a process has for itself alone, by the address space it asked for.
#[cfg(windows)]
pub fn own(committed: u64) -> u64 {
    committed
}

/// Address space says nothing there.
#[cfg(not(windows))]
pub fn own(_: u64) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = status
        .lines()
        .find_map(|l| l.strip_prefix("RssAnon:"))
        .and_then(|l| l.trim().strip_suffix(" kB")?.trim().parse().ok());
    kib.unwrap_or(0_u64) << 10
}

/// Looks 20 times a second, so a shorter peak can be missed.
pub struct Meter {
    peak: Arc<Mutex<Cost>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    start: Cost,
}

impl Meter {
    pub fn start() -> R<Self> {
        let pid = sysinfo::get_current_pid()?;
        let mut process = Process {
            system: System::new(),
            pid,
        };
        let start = process.now();
        let peak = Arc::new(Mutex::new(start));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (peak, stop) = (peak.clone(), stop.clone());
            move || {
                loop {
                    let last = stop.load(Ordering::Relaxed);
                    let now = process.now();
                    let mut p = peak.lock().expect("no panic");
                    p.own = p.own.max(now.own);
                    p.resident = p.resident.max(now.resident);
                    (p.written, p.cpu_ms) = (now.written, now.cpu_ms);
                    drop(p);
                    if last {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        Ok(Self {
            peak,
            stop,
            thread: Some(thread),
            start,
        })
    }

    pub fn stop(mut self) -> Cost {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().map(JoinHandle::join);
        let mut cost = *self.peak.lock().expect("no panic");
        cost.written -= self.start.written;
        cost.cpu_ms -= self.start.cpu_ms;
        cost
    }
}

fn files(dir: &Path) -> R<Vec<PathBuf>> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            all.extend(files(&path)?);
        } else {
            all.push(path);
        }
    }
    Ok(all)
}

pub fn size(dir: &Path) -> R<u64> {
    // One may go while Tantivy tidies up
    let sizes = files(dir)?.into_iter();
    Ok(sizes.filter_map(|f| Some(f.metadata().ok()?.len())).sum())
}

/// Each file by its ending, with its size.
pub fn kinds(dir: &Path) -> R<impl Iterator<Item = (String, u64)>> {
    let kind = |f: &PathBuf| Some(f.extension()?.to_string_lossy().into_owned());
    let all = files(dir)?.into_iter();
    Ok(all.filter_map(move |f| Some((kind(&f)?, f.metadata().ok()?.len()))))
}

/// An error when the disk has less than this free. It is a look at one moment: what is written until the next is not seen.
pub fn room(dir: &Path, floor: u64) -> R<()> {
    let free = free(dir)?;
    if free < floor {
        return Err(format!("only {} GB free: stopped", free / GB).into());
    }
    Ok(())
}

/// Free bytes on the volume of `dir`, which must be there.
fn free(dir: &Path) -> R<u64> {
    // Where a link leads to counts
    let dir = std::fs::canonicalize(dir)?;
    // Windows gives `\\?\C:\`, and its disks are `C:\`
    let dir = dir
        .to_str()
        .and_then(|d| d.strip_prefix(r"\\?\"))
        .map_or(dir.clone(), PathBuf::from);
    let disks = Disks::new_with_refreshed_list();
    let mut on: Vec<_> = disks
        .iter()
        .filter(|d| dir.starts_with(d.mount_point()))
        .collect();
    on.sort_by_key(|d| d.mount_point().as_os_str().len());
    Ok(on
        .last()
        .ok_or("a folder on no known disk")?
        .available_space())
}

/// Takes the files out of the system's cache, so that the next read comes from the disk. Nobody may have them open.
pub fn evict(dir: &Path) -> R<()> {
    files(dir)?.iter().try_for_each(|f| evict_file(f))
}

/// Opening a file past the cache makes Windows drop what it has cached of it.
#[cfg(windows)]
fn evict_file(file: &Path) -> R<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const NO_BUFFERING: u32 = 0x2000_0000;
    let options = &mut File::options();
    drop(options.read(true).custom_flags(NO_BUFFERING).open(file)?);
    Ok(())
}

/// GNU's `dd` asks the kernel to drop it. Without it there would be warm times under the name of cold ones.
#[cfg(not(windows))]
fn evict_file(file: &Path) -> R<()> {
    File::open(file)?.sync_all()?;
    let mut of = std::ffi::OsString::from("of=");
    of.push(file);
    let done = std::process::Command::new("dd")
        .arg(of)
        .args(["oflag=nocache", "conv=notrunc,fdatasync", "count=0"])
        .stderr(std::process::Stdio::null())
        .status()?;
    if !done.success() {
        return Err("no GNU dd to take files out of the cache".into());
    }
    Ok(())
}

/// The middle one, and the one that 19 of 20 are not above.
#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize, Debug)]
pub struct Times {
    pub p50: f64,
    pub p95: f64,
}

pub fn times(mut ms: Vec<f64>) -> Times {
    ms.sort_by(f64::total_cmp);
    let at = |part: f64| {
        let n = (ms.len() as f64 * part).ceil() as usize;
        ms.get(n.saturating_sub(1)).copied().unwrap_or_default()
    };
    Times {
        p50: at(0.5),
        p95: at(0.95),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_the_middle_and_the_slow_end() {
        let t = times((1..=100).rev().map(f64::from).collect());
        assert_eq!((t.p50, t.p95), (50.0, 95.0));
        let one = times(vec![7.0]);
        assert_eq!((one.p50, one.p95), (7.0, 7.0));
    }
}
