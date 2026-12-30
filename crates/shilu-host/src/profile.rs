use super::*;
fn executable(command: &str) -> Option<PathBuf> {
    let file = format!("{command}{}", std::env::consts::EXE_SUFFIX);
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path).map(|d| d.join(&file)).find(|p| {
            #[cfg(unix)]
            use std::os::unix::fs::PermissionsExt;
            #[cfg(unix)]
            if !p.metadata().is_ok_and(|m| m.permissions().mode() & 0o111 != 0) {
                return false;
            }
            p.is_absolute() && p.is_file()
        })
    })
}
pub fn parser() -> Option<PathBuf> {
    executable("shilu-parsers")
}
fn installed(command: &str) -> bool {
    executable(command).is_some()
}
pub fn extensions() -> Value {
    json!({"parsers":parser().is_some(),"rightbrain":installed("shilu-rightbrain"),"vision":installed("wemm-omni-embed")})
}
#[cfg(unix)]
fn disk(p: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut data = std::mem::MaybeUninit::uninit();
    // statvfs initializes its output only on success.
    let s = unsafe {
        if libc::statvfs(name.as_ptr(), data.as_mut_ptr()) != 0 {
            return None;
        }
        data.assume_init()
    };
    Some((s.f_bavail as u128 * s.f_frsize as u128) as u64)
}
#[cfg(target_os = "macos")]
fn probe(p: &Path) -> (Option<u64>, Option<u64>, Option<u64>, bool) {
    fn sys(name: &std::ffi::CStr) -> Option<u64> {
        let mut n = 0u64;
        let mut size = 8;
        // sysctl writes at most size bytes to n.
        let ok = unsafe {
            libc::sysctlbyname(name.as_ptr(), (&mut n as *mut u64).cast(), &mut size, std::ptr::null_mut(), 0)
        };
        (ok == 0).then_some(n)
    }
    (sys(c"hw.memsize"), disk(p), None, sys(c"hw.optional.arm64") == Some(1))
}
#[cfg(target_os = "linux")]
fn probe(p: &Path) -> (Option<u64>, Option<u64>, Option<u64>, bool) {
    let ram = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines().find(|s| s.starts_with("MemTotal:"))?.split_whitespace().nth(1)?.parse::<u64>().ok()
        })
        .map(|n| n * 1024);
    let vram = fs::read_dir("/sys/class/drm")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| fs::read_to_string(e.path().join("device/mem_info_vram_total")).ok()?.trim().parse().ok())
        .max();
    (ram, disk(p), vram, false)
}
#[cfg(windows)]
fn probe(p: &Path) -> (Option<u64>, Option<u64>, Option<u64>, bool) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{Storage::FileSystem::GetDiskFreeSpaceExW, System::SystemInformation::*};
    let path: Vec<_> = p.as_os_str().encode_wide().chain([0]).collect();
    let mut m = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    let mut free = 0;
    // The path is NUL-terminated and both output buffers are live for the call.
    unsafe {
        let ram = (GlobalMemoryStatusEx(&mut m) != 0).then_some(m.ullTotalPhys);
        let disk = (GetDiskFreeSpaceExW(path.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut())
            != 0)
            .then_some(free);
        (ram, disk, None, false)
    }
}
pub fn tier(ram: u64, disk: u64, vram: u64, apple: bool, docs: usize, visual: usize) -> &'static str {
    if docs == 0 || ram < 16 {
        "light_text"
    } else if visual >= 5 && disk >= 20 && (apple && ram >= 24 || vram >= 8) {
        "visual_multimodal"
    } else {
        "standard_docs"
    }
}
pub fn info(ctx: &ContextPaths, report: &Value) -> Value {
    let (ram, disk, vram, apple) = probe(if ctx.dir.exists() { &ctx.dir } else { &ctx.home });
    let gib = |n: u64| (n + (1 << 29)) >> 30;
    let mut docs: usize = 0;
    let mut visual: usize = 0;
    let mut warnings = vec![];
    if disk.is_some_and(|d| d < 5 << 30) {
        warnings.push("low_disk")
    }
    if cfg!(windows) || std::env::var_os("WSL_DISTRO_NAME").is_some() {
        warnings.push("Windows and WSL2 homes use separate stores")
    }
    if report["competing_memory"].as_array().is_some_and(|a| !a.is_empty()) {
        warnings.push("competing_memory")
    }
    for c in report["sync"]["namespaces"].as_object().into_iter().flatten().map(|(_, v)| v) {
        if c["cloud_placeholder"].as_u64().unwrap_or(0) > 0 && !warnings.contains(&"cloud_placeholder") {
            warnings.push("cloud_placeholder")
        }
        for (k, n) in c["unsupported_doc"].as_object().into_iter().flatten() {
            let n = n.as_u64().unwrap_or(0) as usize;
            docs = docs.saturating_add(n);
            if matches!(k.as_str(), "pdf" | "pptx") {
                visual = visual.saturating_add(n)
            }
        }
    }
    let t = tier(ram.map_or(0, gib), disk.map_or(0, gib), vram.map_or(0, gib), apple, docs, visual);
    let mut clouds = [
        "Library/Mobile Documents/com~apple~CloudDocs",
        "OneDrive",
        "Dropbox",
        "Google Drive",
        "Library/CloudStorage",
    ]
    .into_iter()
    .filter(|d| ctx.home.join(d).is_dir())
    .collect::<Vec<_>>();
    if let Ok(entries) = ctx.home.join("Library/CloudStorage").read_dir() {
        for path in entries.flatten() {
            let name = path.file_name();
            for (prefix, display) in
                [("GoogleDrive", "Google Drive"), ("Dropbox", "Dropbox"), ("OneDrive", "OneDrive")]
            {
                if name.to_string_lossy().starts_with(prefix) && !clouds.contains(&display) {
                    clouds.push(display)
                }
            }
        }
    }
    if std::env::var_os("OneDrive").is_some() && !clouds.contains(&"OneDrive") {
        clouds.push("OneDrive")
    }
    json!({"ram_bytes":ram,"disk_free_bytes":disk,"vram_bytes":vram,"apple_silicon":apple,"recommended_tier":t,
 "headless":cfg!(target_os="linux")&&std::env::var_os("DISPLAY").is_none()&&std::env::var_os("WAYLAND_DISPLAY").is_none(),
 "uv":installed("uv"),"python3":installed("python3"),"cloud_drives":clouds,"warnings":warnings,
 "suggestion":match t{"visual_multimodal"=>Some("wemm-omni-embed"),"standard_docs"=>Some("uv tool install shilu-parsers"),_=>None}})
}
