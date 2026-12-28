use super::*;
use std::process::Command;

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub(crate) fn apply(ctx: &ContextPaths, install: bool) -> Result<()> {
    let suffix = &sha(ctx.db.as_os_str().as_encoded_bytes())[..12];
    let argv = [
        std::env::current_exe()?,
        PathBuf::from("--db"),
        ctx.db.clone(),
        PathBuf::from("--trust"),
        ctx.trust.clone(),
        PathBuf::from("sync"),
    ];
    let args = argv.iter().map(|p| p.to_str().context("invalid path")).collect::<Result<Vec<_>>>()?;
    ensure!(args.iter().all(|s| !s.contains(['\n', '\r', '"'])));
    platform(ctx, suffix, &args, install)
}
#[cfg(target_os = "macos")]
fn platform(ctx: &ContextPaths, suffix: &str, args: &[&str], install: bool) -> Result<()> {
    let dir = ctx.home.join("Library/LaunchAgents");
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    let ctl = |a: &[&str]| Command::new("/bin/launchctl").args(a).output();
    let label = format!("com.shilu.native-sync.{suffix}");
    let mut labels = BTreeSet::from([label.clone(), format!("com.shilu.sync-sources.{suffix}")]);
    if dir.try_exists()? {
        for f in dir.read_dir()? {
            let path = f?.path();
            if path.extension().is_none_or(|e| e != "plist") {
                continue;
            }
            let Some(name) = path.file_stem().and_then(|s| s.to_str()) else { continue };
            if !name.starts_with("com.shilu.sync-sources") && !name.starts_with("shilu-sync-sources") {
                continue;
            }
            ensure!(!path.is_symlink());
            let s = fs::read_to_string(&path)?;
            if s.contains(&xml(args[2])) && s.contains("sync_sources.py") {
                labels.insert(name.into());
            }
        }
    }
    let loaded = |unit: &str| -> Result<bool> {
        let out = ctl(&["print", unit])?;
        ensure!(
            out.status.success()
                || out.status.code() == Some(113)
                || String::from_utf8_lossy(&out.stderr).contains("Could not find service"),
            "launchd state unknown"
        );
        Ok(out.status.success())
    };
    for name in labels {
        let path = dir.join(format!("{name}.plist"));
        let unit = format!("{domain}/{name}");
        if !install && !path.try_exists()? {
            continue;
        }
        ensure!(!path.is_symlink());
        if loaded(&unit)? {
            ensure!(ctl(&["bootout", &unit])?.status.success() && !loaded(&unit)?, "launchd drain")
        }
        remove(&path)?;
    }
    if install {
        let path = dir.join(format!("{label}.plist"));
        atomic(&path, plist(&label, args).as_bytes())?;
        ensure!(
            ctl(&["bootstrap", &domain, path.to_str().context("plist")?])?.status.success()
                && loaded(&format!("{domain}/{label}"))?,
            "launchd install"
        );
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn platform(ctx: &ContextPaths, suffix: &str, args: &[&str], install: bool) -> Result<()> {
    let dir = ctx.home.join(".config/systemd/user");
    let ctl = |a: &[&str]| Command::new("systemctl").arg("--user").args(a).output();
    let label = format!("shilu-native-sync-{suffix}");
    let mut names = BTreeSet::from([label.clone(), format!("shilu-sync-sources-{suffix}")]);
    if dir.try_exists()? {
        for item in dir.read_dir()? {
            let p = item?.path();
            let name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if !name.starts_with("shilu-sync-sources") || p.extension().is_none_or(|e| e != "service") {
                continue;
            }
            ensure!(!p.is_symlink());
            let unit = fs::read_to_string(&p)?;
            if unit.contains("sync_sources.py") && unit.replace("%%", "%").contains(args[2]) {
                names.insert(name.into());
            }
        }
    }
    let mut changed = false;
    for name in names {
        let timer = format!("{name}.timer");
        let service = format!("{name}.service");
        if !dir.join(&timer).exists() && !dir.join(&service).exists() {
            continue;
        }
        ensure!(!dir.join(&timer).is_symlink() && !dir.join(&service).is_symlink());
        if dir.join(&timer).exists() {
            ensure!(ctl(&["disable", "--now", &timer])?.status.success());
            let state = ctl(&["is-enabled", &timer])?;
            ensure!(!state.status.success() && state.stdout == b"disabled\n", "legacy timer still enabled");
        }
        for unit in [&timer, &service] {
            if !dir.join(unit).exists() {
                continue;
            }
            ensure!(ctl(&["stop", unit])?.status.success());
            let state = ctl(&["show", "--property=ActiveState", "--value", unit])?;
            ensure!(state.status.success() && state.stdout == b"inactive\n", "systemd drain");
            remove(&dir.join(unit))?;
        }
        changed = true
    }
    let timer = format!("{label}.timer");
    if install {
        atomic(&dir.join(format!("{label}.service")), service(args).as_bytes())?;
        atomic(
            &dir.join(&timer),
            b"[Timer]\nOnStartupSec=15min\nOnUnitActiveSec=15min\n[Install]\nWantedBy=timers.target\n",
        )?;
    }
    if changed || install {
        ensure!(ctl(&["daemon-reload"])?.status.success())
    }
    if install {
        ensure!(
            ctl(&["enable", "--now", &timer])?.status.success() && ctl(&["is-active", &timer])?.status.success()
        )
    }
    Ok(())
}
#[cfg(windows)]
fn platform(ctx: &ContextPaths, suffix: &str, args: &[&str], install: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let label = format!("shilu-native-sync-{suffix}");
    let script = r#"$ErrorActionPreference='Stop'
 Get-ScheduledTask | Where-Object { $_.TaskName -eq $env:SHILU_TASK -or
 ($_.TaskName -like 'shilu-sync-sources*' -and ($_.Actions.Arguments -join ' ').Contains($env:SHILU_DB)) } | ForEach-Object {
 $_ | Disable-ScheduledTask | Out-Null
 $_ | Stop-ScheduledTask
 if (($_ | Get-ScheduledTaskInfo).LastTaskResult -eq 267009) { throw 'busy' }
 $_ | Unregister-ScheduledTask -Confirm:$false
 if (Get-ScheduledTask -TaskPath $_.TaskPath -TaskName $_.TaskName -ErrorAction SilentlyContinue) {throw 'still present'}
 }"#;
    ensure!(
        Command::new("powershell.exe")
            .creation_flags(0x08000000)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("SHILU_TASK", &label)
            .env("SHILU_DB", args[2])
            .output()?
            .status
            .success(),
        "task drain"
    );
    if install {
        let s = task_xml(args);
        let p = ctx.dir.join(format!("{label}.xml"));
        atomic(&p, s.as_bytes())?;
        let run = |a: &[&str]| Command::new("schtasks.exe").creation_flags(0x08000000).args(a).output();
        ensure!(
            run(&["/Create", "/TN", &label, "/XML", p.to_str().context("xml")?])?.status.success()
                && run(&["/Query", "/TN", &label])?.status.success(),
            "task install"
        );
        remove(&p)?;
    }
    Ok(())
}

/// Task Scheduler's Hidden flag affects its UI only. Use a hidden, noninteractive
/// process for the action too. Quote every argument as a PowerShell literal.
pub fn task_xml(args: &[&str]) -> String {
    let command = args.iter().map(|s| format!("'{}'", s.replace('\'', "''"))).collect::<Vec<_>>().join(" ");
    let argv = xml(&format!(
        "-NoProfile -NonInteractive -WindowStyle Hidden -Command \"& {command}; exit $LASTEXITCODE\""
    ));
    let exe = r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe";
    format!(
        r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><TimeTrigger><Repetition><Interval>PT15M</Interval></Repetition><StartBoundary>2025-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><Hidden>true</Hidden></Settings><Actions><Exec><Command>{exe}</Command><Arguments>{argv}</Arguments></Exec></Actions></Task>"#
    )
}

pub fn service(args: &[&str]) -> String {
    let command = args.iter().map(|s| json!(s).to_string().replace('%', "%%")).collect::<Vec<_>>().join(" ");
    format!("[Service]\nType=oneshot\nUMask=0077\nExecStart=:{command}\n")
}

pub fn plist(label: &str, args: &[&str]) -> String {
    let arguments = args.iter().map(|s| format!("<string>{}</string>", xml(s))).collect::<String>();
    let label = xml(label);
    format!(
        r#"<plist version="1.0"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array>{arguments}</array><key>StartInterval</key><integer>900</integer><key>Umask</key><integer>63</integer></dict></plist>"#
    )
}
