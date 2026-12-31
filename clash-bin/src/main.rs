
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

use human_panic::{Metadata, setup_panic};
#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
use tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[cfg(all(feature = "jemallocator-prof", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
mod jemalloc_stats;

#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
#[repr(transparent)]
pub struct MallocConfPtr(pub *const std::ffi::c_char);

#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
unsafe impl Sync for MallocConfPtr {}

#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
pub static malloc_conf: MallocConfPtr =
    MallocConfPtr(c"background_thread:true,max_background_threads:1,dirty_decay_ms:2000,muzzy_decay_ms:0,narenas:4,lg_tcache_max:16,thp:never,metadata_thp:disabled".as_ptr());

#[cfg(all(feature = "mimalloc", not(feature = "dhat-heap")))]
use mimalloc::{
    MiMalloc,
    sys::{mi_option_arena_purge_mult, mi_option_purge_delay, mi_option_set_default},
};

#[cfg(all(feature = "mimalloc", not(feature = "dhat-heap")))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[cfg(all(feature = "mimalloc", not(feature = "dhat-heap")))]
fn configure_mimalloc() {
    // Arena delay is purge_delay (ms) times arena_purge_mult. Keep env overrides.
    // SAFETY: Both options and values are valid scalar arguments. No pointers
    // cross the FFI boundary, and we set defaults before starting workers.
    unsafe {
        mi_option_set_default(mi_option_purge_delay, 250);
        mi_option_set_default(mi_option_arena_purge_mult, 1);
    }
}

extern crate clash_lib as clash;

use clap::Parser;
use clash::{RunExit, app::logging::{EventCollector, setup_logging}};
use tokio::{runtime::Builder, sync::broadcast};
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

#[cfg(not(unix))]
use tokio::signal::ctrl_c;
#[cfg(unix)]
mod restart_signal;
use sentry::ClientOptions;
#[cfg(unix)]
use std::{io, os::unix::process::CommandExt};
#[cfg(windows)]
use std::process::Stdio;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, exit},
};

#[derive(Parser, Debug)]
#[clap(author, about, long_about = None)]
struct Cli {
    #[clap(short, long, value_parser, value_name = "DIRECTORY")]
    directory: Option<PathBuf>,

    #[clap(
        short,
        long,
        visible_short_aliases = ['f'], // -f is used by clash, it is a compatibility option
        value_parser,
        value_name = "FILE",
        default_value = "config.yaml",
        help = "Specify configuration file"
    )]
    config: PathBuf,
    #[clap(
        short = 't',
        long,
        value_parser,
        default_value = "false",
        help = "Test configuration and exit"
    )]
    test_config: bool,
    #[clap(
        short,
        long,
        visible_short_aliases = ['V'],
        value_parser,
        default_value = "false",
        help = "Print clash-rs version and exit"
    )]
    version: bool,
    #[clap(short, long, help = "Additionally log to file")]
    log_file: Option<String>,

    #[clap(
        long,
        value_parser,
        default_value = "false",
        help = "Enable crash report to help improve clash"
    )]
    help_improve: bool,

    #[clap(
        long,
        visible_aliases = ["ext-ctl-pipe", "ext-ctl-unix"],
        value_parser,
        value_name = "IPC_PATH",
        help = "Specify the IPC path for the controller"
    )]
    controller_ipc: Option<String>,

    #[clap(
        long,
        help = "Enable compatibility mode, which make behaviors more consistent \
                with mihomo but may cause some issues. It is recommended to enable \
                this if you are using clash verge."
    )]
    compatibility: bool,

    #[clap(
        long,
        help = "Reject configuration files that contain unrecognised fields. By \
                default clash-rs silently ignores unknown fields so that profiles \
                shared with other clients (e.g. clash-for-android) load without \
                errors."
    )]
    strict_config: bool,
}

/// Returns `true` if the env var is set to `1` or `true` (case-insensitive).
fn env_truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"),
        Err(_) => false,
    }
}

fn main() -> anyhow::Result<()> {
    #[cfg(all(feature = "mimalloc", not(feature = "dhat-heap")))]
    configure_mimalloc();

    #[cfg(all(feature = "jemallocator-prof", not(feature = "dhat-heap"), not(feature = "mimalloc")))]
    jemalloc_stats::register()?;

    #[cfg(feature = "tailscale")]
    // SAFETY: main runs before clash-rs starts its Tokio runtime or worker threads.
    // Library embedders must set this variable before starting their threads.
    unsafe {
        std::env::set_var("TS_RS_EXPERIMENT", "this_is_unstable_software");
    }

    #[cfg(feature = "dhat-heap")]
    let _profiler = {
        let path = std::env::var("DHAT_FILE")
            .or_else(|_| std::env::var("DHAT_OUTPUT_FILE"))
            .unwrap_or_else(|_| "/tmp/dhat-heap.json".to_string());
        dhat::Profiler::builder().file_name(path).build()
    };

    // Those arguments are for compatibility with `mihomo`
    // Technically, I do not think `mihomo` is a modern/standard POSIX Cli program
    let args: Vec<String> = std::env::args()
        .map(|arg| match arg.as_str() {
            "-ext-ctl-unix" => "--ext-ctl-unix".to_string(),
            "-ext-ctl-pipe" => "--ext-ctl-pipe".to_string(),
            _ => arg,
        })
        .collect();
    let mut cli = Cli::parse_from(args);

    // Either `--compatibility` OR `CLASH_RS_COMPATIBILITY_MODE=1|true` enables
    // compatibility mode. The env var is useful when the command line is fixed
    // (containers, init systems, GUI launchers).
    cli.compatibility =
        cli.compatibility || env_truthy("CLASH_RS_COMPATIBILITY_MODE");

    if cli.version {
        let os = match env!("CLASH_TARGET_OS") {
            "macos" => "darwin",
            other => other,
        };
        let arch = match env!("CLASH_TARGET_ARCH") {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "x86" | "i686" => "386",
            other => other,
        };
        let target = env!("CLASH_TARGET_TRIPLE");
        let author = env!("CLASH_FORK_AUTHOR");
        let features = option_env!("CLASH_FEATURES").unwrap_or("");
        let features_str = if features.is_empty() { "none" } else { features };
        if target.is_empty() {
            println!(
                "{} {} (fork by {}) {}/{} features: {}",
                env!("CARGO_PKG_NAME"),
                env!("CLASH_VERSION_OVERRIDE"),
                author,
                os,
                arch,
                features_str
            );
        } else {
            println!(
                "{} {} (fork by {}) {}/{} ({}) features: {}",
                env!("CARGO_PKG_NAME"),
                env!("CLASH_VERSION_OVERRIDE"),
                author,
                os,
                arch,
                target,
                features_str
            );
        }
        exit(0)
    }

    let initial_cwd = std::env::current_dir()?;
    let effective_dir = cli.directory.as_ref().map(|dir| {
        if dir.is_absolute() {
            dir.clone()
        } else {
            initial_cwd.join(dir)
        }
    });

    let file = effective_dir
        .as_deref()
        .unwrap_or(&initial_cwd)
        .join(&cli.config)
        .to_string_lossy()
        .to_string();

    if !Path::new(&file).exists() {
        let default_config = "port: 7890";
        let mut config_file = match std::fs::File::create(&file) {
            Ok(config_file) => config_file,
            _ => {
                eprintln!("default profile cannot be created: {file}");
                exit(1);
            }
        };

        if config_file.write_all(default_config.as_bytes()).is_err() {
            eprintln!("default profile cannot be written: {file}");
            exit(1);
        };

        println!(
            "the configuration file cannot be found, the template has been created \
             and used: {file}"
        );
    }

    let parse_config = || {
        let cfg = clash::Config::File(file.clone());
        if cli.strict_config {
            cfg.try_parse_strict()
        } else {
            cfg.try_parse()
        }
    };

    if cli.test_config {
        match parse_config() {
            Ok(_) => {
                println!("configuration file {file} test is successful");
                exit(0);
            }
            Err(e) => {
                eprintln!("configuration file {file} test failed: {e}");
                exit(1);
            }
        }
    }

    // NOTE: set this up before Sentry
    setup_panic!(
        Metadata::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
            .authors(env!("CARGO_PKG_AUTHORS"))
            .homepage(env!("CARGO_PKG_HOMEPAGE"))
            .support(
                "Open an issue on GitHub: https://github.com/Watfaq/clash-rs/issues"
            )
    );

    let mut _guard = None;
    if cli.help_improve {
        _guard = Some(sentry::init((
            env!("SENTRY_DSN"),
            ClientOptions::new().maybe_release(sentry::release_name!()),
        )));
    }

    let mut config = parse_config()?;

    config.general.controller.external_controller_ipc = cli.controller_ipc.clone();
    if cli.compatibility {
        println!(
            "Compatibility mode enabled. This may cause some issues, but it is \
             recommended to enable this if you are using clash verge."
        );
        if let Some(dir) = &effective_dir {
            let abs = fs::canonicalize(dir)?;
            std::env::set_current_dir(&abs)?;
        }
        if config.general.mmdb.is_none() {
            config.general.mmdb = Some("Country.mmdb".to_string());
        }
        if config.general.geosite.is_none() {
            config.general.geosite = Some("geosite.dat".to_string());
        }
    }

    // Compatibility mode has already changed the process working directory.
    let cwd = if cli.compatibility {
        ".".to_owned()
    } else {
        effective_dir.unwrap_or_else(|| PathBuf::from(".")).to_string_lossy().into_owned()
    };
    let (log_tx, _) = broadcast::channel(100);
    let logging = setup_logging(
        config.general.log_level,
        EventCollector::new(vec![log_tx.clone()]),
        &cwd,
        cli.log_file,
    )?;
    let rt = Builder::new_multi_thread().enable_all().build()?;
    let exit_reason = rt.block_on(async {
        let cancel = CancellationToken::new();
        #[cfg(unix)]
        let stop = {
            restart_signal::install()?;
            let mut term = signal(SignalKind::terminate())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            async move {
                tokio::select! {
                    _ = term.recv() => {},
                    _ = interrupt.recv() => {},
                }
                Ok::<_, io::Error>(())
            }
        };
        #[cfg(not(unix))]
        let stop = ctrl_c();
        let core = clash::start(config, cwd, true, log_tx, cancel.clone());
        tokio::pin!(core);
        tokio::select! {
            biased;
            signal = stop => {
                cancel.cancel();
                core.await?;
                signal?;
                Ok(RunExit::Shutdown)
            }
            result = &mut core => result,
        }
    });
    drop(rt);
    drop(logging);
    let exit_reason = exit_reason?;

    if exit_reason == RunExit::Restart {
        drop(_guard);
        exec_restart(&initial_cwd)?;
    }

    Ok(())
}

fn exec_restart(initial_cwd: &Path) -> anyhow::Result<()> {
    let exec = std::env::current_exe()?;
    let mut cmd = Command::new(exec);
    cmd.args(std::env::args_os().skip(1))
        .envs(std::env::vars_os())
        .current_dir(initial_cwd);

    #[cfg(unix)]
    {
        if !restart_signal::commit_process_restart() {
            return Ok(());
        }
        let err = cmd.exec();
        Err(anyhow::anyhow!("failed to exec restarted process: {err}"))
    }
    #[cfg(windows)]
    {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()?;
        exit(0);
    }
}


#[cfg(test)]
mod env_truthy_tests {
    use super::env_truthy;
    use std::sync::Mutex;

    const KEY: &str = "CLASH_RS_COMPATIBILITY_MODE_TEST";
    // Cargo runs tests in parallel — serialize env-var mutation within this
    // module so the three cases don't observe each other's writes.
    static GUARD: Mutex<()> = Mutex::new(());

    fn with<F: FnOnce()>(value: Option<&str>, f: F) {
        let _g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
        match value {
            Some(v) => unsafe { std::env::set_var(KEY, v) },
            None => unsafe { std::env::remove_var(KEY) },
        }
        f();
        unsafe { std::env::remove_var(KEY) };
    }

    #[test]
    fn unset_is_false() {
        with(None, || assert!(!env_truthy(KEY)));
    }

    #[test]
    fn accepts_one_and_true_case_insensitive() {
        for v in ["1", "true", "TRUE", "True", " true ", "  1 "] {
            with(Some(v), || {
                assert!(env_truthy(KEY), "{v:?} should be truthy")
            });
        }
    }

    #[test]
    fn rejects_other_values() {
        for v in ["0", "false", "yes", "on", "", "2", "truthy"] {
            with(Some(v), || {
                assert!(!env_truthy(KEY), "{v:?} should be falsy")
            });
        }
    }
}
