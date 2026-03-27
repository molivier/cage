// cage — seccomp + landlock sandbox wrapper for CTF challenge binaries
//
// Loads seccomp filters and/or landlock rules from JSON files, closes inherited
// file descriptors, applies the sandbox, then exec()s the target binary.
//
// Both seccomp and landlock filters survive exec() because they live in the
// kernel's task_struct, not in userspace memory. PR_SET_NO_NEW_PRIVS prevents
// privilege escalation that could bypass the sandbox.

use std::fs;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

use clap::{Arg, Command as ClapCommand};
use landlock::{
    Access, AccessFs, BitFlags, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, path_beneath_rules, ABI,
};
use seccompiler::TargetArch;

/// Maximum Landlock ABI version cage will request.
/// The crate's default `BestEffort` mode silently drops unsupported rights on
/// older kernels, so this is a ceiling, not a hard requirement.
const LANDLOCK_ABI: ABI = ABI::V6;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("unsupported architecture: {0}")]
    Arch(#[from] seccompiler::BackendError),
    #[error("expected exactly one filter in {path}, found {count}")]
    FilterCount { path: String, count: usize },
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("failed to compile {path}: {source}")]
    Compile { path: String, source: seccompiler::Error },
    #[error("prctl(PR_SET_NO_NEW_PRIVS): {0}")]
    NoNewPrivs(std::io::Error),
    #[error("failed to apply seccomp filter: {0}")]
    SeccompApply(String),
    #[error("exec: {0}")]
    Exec(std::io::Error),
    #[error("failed to parse landlock config {path}: {source}")]
    LandlockConfig { path: String, source: serde_json::Error },
    #[error("unknown landlock access: \"{0}\" (expected: read, write, all, execute)")]
    LandlockAccess(String),
    #[error("landlock: {0}")]
    Landlock(String),
    #[error("at least one of --filter or --landlock is required")]
    NoSandbox,
}

#[derive(serde::Deserialize)]
struct LandlockRule {
    paths: Vec<String>,
    access: String,
}

#[derive(serde::Deserialize)]
struct LandlockConfig {
    rules: Vec<LandlockRule>,
}

/// Close all file descriptors above stderr (> 2) to prevent
/// use of inherited sockets via `read()`/`write()`.
fn close_inherited_fds() -> std::io::Result<()> {
    let fds: Vec<i32> = fs::read_dir("/proc/self/fd")?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&fd| fd > 2)
        .collect();

    for fd in fds {
        let rc = unsafe { libc::close(fd) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EBADF) {
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Load and compile a single seccomp JSON filter file.
/// The JSON file must contain exactly one named filter (the key name is ignored).
fn load_filter(path: &str, arch: TargetArch) -> Result<seccompiler::BpfProgram, Error> {
    let file = fs::File::open(path)?;
    let bpf_map = seccompiler::compile_from_json(file, arch)
        .map_err(|source| Error::Compile { path: path.to_string(), source })?;

    if bpf_map.len() != 1 {
        return Err(Error::FilterCount {
            path: path.to_string(),
            count: bpf_map.len(),
        });
    }

    bpf_map.into_values().next().ok_or_else(|| Error::FilterCount {
        path: path.to_string(),
        count: 0,
    })
}

fn parse_access(access: &str) -> Result<BitFlags<AccessFs>, Error> {
    match access {
        "read" => Ok(AccessFs::from_read(LANDLOCK_ABI)),
        "write" => Ok(AccessFs::from_write(LANDLOCK_ABI)),
        "all" => Ok(AccessFs::from_all(LANDLOCK_ABI)),
        "execute" => Ok(AccessFs::Execute.into()),
        other => Err(Error::LandlockAccess(other.to_string())),
    }
}

/// Apply Landlock filesystem restrictions from a JSON config.
fn apply_landlock(path: &str) -> Result<(), Error> {
    let file = fs::File::open(path)?;
    let config: LandlockConfig = serde_json::from_reader(file)
        .map_err(|source| Error::LandlockConfig { path: path.to_string(), source })?;

    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(LANDLOCK_ABI))
        .map_err(|e| Error::Landlock(e.to_string()))?
        .create()
        .map_err(|e| Error::Landlock(e.to_string()))?
        // cage handles PR_SET_NO_NEW_PRIVS explicitly later.
        .set_no_new_privs(false);

    for rule in &config.rules {
        let access = parse_access(&rule.access)?;
        ruleset = ruleset
            .add_rules(path_beneath_rules(&rule.paths, access))
            .map_err(|e: landlock::RulesetError| Error::Landlock(e.to_string()))?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| Error::Landlock(e.to_string()))?;

    match status.ruleset {
        RulesetStatus::NotEnforced => {
            eprintln!("cage: warning: landlock not enforced (kernel too old?)");
        }
        RulesetStatus::PartiallyEnforced => {
            eprintln!("cage: warning: landlock partially enforced (kernel does not support all requested features)");
        }
        RulesetStatus::FullyEnforced => {}
    }

    Ok(())
}

fn run() -> Result<(), Error> {
    let matches = ClapCommand::new("cage")
        .about("Seccomp + Landlock sandbox wrapper for CTF challenge binaries")
        .arg(Arg::new("filter")
            .short('f')
            .long("filter")
            .help("Path to a seccomp JSON filter (can be repeated)")
            .action(clap::ArgAction::Append))
        .arg(Arg::new("landlock")
            .short('l')
            .long("landlock")
            .help("Path to a Landlock JSON config for filesystem sandboxing"))
        .arg(Arg::new("binary")
            .help("Binary to execute")
            .required(true))
        .arg(Arg::new("args")
            .help("Arguments to pass to the binary")
            .trailing_var_arg(true)
            .allow_hyphen_values(true)
            .num_args(0..))
        .get_matches();

    let filter_paths: Vec<&String> = matches.get_many("filter")
        .map_or_else(Vec::new, Iterator::collect);
    let landlock_path: Option<&String> = matches.get_one("landlock");
    let binary: &String = matches.get_one("binary").ok_or_else(|| {
        Error::FilterCount { path: "binary".to_string(), count: 0 }
    })?;
    let binary_args: Vec<&String> = matches
        .get_many::<String>("args")
        .map_or_else(Vec::new, Iterator::collect);

    // At least one sandbox mechanism must be specified.
    if filter_paths.is_empty() && landlock_path.is_none() {
        return Err(Error::NoSandbox);
    }

    // Detect architecture at runtime via std::env::consts::ARCH.
    let arch = TargetArch::try_from(std::env::consts::ARCH)?;

    // Compile all seccomp JSON filters into BPF programs.
    let bpf_programs: Vec<seccompiler::BpfProgram> = filter_paths
        .iter()
        .map(|path| load_filter(path, arch))
        .collect::<Result<_, _>>()?;

    // Set no-new-privs early: required by both landlock restrict_self()
    // and seccomp apply_filter(). Idempotent — safe to call once here.
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        return Err(Error::NoNewPrivs(std::io::Error::last_os_error()));
    }

    // Apply Landlock filesystem restrictions (if configured).
    // Must happen before closing FDs (PathFd opens paths internally)
    // and before seccomp (which could block landlock syscalls).
    if let Some(ll_path) = landlock_path {
        apply_landlock(ll_path)?;
    }

    // Close all FDs > 2 (stdin/stdout/stderr kept).
    close_inherited_fds()?;

    // Install all seccomp filters. The kernel stacks them: each filter is
    // evaluated independently and the most restrictive result wins.
    for program in &bpf_programs {
        seccompiler::apply_filter(program)
            .map_err(|e| Error::SeccompApply(e.to_string()))?;
    }

    // Replace this process with the target binary.
    // Both seccomp and landlock restrictions are inherited across execve().
    let err = Command::new(binary).args(&binary_args).exec();
    Err(Error::Exec(err))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("cage: {e}");
        std::process::exit(1);
    }
}
