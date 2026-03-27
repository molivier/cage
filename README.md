# cage

A lightweight seccomp + Landlock sandbox wrapper for simple binaries.

`cage` applies seccomp syscall filters and/or Landlock filesystem restrictions from external JSON configs, then `exec()`s the target binary. Both policies survive `exec()` and require no recompilation to change.

## Build

```bash
cargo build --release
```

For a fully static binary (no glibc dependency):

```bash
cargo build --release --target x86_64-unknown-linux-musl
```

## Usage

```bash
cage [OPTIONS] <binary> [args...]
```

At least one of `-f` or `-l` is required.

Options:

- `-f, --filter <path>` — Path to a seccomp JSON filter (can be repeated)
- `-l, --landlock <path>` — Path to a Landlock JSON config for filesystem sandboxing

Examples:

```bash
# Seccomp only: block network syscalls
$ cage -f deny_network.json /bin/ls /
bin  etc  home  lib  proc  tmp  usr  var

$ cage -f deny_network.json /usr/bin/curl http://example.com
Bad system call   # SIGSYS from seccomp (with "trap" action)

# Landlock only: restrict filesystem access
$ cage -l landlock_fs.json /bin/ls /usr
bin  lib  sbin  share

$ cage -l landlock_fs.json /bin/ls /home
/bin/ls: cannot open directory '/home': Permission denied

# Both combined
$ cage -f deny_network.json -l landlock_fs.json /app/challenge
```

Stack multiple seccomp filters (the kernel evaluates all, most restrictive wins):

```bash
$ cage -f deny_network.json -f deny_ptrace.json /app/challenge
```

Typical Dockerfile entrypoint with socat:

```bash
socat tcp-listen:5000,reuseaddr,fork \
  exec:'stdbuf -o0 timeout -k 601 600 /app/cage -f /app/deny_network.json -l /app/landlock_fs.json /app/challenge'
```

## Seccomp filter format

The filter uses the [seccompiler JSON format](https://github.com/rust-vmm/seccompiler/blob/main/docs/json_format.md). Each JSON file must contain exactly one named filter (the key name is ignored by cage):

```json
{
    "cage": {
        "mismatch_action": "allow",
        "match_action": { "errno": 1 },
        "filter": [
            { "syscall": "socket" },
            { "syscall": "connect" }
        ]
    }
}
```

Use `"trap"` instead of `{"errno": 1}` to kill the process on violation (sends SIGSYS) rather than silently failing the syscall:

```json
{
    "cage": {
        "mismatch_action": "allow",
        "match_action": "trap",
        "filter": [
            { "syscall": "socket" }
        ]
    }
}
```

- **`mismatch_action`**: action for syscalls *not* in the filter (typically `"allow"`)
- **`match_action`**: action for syscalls *in* the filter
- **`filter`**: list of syscall rules to match

### Available seccomp actions

| Action | Effect |
|--------|--------|
| `"allow"` | Permit the syscall |
| `{"errno": N}` | Fail with errno N (e.g. 1 = EPERM) |
| `"trap"` | Send SIGSYS (kills the process, visible in debug) |
| `"kill_process"` | Kill immediately |
| `"log"` | Allow after logging |

## Landlock filesystem sandboxing

Restrict filesystem access using Linux [Landlock](https://landlock.io) (requires kernel 5.13+). Rules are defined in a JSON file:

```json
{
    "rules": [
        { "paths": ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc"], "access": "read" },
        { "paths": ["/dev/null", "/dev/zero", "/dev/urandom"],         "access": "read" },
        { "paths": ["/tmp"],                                            "access": "all" }
    ]
}
```

### Available access levels

| Access | Meaning |
|--------|---------|
| `"read"` | Execute + read files + list directories |
| `"write"` | Write files + create/remove entries |
| `"all"` | Full access (read + write) |
| `"execute"` | Execute only |

Any path not listed is denied. The crate uses `BestEffort` compatibility: if the kernel doesn't support Landlock, cage prints a warning but continues (seccomp still applies).

## How it works

1. Parse CLI arguments
2. Compile seccomp JSON filters into BPF programs
3. Set `PR_SET_NO_NEW_PRIVS` via `prctl(2)`
4. Apply Landlock filesystem restrictions (if configured)
5. Close all inherited file descriptors > 2 (stdin/stdout/stderr kept)
6. Install seccomp filters via `seccomp(2)`
7. `exec()` the target binary

### Why the sandbox survives `exec()`

Both seccomp and Landlock restrictions live in the kernel's `task_struct`, not in userspace memory. When `execve()` replaces the process image, the kernel retains all restrictions. `PR_SET_NO_NEW_PRIVS` ensures the new process cannot gain privileges that would bypass them.

## Security considerations

### Inherited file descriptors

If the parent process has open sockets before `cage` runs, a child could use `read()`/`write()` on those FDs (generic syscalls that cannot be blocked without breaking everything). Closing FDs > 2 before `exec()` mitigates this.

### Denylist vs allowlist

One can choose a **denylist** approach: everything is allowed except explicitly listed syscalls. This is a good fit for blocking quickly unwanted behaviours.

For a **hard sandbox**, a per-binary allowlist (only permit the exact syscalls the binary needs, deny everything else) is significantly safer -- any new or overlooked syscall is blocked by default. The seccompiler docs recommend this approach. Building an allowlist requires profiling the target binary (e.g. with `strace`), but `cage` supports both: just flip `mismatch_action` to `"kill_process"` and list allowed syscalls with `match_action: "allow"`.

## License

MIT
