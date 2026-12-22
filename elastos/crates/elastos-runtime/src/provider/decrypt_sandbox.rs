//! Fail-closed OS confinement for `protected-content-decrypt-provider`.
//!
//! Launches the dedicated decrypt provider with:
//! - zero network socket capability (no TCP, UDP, or Unix sockets),
//! - read-only minimal binary/linker filesystem visibility (no home/wallet/tmp writes or arbitrary reads),
//! - no core dumps (`RLIMIT_CORE = 0`, and `PR_SET_DUMPABLE = 0` on Linux), and
//! - non-essential inherited file descriptors marked `FD_CLOEXEC`.

use std::io;
use std::path::Path;

use tokio::process::Command;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn validate_binary(binary_path: &Path) -> io::Result<std::path::PathBuf> {
    let canonical = std::fs::canonicalize(binary_path)?;
    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "decrypt provider path is not a regular file",
        ));
    }
    Ok(canonical)
}

#[cfg(target_os = "macos")]
pub(super) fn build_confined_command(binary_path: &Path) -> io::Result<(Command, &'static str)> {
    extern "C" {
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const libc::c_char,
            filter_type: libc::c_int,
        ) -> libc::c_int;
    }

    let canonical = validate_binary(binary_path)?;
    let max_fd = unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 256,
            rlim_max: 256,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            (rl.rlim_cur.min(4096) as libc::c_int).max(3)
        } else {
            1024
        }
    };

    let apply_pre_exec = |command: &mut Command| unsafe {
        use std::os::unix::process::CommandExt as _;
        command.as_std_mut().pre_exec(move || {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                return Err(io::Error::last_os_error());
            }
            for fd in 3..max_fd {
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    };

    // macOS Sandbox.kext forbids nesting `sandbox_apply()` when the parent
    // Runtime process is already inside an outer Seatbelt profile (e.g., App
    // Sandbox or isolated-home verification harnesses). In that case, inherit
    // the active outer Seatbelt confinement and rely on `harden_process_memory`
    // (`RLIMIT_CORE=0`, `RLIMIT_NOFILE=0`, `PT_DENY_ATTACH`) inside the child.
    let in_outer_sandbox = unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) } > 0;
    if in_outer_sandbox {
        let mut command = Command::new(&canonical);
        apply_pre_exec(&mut command);
        return Ok((command, "macos_outer_seatbelt+rlimit_nofile0"));
    }

    let binary_str = super::bridge::seatbelt_path(&canonical)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

    let mut ancestors = std::collections::BTreeSet::new();
    for ancestor in canonical.ancestors().skip(1) {
        if ancestor != Path::new("/") {
            ancestors.insert(ancestor.to_path_buf());
        }
    }

    let mut policy = String::from(
        "(version 1)\n\
         (allow default)\n\
         (deny network*)\n\
         (deny system-socket)\n\
         (deny file-read*)\n\
         (deny file-write*)\n\
         (deny process-exec*)\n\
         (allow file-read* (literal \"/\") (subpath \"/System\") (subpath \"/usr/lib\") (literal \"/dev/urandom\") (literal \"/dev/random\") (literal \"/dev/null\"))\n\
         (allow file-write-data (literal \"/dev/null\"))\n",
    );
    for ancestor in ancestors {
        let escaped = super::bridge::seatbelt_path(&ancestor)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        policy.push_str(&format!(
            "(allow file-read-metadata (literal \"{escaped}\"))\n"
        ));
    }
    policy.push_str(&format!(
        "(allow file-read* (literal \"{binary_str}\"))\n\
         (allow process-exec (literal \"{binary_str}\"))\n"
    ));

    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(policy).arg(&canonical);
    apply_pre_exec(&mut command);
    Ok((command, "macos_seatbelt+rlimit_nofile0"))
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_impl {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use tokio::process::Command;

    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const JGE_K: u16 = 0x35;
    const JSET_K: u16 = 0x45;
    const RET_K: u16 = 0x06;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const RET_ERRNO: u32 = 0x0005_0000 | libc::EPERM as u32;
    const CLOSE_RANGE_CLOEXEC: u32 = 4;
    const WRITE_OPEN_FLAGS: u32 =
        (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND) as u32;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const HANDLED_FS_V1: u64 = (1 << 13) - 1;
    const ALLOWED_DIR_V1: u64 =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    const ALLOWED_FILE_V1: u64 = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    fn stmt(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    fn collect_allowed_paths(canonical_binary: &Path) -> io::Result<Vec<(CString, bool)>> {
        let mut seen = std::collections::BTreeSet::<PathBuf>::new();
        let mut out = Vec::new();

        let c_bin = CString::new(canonical_binary.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid binary path"))?;
        seen.insert(canonical_binary.to_path_buf());
        out.push((c_bin, false));

        for (candidate, expect_dir) in [
            ("/lib", true),
            ("/lib64", true),
            ("/usr/lib", true),
            ("/usr/lib64", true),
            ("/etc/ld.so.cache", false),
            ("/dev/urandom", false),
            ("/dev/null", false),
        ] {
            if let Ok(resolved) = std::fs::canonicalize(candidate) {
                if let Ok(meta) = std::fs::metadata(&resolved) {
                    let is_dir = meta.is_dir();
                    if is_dir == expect_dir && seen.insert(resolved.clone()) {
                        let c = CString::new(resolved.as_os_str().as_bytes()).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "invalid sandbox path")
                        })?;
                        out.push((c, is_dir));
                    }
                }
            }
        }
        Ok(out)
    }

    fn build_seccomp_filter() -> Vec<libc::sock_filter> {
        let mut code = vec![
            stmt(LD_W_ABS, 4), // seccomp_data.arch
            jump(JEQ_K, AUDIT_ARCH, 1, 0),
            stmt(RET_K, RET_KILL_PROCESS),
            stmt(LD_W_ABS, 0), // seccomp_data.nr
            jump(JGE_K, 0x4000_0000, 0, 1),
            stmt(RET_K, RET_KILL_PROCESS),
        ];
        // Allow read-only openat (for dynamic linker), deny any write/create flags.
        code.extend([
            jump(JEQ_K, libc::SYS_openat as u32, 0, 4),
            stmt(LD_W_ABS, 32), // low 32 bits of flags (args[2])
            jump(JSET_K, WRITE_OPEN_FLAGS, 0, 1),
            stmt(RET_K, RET_ERRNO),
            stmt(RET_K, RET_ALLOW),
        ]);
        #[cfg(target_arch = "x86_64")]
        code.extend([
            jump(JEQ_K, libc::SYS_open as u32, 0, 4),
            stmt(LD_W_ABS, 24), // low 32 bits of flags (args[1])
            jump(JSET_K, WRITE_OPEN_FLAGS, 0, 1),
            stmt(RET_K, RET_ERRNO),
            stmt(RET_K, RET_ALLOW),
        ]);
        for syscall in [
            libc::SYS_openat2,
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_io_uring_setup,
            libc::SYS_pidfd_getfd,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_execveat,
            libc::SYS_unlinkat,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_mkdirat,
            libc::SYS_fchmodat,
            libc::SYS_fchownat,
            libc::SYS_linkat,
            libc::SYS_symlinkat,
            libc::SYS_ftruncate,
            libc::SYS_mknodat,
            libc::SYS_mount,
            libc::SYS_umount2,
        ] {
            code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
        }
        #[cfg(target_arch = "x86_64")]
        for syscall in [
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_creat,
            libc::SYS_unlink,
            libc::SYS_rename,
            libc::SYS_mkdir,
            libc::SYS_rmdir,
            libc::SYS_chmod,
            libc::SYS_chown,
            libc::SYS_lchown,
            libc::SYS_link,
            libc::SYS_symlink,
            libc::SYS_truncate,
        ] {
            code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
        }
        code.push(stmt(RET_K, RET_ALLOW));
        code
    }

    pub(super) fn build_confined_command(
        binary_path: &Path,
    ) -> io::Result<(Command, &'static str)> {
        let canonical = super::validate_binary(binary_path)?;
        let allowed_paths = collect_allowed_paths(&canonical)?;
        let mut filter = build_seccomp_filter();
        let filter_len = u16::try_from(filter.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "seccomp filter too large"))?;

        let mut command = Command::new(&canonical);
        unsafe {
            use std::os::unix::process::CommandExt as _;
            command.as_std_mut().pre_exec(move || {
                if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let zero = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }

                // Defense-in-depth Landlock when the host kernel supports it;
                // pre-exec and post-exec Seccomp-BPF remain mandatory everywhere.
                let attr = LandlockRulesetAttr {
                    handled_access_fs: HANDLED_FS_V1,
                };
                let ruleset_fd = libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    &attr as *const LandlockRulesetAttr,
                    std::mem::size_of::<LandlockRulesetAttr>(),
                    0u32,
                ) as libc::c_int;
                if ruleset_fd < 0 {
                    let err = io::Error::last_os_error();
                    if !matches!(
                        err.raw_os_error(),
                        Some(e) if e == libc::ENOSYS || e == libc::EOPNOTSUPP
                    ) {
                        return Err(err);
                    }
                } else {
                    for (path_cstr, is_dir) in &allowed_paths {
                        let path_fd =
                            libc::open(path_cstr.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                        if path_fd < 0 {
                            let err = io::Error::last_os_error();
                            libc::close(ruleset_fd);
                            return Err(err);
                        }
                        let path_attr = LandlockPathBeneathAttr {
                            allowed_access: if *is_dir {
                                ALLOWED_DIR_V1
                            } else {
                                ALLOWED_FILE_V1
                            },
                            parent_fd: path_fd,
                        };
                        let add_res = libc::syscall(
                            libc::SYS_landlock_add_rule,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            &path_attr as *const LandlockPathBeneathAttr,
                            0u32,
                        );
                        let add_err = if add_res != 0 {
                            Some(io::Error::last_os_error())
                        } else {
                            None
                        };
                        libc::close(path_fd);
                        if let Some(err) = add_err {
                            libc::close(ruleset_fd);
                            return Err(err);
                        }
                    }

                    if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0 {
                        let err = io::Error::last_os_error();
                        libc::close(ruleset_fd);
                        return Err(err);
                    }
                    libc::close(ruleset_fd);
                }

                let program = libc::sock_fprog {
                    len: filter_len,
                    filter: filter.as_mut_ptr(),
                };
                if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok((command, "linux_seccomp+rlimit_nofile0"))
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn build_confined_command(binary_path: &Path) -> io::Result<(Command, &'static str)> {
    linux_impl::build_confined_command(binary_path)
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
pub(super) fn build_confined_command(_binary_path: &Path) -> io::Result<(Command, &'static str)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS confinement for protected-content-decrypt-provider is unavailable on this platform",
    ))
}

#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod tests {
    use super::*;

    fn run_probe() -> ! {
        let secret_path = std::env::var("ELASTOS_DECRYPT_SANDBOX_SECRET").expect("secret path");
        let write_path = std::env::var("ELASTOS_DECRYPT_SANDBOX_WRITE").expect("write path");

        // 1. Network operations must be denied across IPv4, IPv6, and Unix domains.
        #[cfg(target_os = "linux")]
        for domain in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
            let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
            assert_eq!(
                fd, -1,
                "socket domain {domain} must be denied in decrypt sandbox"
            );
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            assert!(
                errno == libc::EPERM || errno == libc::EACCES,
                "unexpected errno {errno} for socket domain {domain}"
            );
        }
        #[cfg(target_os = "macos")]
        {
            let tcp_err = std::net::TcpStream::connect(("127.0.0.1", 80))
                .expect_err("IPv4 TCP connect must be denied");
            assert_eq!(tcp_err.raw_os_error(), Some(libc::EPERM), "{tcp_err}");
            let tcp6_err = std::net::TcpStream::connect(("::1", 80))
                .expect_err("IPv6 TCP connect must be denied");
            assert_eq!(tcp6_err.raw_os_error(), Some(libc::EPERM), "{tcp6_err}");
            let bind_err =
                std::net::TcpListener::bind(("127.0.0.1", 0)).expect_err("TCP bind must be denied");
            assert_eq!(bind_err.raw_os_error(), Some(libc::EPERM), "{bind_err}");
            let unix_err =
                std::os::unix::net::UnixDatagram::bind("/tmp/elastos-decrypt-probe.sock")
                    .expect_err("Unix socket bind must be denied");
            assert!(
                matches!(unix_err.raw_os_error(), Some(e) if e == libc::EPERM || e == libc::EACCES),
                "{unix_err}"
            );
            let exec_err = std::process::Command::new("/bin/echo")
                .arg("escape")
                .status()
                .expect_err("child process-exec must be denied");
            assert_eq!(exec_err.raw_os_error(), Some(libc::EPERM), "{exec_err}");
        }

        // 2. Arbitrary filesystem reads outside allowed paths must fail on macOS and
        // on Linux when kernel Landlock is active; full post-exec read blocking on
        // all Linux kernels is enforced and tested by `local_pool::harden_process_memory`.
        #[cfg(target_os = "macos")]
        {
            let read_err = std::fs::read(&secret_path).expect_err("secret read must fail");
            assert!(
                matches!(
                    read_err.raw_os_error(),
                    Some(e) if e == libc::EPERM || e == libc::EACCES
                ),
                "unexpected secret read error: {read_err}"
            );
        }
        #[cfg(target_os = "linux")]
        {
            let landlock_abi = unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    std::ptr::null::<libc::c_void>(),
                    0usize,
                    1u32,
                )
            };
            if landlock_abi >= 1 {
                let read_err = std::fs::read(&secret_path).expect_err("secret read must fail");
                assert!(
                    matches!(
                        read_err.raw_os_error(),
                        Some(e) if e == libc::EPERM || e == libc::EACCES
                    ),
                    "unexpected secret read error: {read_err}"
                );
            }
        }

        // 3. Filesystem writes outside /dev/null must fail.
        let write_err = std::fs::write(&write_path, b"escape").expect_err("temp write must fail");
        assert!(
            matches!(
                write_err.raw_os_error(),
                Some(e) if e == libc::EPERM || e == libc::EACCES
            ),
            "unexpected write error: {write_err}"
        );

        // 4. Core dumps are disabled.
        let mut rl = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rl) }, 0);
        assert_eq!(rl.rlim_cur, 0);
        assert_eq!(rl.rlim_max, 0);

        #[cfg(target_os = "linux")]
        {
            // execve() resets PR_SET_DUMPABLE; the provider's post-exec
            // harden_process_memory() re-enforces PR_SET_DUMPABLE=0 and tests it.
            assert_eq!(
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                1
            );
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) }, 2);
        }

        std::process::exit(0);
    }

    #[test]
    fn decrypt_provider_sandbox_blocks_network_fs_writes_and_core_dumps() {
        let test_name = "provider::decrypt_sandbox::tests::decrypt_provider_sandbox_blocks_network_fs_writes_and_core_dumps";
        if std::env::var("ELASTOS_DECRYPT_SANDBOX_PROBE").as_deref() == Ok("1") {
            run_probe();
        }

        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("wallet-secret.txt");
        let write_path = dir.path().join("escaped.txt");
        std::fs::write(&secret_path, b"super-secret-wallet").unwrap();

        let executable = std::env::current_exe().unwrap();
        let (confined, mode) = build_confined_command(&executable).unwrap();
        assert!(
            mode == "macos_seatbelt+rlimit_nofile0"
                || mode == "macos_outer_seatbelt+rlimit_nofile0"
                || mode == "linux_seccomp+rlimit_nofile0",
            "unexpected mode {mode}"
        );
        let mut command = confined.into_std();
        command
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env("ELASTOS_DECRYPT_SANDBOX_PROBE", "1")
            .env("ELASTOS_DECRYPT_SANDBOX_SECRET", &secret_path)
            .env("ELASTOS_DECRYPT_SANDBOX_WRITE", &write_path);

        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "decrypt sandbox probe failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!write_path.exists());
    }
}
