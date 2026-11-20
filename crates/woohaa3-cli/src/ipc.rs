//! 跨平台本机 IPC 抽象（Unix Domain Socket / Windows Named Pipe）。
//!
//! * Unix：优先使用 `<state_dir>/runtime/daemon.sock`；若路径字节长度超过
//!   [`MAX_UNIX_SOCKET_PATH_BYTES`]（96 字节，为 macOS 104 字节 `SUN_LEN` 留出余量），
//!   自动折叠为 `<temp_dir>/wh3-<16hex>.sock`。
//! * Windows：使用 Named Pipe `\\.\pipe\woohaa3-cli-<sanitized_key>-<16hex>`
//!   （或直接使用以 `\\.\pipe\` 开头的显式 override）。
//! * 清理陈旧 socket 文件必须由调用方在获取 `WriterLock` 之后显式调用
//!   [`cleanup_stale_endpoint`]；[`IpcListener::bind`] 绝不在绑定前无条件删除已有文件。

#![allow(dead_code)]

use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Unix Domain Socket 默认路径的最大安全字节长度（避开 macOS 104 字节 `SUN_LEN` 限制）。
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;

/// Windows Named Pipe 命名空间前缀。
const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";

/// 统一的跨平台 IPC 端点表示。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpcEndpoint {
    /// Unix Domain Socket 文件路径。
    UnixSocket(PathBuf),
    /// Windows Named Pipe 名称（如 `\\.\pipe\woohaa3-cli-...`）。
    NamedPipe(String),
}

impl IpcEndpoint {
    /// 若为 Unix Socket 端点则返回路径引用。
    pub fn as_unix_path(&self) -> Option<&Path> {
        match self {
            Self::UnixSocket(path) => Some(path.as_path()),
            Self::NamedPipe(_) => None,
        }
    }

    /// 若为 Windows Named Pipe 端点则返回管道名引用。
    pub fn as_named_pipe(&self) -> Option<&str> {
        match self {
            Self::UnixSocket(_) => None,
            Self::NamedPipe(name) => Some(name.as_str()),
        }
    }
}

impl fmt::Display for IpcEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&endpoint_display(self))
    }
}

/// 将 [`IpcEndpoint`] 序列化为可写入 `identity.json` (`socketPath`) 的字符串。
pub fn endpoint_display(endpoint: &IpcEndpoint) -> String {
    match endpoint {
        IpcEndpoint::UnixSocket(path) => path.to_string_lossy().into_owned(),
        IpcEndpoint::NamedPipe(name) => name.clone(),
    }
}

/// 从字符串（例如 `identity.json` 的 `socketPath`）解析 [`IpcEndpoint`]。
pub fn endpoint_from_str(s: &str) -> IpcEndpoint {
    if is_named_pipe_str(s) {
        IpcEndpoint::NamedPipe(s.to_owned())
    } else {
        IpcEndpoint::UnixSocket(PathBuf::from(s))
    }
}

/// 按当前目标平台解析 daemon IPC 端点。
pub fn resolve_daemon_endpoint(
    state_dir: &Path,
    workspace_key: &str,
    override_socket: Option<&Path>,
) -> IpcEndpoint {
    #[cfg(windows)]
    {
        resolve_windows_daemon_endpoint(state_dir, workspace_key, override_socket)
    }
    #[cfg(not(windows))]
    {
        resolve_unix_daemon_endpoint(state_dir, workspace_key, override_socket)
    }
}

/// Unix 平台 daemon 端点解析（含 >96 字节短路径 SHA-256 hash 兜底）。
pub fn resolve_unix_daemon_endpoint(
    state_dir: &Path,
    workspace_key: &str,
    override_socket: Option<&Path>,
) -> IpcEndpoint {
    if let Some(override_path) = override_socket {
        return IpcEndpoint::UnixSocket(override_path.to_path_buf());
    }

    let candidate = state_dir.join("runtime").join("daemon.sock");
    if candidate.as_os_str().as_encoded_bytes().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return IpcEndpoint::UnixSocket(candidate);
    }

    let canonical_state = canonicalize_best_effort(state_dir);
    let canonical_state_and_workspace =
        format!("{}\0{}", canonical_state.to_string_lossy(), workspace_key);
    let hash = short_sha256_hex(&canonical_state_and_workspace, 16);
    IpcEndpoint::UnixSocket(std::env::temp_dir().join(format!("wh3-{hash}.sock")))
}

/// Windows 平台 daemon Named Pipe 端点解析。
///
/// * 当 `override_socket` 以 `\\.\pipe\` 开头时直接使用；
/// * 否则基于 `workspace_key` 与 `state_dir` 派生确定性、无碰撞的合法管道名
///   `\\.\pipe\woohaa3-cli-<sanitized_key>-<16hex>`。
pub fn resolve_windows_daemon_endpoint(
    state_dir: &Path,
    workspace_key: &str,
    override_socket: Option<&Path>,
) -> IpcEndpoint {
    if let Some(override_path) = override_socket {
        let raw = override_path.to_string_lossy();
        if is_named_pipe_str(&raw) {
            return IpcEndpoint::NamedPipe(raw.into_owned());
        }
        let sanitized = sanitize_pipe_segment(workspace_key);
        let canonical_state = canonicalize_best_effort(state_dir);
        let seed = format!(
            "{}\0{}\0{}",
            canonical_state.to_string_lossy(),
            workspace_key,
            raw
        );
        let hash = short_sha256_hex(&seed, 16);
        return IpcEndpoint::NamedPipe(format!(
            "{WINDOWS_PIPE_PREFIX}woohaa3-cli-{sanitized}-{hash}"
        ));
    }

    let sanitized = sanitize_pipe_segment(workspace_key);
    let canonical_state = canonicalize_best_effort(state_dir);
    let seed = format!("{}\0{}", canonical_state.to_string_lossy(), workspace_key);
    let hash = short_sha256_hex(&seed, 16);
    IpcEndpoint::NamedPipe(format!(
        "{WINDOWS_PIPE_PREFIX}woohaa3-cli-{sanitized}-{hash}"
    ))
}

/// 显式清理陈旧端点（仅在调用方持有 `WriterLock` 后调用）。
///
/// * Unix Socket：删除对应路径文件（`NotFound` 视为成功）。
/// * Windows Named Pipe：无操作（内核在最后一个句柄关闭后自动回收）。
pub fn cleanup_stale_endpoint(endpoint: &IpcEndpoint) -> io::Result<()> {
    match endpoint {
        IpcEndpoint::UnixSocket(path) => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
        IpcEndpoint::NamedPipe(_) => Ok(()),
    }
}

/// 跨平台 IPC 服务端监听器。
pub struct IpcListener {
    endpoint: IpcEndpoint,
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    current: tokio::sync::Mutex<tokio::net::windows::named_pipe::NamedPipeServer>,
}

impl IpcListener {
    /// 绑定指定 IPC 端点。
    ///
    /// * Unix：创建父目录（非共享临时目录时设为 `0700`）、绑定 `UnixListener`，并将 socket
    ///   文件权限设为 `0600`。**不会**预先删除已存在的 socket 文件；如需清理陈旧 socket，
    ///   请先持有 `WriterLock` 再显式调用 [`cleanup_stale_endpoint`]。
    /// * Windows：以 `first_pipe_instance(true)` 创建首个 Named Pipe 服务端实例。
    pub fn bind(endpoint: &IpcEndpoint) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let path = match endpoint {
                IpcEndpoint::UnixSocket(path) => path,
                IpcEndpoint::NamedPipe(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Windows named pipes are not supported on Unix",
                    ));
                }
            };

            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
                if !is_shared_temp_dir(parent) {
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
                }
            }

            let listener = tokio::net::UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

            Ok(Self {
                endpoint: endpoint.clone(),
                inner: listener,
            })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            let pipe_name = match endpoint {
                IpcEndpoint::NamedPipe(name) => name.clone(),
                IpcEndpoint::UnixSocket(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Unix domain sockets are not supported on Windows IPC listener",
                    ));
                }
            };

            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&pipe_name)?;

            Ok(Self {
                endpoint: endpoint.clone(),
                pipe_name,
                current: tokio::sync::Mutex::new(server),
            })
        }
    }

    /// 返回当前监听的端点。
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// 接受下一条客户端 IPC 连接。
    pub async fn accept(&self) -> io::Result<IpcStream> {
        #[cfg(unix)]
        {
            let (stream, _addr) = self.inner.accept().await?;
            Ok(IpcStream { inner: stream })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            let mut guard = self.current.lock().await;
            guard.connect().await?;
            // 立即预先创建下一个实例，避免高并发连接间隙客户端收到 ERROR_FILE_NOT_FOUND。
            let next = ServerOptions::new().create(&self.pipe_name)?;
            let connected = std::mem::replace(&mut *guard, next);
            drop(guard);
            Ok(IpcStream {
                inner: WindowsIpcStream::Server(connected),
            })
        }
    }
}

#[cfg(windows)]
enum WindowsIpcStream {
    Server(tokio::net::windows::named_pipe::NamedPipeServer),
    Client(tokio::net::windows::named_pipe::NamedPipeClient),
}

/// 跨平台异步 IPC 双向字节流（实现 `AsyncRead + AsyncWrite + Unpin + Send`）。
pub struct IpcStream {
    #[cfg(unix)]
    inner: tokio::net::UnixStream,
    #[cfg(windows)]
    inner: WindowsIpcStream,
}

impl IpcStream {
    /// 连接到指定的 IPC 端点。
    ///
    /// * Unix：调用 `tokio::net::UnixStream::connect`。
    /// * Windows：通过 `ClientOptions` 打开 Named Pipe，遇到 `ERROR_PIPE_BUSY` (231)
    ///   时执行有限次短重试。
    pub async fn connect(endpoint: &IpcEndpoint) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let path = match endpoint {
                IpcEndpoint::UnixSocket(path) => path,
                IpcEndpoint::NamedPipe(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Windows named pipes are not supported on Unix",
                    ));
                }
            };
            let stream = tokio::net::UnixStream::connect(path).await?;
            Ok(Self { inner: stream })
        }

        #[cfg(windows)]
        {
            use std::time::Duration;
            use tokio::net::windows::named_pipe::ClientOptions;

            const ERROR_PIPE_BUSY: i32 = 231;
            const MAX_BUSY_RETRIES: usize = 40;
            const BUSY_RETRY_DELAY: Duration = Duration::from_millis(25);

            let pipe_name = match endpoint {
                IpcEndpoint::NamedPipe(name) => name.as_str(),
                IpcEndpoint::UnixSocket(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Unix domain sockets are not supported on Windows IPC client",
                    ));
                }
            };

            let mut attempts = 0usize;
            loop {
                match ClientOptions::new().open(pipe_name) {
                    Ok(client) => {
                        return Ok(Self {
                            inner: WindowsIpcStream::Client(client),
                        });
                    }
                    Err(err)
                        if err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                            && attempts < MAX_BUSY_RETRIES =>
                    {
                        attempts += 1;
                        tokio::time::sleep(BUSY_RETRY_DELAY).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
}

impl AsyncRead for IpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsIpcStream::Server(s) => Pin::new(s).poll_read(cx, buf),
                WindowsIpcStream::Client(c) => Pin::new(c).poll_read(cx, buf),
            }
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsIpcStream::Server(s) => Pin::new(s).poll_write(cx, buf),
                WindowsIpcStream::Client(c) => Pin::new(c).poll_write(cx, buf),
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsIpcStream::Server(s) => Pin::new(s).poll_flush(cx),
                WindowsIpcStream::Client(c) => Pin::new(c).poll_flush(cx),
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsIpcStream::Server(s) => Pin::new(s).poll_shutdown(cx),
                WindowsIpcStream::Client(c) => Pin::new(c).poll_shutdown(cx),
            }
        }
    }
}

fn is_named_pipe_str(s: &str) -> bool {
    s.as_bytes()
        .get(..WINDOWS_PIPE_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(WINDOWS_PIPE_PREFIX.as_bytes()))
}

#[cfg(unix)]
fn is_shared_temp_dir(dir: &Path) -> bool {
    let sys_temp = std::env::temp_dir();
    if dir == sys_temp || dir == Path::new("/tmp") || dir == Path::new("/var/tmp") {
        return true;
    }
    if let (Ok(canon_dir), Ok(canon_temp)) =
        (std::fs::canonicalize(dir), std::fs::canonicalize(&sys_temp))
        && canon_dir == canon_temp
    {
        return true;
    }
    false
}

/// 尽力规范化路径：即使目标目录尚未创建，也对最近的已存在祖先执行 `canonicalize`
/// 并拼接剩余规范化片段，保证创建前后派生的短路径 / 管道名 hash 完全一致。
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let normalized = normalize_lexical(&abs);

    // 向上找到最近已存在的祖先进行 canonicalize（处理 macOS `/var` -> `/private/var` 等）。
    let mut existing = normalized.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                existing = parent;
            }
            _ => return normalized,
        }
    }

    let mut base = std::fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    base
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// 将 `workspace_key` 清洗为合法、简洁的 Named Pipe 名称片段（仅保留 ASCII 字母数字与 `-`/`_`）。
fn sanitize_pipe_segment(key: &str) -> String {
    const MAX_SEGMENT_LEN: usize = 32;
    let mut out = String::with_capacity(key.len().min(MAX_SEGMENT_LEN));
    let mut prev_dash = false;
    for ch in key.chars() {
        if out.len() >= MAX_SEGMENT_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
            prev_dash = ch == '-';
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "default".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// 计算 `input` 的 SHA-256 摘要并截取前 `hex_len` 个小写十六进制字符（最多 64）。
pub fn short_sha256_hex(input: &str, hex_len: usize) -> String {
    let digest = sha256(input.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex.truncate(hex_len.min(64));
    hex
}

/// 标准 FIPS 180-4 SHA-256（零额外依赖实现）。
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_stream_implements_required_async_traits() {
        fn assert_traits<T: AsyncRead + AsyncWrite + Unpin + Send>() {}
        assert_traits::<IpcStream>();
    }

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            short_sha256_hex("", 64),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            short_sha256_hex("abc", 64),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            short_sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 64),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(short_sha256_hex("abc", 16), "ba7816bf8f01cfea");
    }

    #[test]
    fn unix_short_path_uses_default_runtime_daemon_sock() {
        let state = Path::new("/tmp/wh3-state");
        let ep = resolve_unix_daemon_endpoint(state, "default", None);
        assert_eq!(
            ep,
            IpcEndpoint::UnixSocket(PathBuf::from("/tmp/wh3-state/runtime/daemon.sock"))
        );
        assert_eq!(endpoint_display(&ep), "/tmp/wh3-state/runtime/daemon.sock");
        assert_eq!(endpoint_from_str(&endpoint_display(&ep)), ep);
    }

    #[test]
    fn unix_long_path_over_100_bytes_folds_deterministically_to_short_hash() {
        let long_state = PathBuf::from(
            "/Users/alice/Library/Application Support/com.woohaa3.desktop/workspaces/very-long-organization-and-project-state-dir",
        );
        let candidate = long_state.join("runtime").join("daemon.sock");
        assert!(
            candidate.as_os_str().as_encoded_bytes().len() > 100,
            "test candidate must exceed 100 bytes"
        );

        let ep1 = resolve_unix_daemon_endpoint(&long_state, "ws-alpha", None);
        let ep2 = resolve_unix_daemon_endpoint(&long_state, "ws-alpha", None);
        assert_eq!(ep1, ep2, "folded path must be deterministic");

        let folded_path = ep1.as_unix_path().expect("expected UnixSocket");
        assert!(
            folded_path.starts_with(std::env::temp_dir()),
            "folded path {folded_path:?} must reside in temp_dir"
        );
        let file_name = folded_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 socket filename");
        assert!(
            file_name.starts_with("wh3-") && file_name.ends_with(".sock"),
            "unexpected filename: {file_name}"
        );
        let hex_part = &file_name["wh3-".len()..file_name.len() - ".sock".len()];
        assert_eq!(hex_part.len(), 16, "expected 16-char short sha256 hex");
        assert!(hex_part.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            folded_path.as_os_str().as_encoded_bytes().len() <= MAX_UNIX_SOCKET_PATH_BYTES,
            "folded path {folded_path:?} should stay within 96 bytes"
        );

        // 不同 workspace_key 或不同 state_dir 必须折叠为不同短路径，避免碰撞。
        let ep_other_ws = resolve_unix_daemon_endpoint(&long_state, "ws-beta", None);
        assert_ne!(ep1, ep_other_ws);

        let long_state_2 = long_state.join("sub");
        let ep_other_state = resolve_unix_daemon_endpoint(&long_state_2, "ws-alpha", None);
        assert_ne!(ep1, ep_other_state);
    }

    #[test]
    fn unix_override_socket_is_respected() {
        let state = Path::new("/tmp/state");
        let custom = Path::new("/tmp/custom-daemon.sock");
        let ep = resolve_unix_daemon_endpoint(state, "default", Some(custom));
        assert_eq!(ep, IpcEndpoint::UnixSocket(custom.to_path_buf()));
    }

    #[test]
    fn windows_named_pipe_naming_conventions_and_isolation() {
        let state_a = Path::new("/var/woohaa3/state-a");
        let state_b = Path::new("/var/woohaa3/state-b");

        // 1. 显式 \\.\pipe\ override 原样保留。
        let explicit = Path::new(r"\\.\pipe\woohaa3-custom-test");
        let ep_explicit = resolve_windows_daemon_endpoint(state_a, "ws", Some(explicit));
        assert_eq!(
            ep_explicit,
            IpcEndpoint::NamedPipe(r"\\.\pipe\woohaa3-custom-test".to_owned())
        );
        assert_eq!(
            endpoint_from_str(&endpoint_display(&ep_explicit)),
            ep_explicit
        );

        // 2. 默认派生命名符合 \\.\pipe\woohaa3-cli-<sanitized>-<16hex>，确定性且隔离多 state_dir。
        let ep_a1 = resolve_windows_daemon_endpoint(state_a, "my workspace/1", None);
        let ep_a2 = resolve_windows_daemon_endpoint(state_a, "my workspace/1", None);
        let ep_b = resolve_windows_daemon_endpoint(state_b, "my workspace/1", None);
        let ep_other_key = resolve_windows_daemon_endpoint(state_a, "other-ws", None);

        assert_eq!(ep_a1, ep_a2, "named pipe derivation must be deterministic");
        assert_ne!(
            ep_a1, ep_b,
            "different state_dir with same workspace_key must not collide"
        );
        assert_ne!(ep_a1, ep_other_key);

        let name = ep_a1.as_named_pipe().expect("expected NamedPipe");
        assert!(
            name.starts_with(r"\\.\pipe\woohaa3-cli-my-workspace-1-"),
            "unexpected pipe name: {name}"
        );
        let suffix = name
            .strip_prefix(r"\\.\pipe\woohaa3-cli-my-workspace-1-")
            .unwrap();
        assert_eq!(suffix.len(), 16);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!name[WINDOWS_PIPE_PREFIX.len()..].contains('\\'));
        assert_eq!(endpoint_from_str(name), ep_a1);

        // 3. 纯非法字符 workspace_key 回退到 default 段，依然生成合法管道名。
        let ep_weird = resolve_windows_daemon_endpoint(state_a, "///:::", None);
        let weird_name = ep_weird.as_named_pipe().unwrap();
        assert!(
            weird_name.starts_with(r"\\.\pipe\woohaa3-cli-default-"),
            "unexpected weird pipe name: {weird_name}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uds_loopback_read_write_permissions_and_explicit_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let unique = format!(
            "wh3-ipc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let sock_path = root.join("runtime").join("daemon.sock");
        let ep = IpcEndpoint::UnixSocket(sock_path.clone());

        // 预先放一个陈旧文件：bind 不得无条件删除它。
        std::fs::create_dir_all(sock_path.parent().unwrap()).unwrap();
        std::fs::write(&sock_path, b"stale").unwrap();
        assert!(
            IpcListener::bind(&ep).is_err(),
            "bind must not silently unlink existing socket file"
        );

        // 调用方获取锁后显式 cleanup，再 bind 成功。
        cleanup_stale_endpoint(&ep).unwrap();
        assert!(!sock_path.exists());

        let listener = IpcListener::bind(&ep).unwrap();
        assert_eq!(listener.endpoint(), &ep);

        let dir_mode = std::fs::metadata(sock_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "parent runtime dir must be 0700");

        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600, "socket file must be 0600");

        let server_task = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping-ipc");
            conn.write_all(b"pong-ipc").await.unwrap();
            conn.flush().await.unwrap();
        });

        let mut client = IpcStream::connect(&ep).await.unwrap();
        client.write_all(b"ping-ipc").await.unwrap();
        client.flush().await.unwrap();

        let mut reply = [0u8; 64];
        let n = client.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"pong-ipc");

        server_task.await.unwrap();
        cleanup_stale_endpoint(&ep).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_loopback_read_write() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let unique = format!(
            "wh3-ipc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ep = IpcEndpoint::NamedPipe(format!(r"\\.\pipe\woohaa3-cli-{unique}"));
        let listener = IpcListener::bind(&ep).unwrap();
        assert_eq!(listener.endpoint(), &ep);

        let server_task = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping-pipe");
            conn.write_all(b"pong-pipe").await.unwrap();
            conn.flush().await.unwrap();
        });

        let mut client = IpcStream::connect(&ep).await.unwrap();
        client.write_all(b"ping-pipe").await.unwrap();
        client.flush().await.unwrap();

        let mut reply = [0u8; 64];
        let n = client.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"pong-pipe");

        server_task.await.unwrap();
        cleanup_stale_endpoint(&ep).unwrap();
    }
}
