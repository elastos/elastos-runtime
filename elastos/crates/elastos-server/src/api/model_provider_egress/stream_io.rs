//! Nonblocking Unix-stream response writers that abort immediately on hosted End or revocation.

use std::future::Future as _;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};

use super::super::hosted_egress_admission::{revocation_domain, AdmissionGate, RevocationDomain};
use super::{
    current_grant_for, current_job_binding, Destination, EffectRequest, AUTHORITY_CHECK_INTERVAL,
    HOSTED_ACCESS_ENDED_LINE,
};

#[derive(Clone)]
pub(super) struct GrantSnapshot {
    domain: Arc<RevocationDomain>,
    epoch: u64,
    auth: Option<(Arc<RevocationDomain>, u64)>,
    exclusive_expires_at_ms: u64,
}

impl GrantSnapshot {
    pub(super) fn still_valid_sync(&self) -> bool {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(u64::MAX);
        let primary_ok = self.domain.writers_in_flight() == 0 && self.domain.epoch() == self.epoch;
        let auth_ok = match self.auth {
            None => true,
            Some((ref d, e)) => d.writers_in_flight() == 0 && d.epoch() == e,
        };
        primary_ok && auth_ok && now_ms < self.exclusive_expires_at_ms
    }

    pub(super) fn with_read_fence<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        match self.auth {
            None => self.domain.with_read_fence(f),
            Some((ref auth_domain, _)) => {
                let d_ptr = Arc::as_ptr(&self.domain) as usize;
                let a_ptr = Arc::as_ptr(auth_domain) as usize;
                let (first, second) = if d_ptr <= a_ptr {
                    (&self.domain, auth_domain)
                } else {
                    (auth_domain, &self.domain)
                };
                first
                    .with_read_fence(|| second.with_read_fence(f))
                    .flatten()
            }
        }
    }
}

pub(super) struct RevocationWatcher {
    primary: tokio::sync::watch::Receiver<u64>,
    auth: Option<tokio::sync::watch::Receiver<u64>>,
}

impl RevocationWatcher {
    pub(super) fn borrow_and_update(&mut self) {
        self.primary.borrow_and_update();
        if let Some(ref mut auth) = self.auth {
            auth.borrow_and_update();
        }
    }

    pub(super) async fn changed(&mut self) {
        match self.auth {
            None => {
                let _ = self.primary.changed().await;
            }
            Some(ref mut auth) => {
                tokio::select! {
                    _ = self.primary.changed() => {}
                    _ = auth.changed() => {}
                }
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct DiskGrantProbe(Arc<DiskGrantProbeInner>);

struct DiskGrantProbeInner {
    data_dir: PathBuf,
    domain: Arc<RevocationDomain>,
    auth_domain: Option<Arc<RevocationDomain>>,
    request: EffectRequest,
    destination: Destination,
    backend_id: String,
    check_job_binding: bool,
    owner_proof_binding_id: Option<String>,
    #[cfg(test)]
    always_ok: bool,
}

impl DiskGrantProbe {
    fn domains_for(data_dir: &Path) -> (Arc<RevocationDomain>, Option<Arc<RevocationDomain>>) {
        let domain = revocation_domain(data_dir);
        let auth_dir = crate::api::gateway::home_launch_auth_data_dir(data_dir);
        let auth_dom = revocation_domain(&auth_dir);
        let auth_domain = if Arc::ptr_eq(&domain, &auth_dom) {
            None
        } else {
            Some(auth_dom)
        };
        (domain, auth_domain)
    }

    pub(super) fn subscribe_revocations(&self) -> RevocationWatcher {
        RevocationWatcher {
            primary: self.0.domain.subscribe(),
            auth: self.0.auth_domain.as_ref().map(|d| d.subscribe()),
        }
    }

    pub(super) fn new(
        data_dir: &Path,
        request: &EffectRequest,
        destination: &Destination,
        backend_id: &str,
        check_job_binding: bool,
    ) -> Self {
        let (domain, auth_domain) = Self::domains_for(data_dir);
        Self(Arc::new(DiskGrantProbeInner {
            data_dir: data_dir.to_path_buf(),
            domain,
            auth_domain,
            request: request.clone(),
            destination: destination.clone(),
            backend_id: backend_id.to_string(),
            check_job_binding,
            owner_proof_binding_id: None,
            #[cfg(test)]
            always_ok: false,
        }))
    }

    pub(super) fn new_offer_grant(
        data_dir: &Path,
        offer_id: &str,
        effect: &str,
        method: reqwest::Method,
        destination: &Destination,
        owner_proof_binding_id: &str,
    ) -> Self {
        let (domain, auth_domain) = Self::domains_for(data_dir);
        Self(Arc::new(DiskGrantProbeInner {
            data_dir: data_dir.to_path_buf(),
            domain,
            auth_domain,
            request: EffectRequest {
                offer_id: offer_id.to_string(),
                effect: effect.to_string(),
                run_id: String::new(),
                request_id: String::new(),
                job_id: None,
                method,
                body: Vec::new(),
            },
            destination: destination.clone(),
            backend_id: String::new(),
            check_job_binding: false,
            owner_proof_binding_id: Some(owner_proof_binding_id.to_string()),
            #[cfg(test)]
            always_ok: false,
        }))
    }

    #[cfg(test)]
    fn always_ok_with_domains(
        domain: Arc<RevocationDomain>,
        auth_domain: Option<Arc<RevocationDomain>>,
    ) -> Self {
        Self(Arc::new(DiskGrantProbeInner {
            data_dir: PathBuf::new(),
            domain,
            auth_domain,
            request: EffectRequest {
                offer_id: String::new(),
                effect: String::new(),
                run_id: String::new(),
                request_id: String::new(),
                job_id: None,
                method: reqwest::Method::GET,
                body: Vec::new(),
            },
            destination: Destination {
                url: reqwest::Url::parse("https://example.invalid").unwrap(),
                grant_url: String::new(),
                credential: None,
                job_backend_id: None,
                provider: String::new(),
                configuration_id: String::new(),
                fixture_ca_pem: None,
            },
            backend_id: String::new(),
            check_job_binding: false,
            owner_proof_binding_id: None,
            always_ok: true,
        }))
    }

    #[cfg(test)]
    pub(super) fn always_ok() -> Self {
        Self::always_ok_with_domains(RevocationDomain::new_isolated(), None)
    }

    #[cfg(test)]
    pub(super) fn always_ok_for(data_dir: &Path) -> Self {
        let (domain, auth_domain) = Self::domains_for(data_dir);
        Self::always_ok_with_domains(domain, auth_domain)
    }

    /// Reads disk authority off the Tokio worker pool using an optimistic revocation-epoch
    /// seqlock so any returned snapshot can later be re-verified synchronously in nanoseconds.
    pub(super) async fn snapshot(&self) -> Option<GrantSnapshot> {
        #[cfg(test)]
        if self.0.always_ok {
            loop {
                while self.0.domain.writers_in_flight() > 0
                    || self
                        .0
                        .auth_domain
                        .as_ref()
                        .is_some_and(|d| d.writers_in_flight() > 0)
                {
                    tokio::task::yield_now().await;
                }
                let epoch = self.0.domain.epoch();
                let auth_epoch = self
                    .0
                    .auth_domain
                    .as_ref()
                    .map(|d| (Arc::clone(d), d.epoch()));
                fence(Ordering::SeqCst);
                let ok = self.0.domain.writers_in_flight() == 0
                    && self.0.domain.epoch() == epoch
                    && auth_epoch
                        .as_ref()
                        .is_none_or(|(d, e)| d.writers_in_flight() == 0 && d.epoch() == *e);
                if ok {
                    return Some(GrantSnapshot {
                        domain: Arc::clone(&self.0.domain),
                        epoch,
                        auth: auth_epoch,
                        exclusive_expires_at_ms: u64::MAX,
                    });
                }
            }
        }
        let inner = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let mut retries = 0u32;
            loop {
                if inner.domain.writers_in_flight() > 0
                    || inner
                        .auth_domain
                        .as_ref()
                        .is_some_and(|d| d.writers_in_flight() > 0)
                {
                    retries += 1;
                    if retries > 8 {
                        std::thread::sleep(Duration::from_millis(1));
                    } else {
                        std::thread::yield_now();
                    }
                    continue;
                }
                let epoch = inner.domain.epoch();
                let auth_epoch = inner
                    .auth_domain
                    .as_ref()
                    .map(|d| (Arc::clone(d), d.epoch()));
                fence(Ordering::SeqCst);
                let run_binding = if inner.owner_proof_binding_id.is_some() {
                    None
                } else {
                    Some((
                        inner.request.run_id.as_str(),
                        inner.request.request_id.as_str(),
                    ))
                };
                let grant_exp = current_grant_for(
                    &inner.data_dir,
                    &inner.request.offer_id,
                    &inner.request.effect,
                    inner.request.method.as_str(),
                    &inner.destination,
                    inner.owner_proof_binding_id.as_deref(),
                    run_binding,
                )
                .ok()?;
                let exp = if inner.check_job_binding {
                    let binding_exp =
                        current_job_binding(&inner.data_dir, &inner.request, &inner.backend_id)
                            .ok()?;
                    grant_exp.min(binding_exp.saturating_add(1))
                } else {
                    grant_exp
                };
                fence(Ordering::SeqCst);
                let ok = inner.domain.writers_in_flight() == 0
                    && inner.domain.epoch() == epoch
                    && auth_epoch
                        .as_ref()
                        .is_none_or(|(d, e)| d.writers_in_flight() == 0 && d.epoch() == *e);
                if ok {
                    return Some(GrantSnapshot {
                        domain: Arc::clone(&inner.domain),
                        epoch,
                        auth: auth_epoch,
                        exclusive_expires_at_ms: exp,
                    });
                }
                retries += 1;
                if retries > 8 {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn is_valid(&self) -> bool {
        self.snapshot().await.is_some()
    }
}

pub(super) fn format_response_head(status: reqwest::StatusCode, content_type: &str) -> String {
    format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Response"),
        content_type,
    )
}

/// Writes `bytes` nonblockingly on `stream.writable()`, re-checking BOTH `ended` AND
/// `still_granted()` synchronously right before each `try_write` so zero bytes are
/// emitted after authority ends or expires.
pub(super) async fn write_frame_admitted(
    stream: &mut UnixStream,
    bytes: &[u8],
    ended: &mut tokio::sync::watch::Receiver<u64>,
    still_granted_sync: impl Fn() -> bool,
    disk_probe: &DiskGrantProbe,
) -> io::Result<()> {
    let mut written = 0;
    let mut check = tokio::time::interval(Duration::from_millis(10));
    check.tick().await;
    let mut rev_rx = disk_probe.subscribe_revocations();
    let mut snapshot = disk_probe.snapshot().await;
    rev_rx.borrow_and_update();
    while written < bytes.len() {
        let Some(ref snap) = snapshot else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hosted access ended",
            ));
        };
        if ended.has_changed().unwrap_or(false) || !still_granted_sync() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hosted access ended",
            ));
        }
        if !snap.still_valid_sync() {
            snapshot = disk_probe.snapshot().await;
            rev_rx.borrow_and_update();
            continue;
        }
        tokio::select! {
            biased;
            _ = ended.changed() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "hosted access ended",
                ));
            }
            ready = stream.writable() => {
                ready?;
                // Hold non-blocking write fence read lock across BOTH the authority check
                // and `try_write` syscall so revocation/End cannot commit between them.
                let write_res = snap.with_read_fence(|| {
                    if ended.has_changed().unwrap_or(false) || !still_granted_sync() {
                        return Some(Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "hosted access ended",
                        )));
                    }
                    if !snap.still_valid_sync() {
                        return None;
                    }
                    Some(stream.try_write(&bytes[written..]))
                })
                .flatten();
                match write_res {
                    None => {
                        snapshot = disk_probe.snapshot().await;
                        rev_rx.borrow_and_update();
                        continue;
                    }
                    Some(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write to provider socket",
                        ));
                    }
                    Some(Ok(n)) => written += n,
                    Some(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Some(Err(err)) => return Err(err),
                }
            }
            _ = rev_rx.changed() => {
                snapshot = disk_probe.snapshot().await;
                rev_rx.borrow_and_update();
                continue;
            }
            _ = check.tick() => {
                if !still_granted_sync() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "hosted access ended",
                    ));
                }
                snapshot = disk_probe.snapshot().await;
                rev_rx.borrow_and_update();
            }
        }
    }
    Ok(())
}

fn tls_buffer_contains_application_data(buf: &[u8]) -> bool {
    buf.first() == Some(&0x17)
        || buf
            .windows(3)
            .any(|w| w == [0x17, 0x03, 0x03] || w == [0x17, 0x03, 0x01])
}

/// Loopback TCP relay enforcing `HOSTED_WRITE_FENCE` + `GrantSnapshot` atomically around
/// every upstream socket `try_write` and tracking whether HTTP application bytes left the host.
pub(super) struct AdmittedHttpRelay {
    client: reqwest::Client,
    effective_url: reqwest::Url,
    orig_host_header: Option<String>,
    dispatched: Arc<AtomicBool>,
    relay_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for AdmittedHttpRelay {
    fn drop(&mut self) {
        if let Some(handle) = self.relay_task.take() {
            handle.abort();
        }
    }
}

impl AdmittedHttpRelay {
    pub(super) async fn prepare(
        mut builder: reqwest::ClientBuilder,
        url: &reqwest::Url,
        addresses: Vec<SocketAddr>,
        ended: tokio::sync::watch::Receiver<u64>,
        gate: Arc<AdmissionGate>,
        still_granted_sync: Arc<dyn Fn() -> bool + Send + Sync>,
        disk_probe: DiskGrantProbe,
    ) -> io::Result<Self> {
        let dispatched = Arc::new(AtomicBool::new(false));
        let mut effective_url = url.clone();
        let mut orig_host_header = None;
        let listener = if let Some(domain) = url.domain() {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let relay_addr = l.local_addr()?;
            builder = builder
                .pool_max_idle_per_host(0)
                .resolve(domain, relay_addr);
            Some(l)
        } else if url.scheme() == "http" {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let relay_addr = l.local_addr()?;
            orig_host_header = Some(url.authority().to_string());
            effective_url
                .set_ip_host(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
                .map_err(|_| io::Error::other("relay host rewrite failed"))?;
            effective_url
                .set_port(Some(relay_addr.port()))
                .map_err(|_| io::Error::other("relay port rewrite failed"))?;
            builder = builder.pool_max_idle_per_host(0);
            Some(l)
        } else {
            builder = builder
                .pool_max_idle_per_host(0)
                .resolve_to_addrs(url.host_str().unwrap_or(""), &addresses);
            None
        };
        let client = builder.build().map_err(io::Error::other)?;
        let relay_task = listener.map(|l| {
            let is_tls = url.scheme() == "https";
            let dispatched_ref = Arc::clone(&dispatched);
            tokio::spawn(async move {
                let _ = run_admitted_relay(
                    l,
                    addresses,
                    is_tls,
                    ended,
                    gate,
                    still_granted_sync,
                    disk_probe,
                    dispatched_ref,
                )
                .await;
            })
        });
        Ok(Self {
            client,
            effective_url,
            orig_host_header,
            dispatched,
            relay_task,
        })
    }

    pub(super) fn request(&self, method: reqwest::Method) -> reqwest::RequestBuilder {
        let mut req = self.client.request(method, self.effective_url.clone());
        if let Some(ref host) = self.orig_host_header {
            req = req.header(reqwest::header::HOST, host);
        }
        req
    }

    pub(super) fn was_dispatched(&self) -> bool {
        self.dispatched.load(Ordering::SeqCst)
    }

    pub(super) fn dispatched_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.dispatched)
    }

    pub(super) async fn send_observed(
        &self,
        outbound: reqwest::RequestBuilder,
        ended: &mut tokio::sync::watch::Receiver<u64>,
        gate: &AdmissionGate,
        still_granted_sync: impl Fn() -> bool,
        disk_probe: &DiskGrantProbe,
        initial_snapshot: GrantSnapshot,
    ) -> Option<Result<reqwest::Response, reqwest::Error>> {
        let mut send_snapshot = initial_snapshot;
        let mut rev_rx = disk_probe.subscribe_revocations();
        rev_rx.borrow_and_update();
        let send = outbound.send();
        tokio::pin!(send);
        let ended_probe = ended.clone();
        let mut check = tokio::time::interval(AUTHORITY_CHECK_INTERVAL);
        check.tick().await;
        enum ObservedSendPoll {
            Done(Result<reqwest::Response, reqwest::Error>),
            Revoked,
            Refresh,
        }
        loop {
            if !send_snapshot.still_valid_sync() {
                send_snapshot = match disk_probe.snapshot().await {
                    Some(snap) => snap,
                    None => return None,
                };
                rev_rx.borrow_and_update();
            }
            let mut observed_send = std::future::poll_fn(|cx| {
                let fence_res = send_snapshot.with_read_fence(|| {
                    if ended_probe.has_changed().unwrap_or(false)
                        || gate.ending.load(Ordering::Acquire) != 0
                        || !still_granted_sync()
                    {
                        return std::task::Poll::Ready(ObservedSendPoll::Revoked);
                    }
                    if !send_snapshot.still_valid_sync() {
                        return std::task::Poll::Ready(ObservedSendPoll::Refresh);
                    }
                    send.as_mut().poll(cx).map(ObservedSendPoll::Done)
                });
                match fence_res {
                    Some(poll) => poll,
                    None => std::task::Poll::Ready(ObservedSendPoll::Refresh),
                }
            });
            tokio::select! {
                biased;
                _ = ended.changed() => return None,
                result = &mut observed_send => match result {
                    ObservedSendPoll::Done(res) => return Some(res),
                    ObservedSendPoll::Revoked => return None,
                    ObservedSendPoll::Refresh => {
                        send_snapshot = match disk_probe.snapshot().await {
                            Some(snap) => snap,
                            None => return None,
                        };
                        rev_rx.borrow_and_update();
                    }
                },
                _ = rev_rx.changed() => {
                    send_snapshot = match disk_probe.snapshot().await {
                        Some(snap) => snap,
                        None => return None,
                    };
                    rev_rx.borrow_and_update();
                }
                _ = check.tick() => {
                    if !still_granted_sync() {
                        return None;
                    }
                    send_snapshot = match disk_probe.snapshot().await {
                        Some(snap) => snap,
                        None => return None,
                    };
                    rev_rx.borrow_and_update();
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_admitted_relay(
    listener: TcpListener,
    addresses: Vec<SocketAddr>,
    is_tls: bool,
    mut ended: tokio::sync::watch::Receiver<u64>,
    gate: Arc<AdmissionGate>,
    still_granted_sync: Arc<dyn Fn() -> bool + Send + Sync>,
    disk_probe: DiskGrantProbe,
    dispatched: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut rev_rx = disk_probe.subscribe_revocations();
    let (mut client_stream, _) = tokio::select! {
        biased;
        _ = ended.changed() => return Ok(()),
        res = tokio::time::timeout(Duration::from_secs(15), listener.accept()) => res??,
    };
    let mut snapshot = disk_probe
        .snapshot()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended"))?;
    rev_rx.borrow_and_update();
    let connect = TcpStream::connect(&addresses[..]);
    tokio::pin!(connect);
    let mut upstream = loop {
        if !snapshot.still_valid_sync() {
            snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
            })?;
            rev_rx.borrow_and_update();
        }
        tokio::select! {
            biased;
            _ = ended.changed() => return Ok(()),
            conn = &mut connect => break conn?,
            _ = rev_rx.changed() => {
                snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
                })?;
                rev_rx.borrow_and_update();
            }
        }
    };
    let mut cbuf = vec![0u8; 16 * 1024];
    let mut ubuf = vec![0u8; 16 * 1024];
    let mut client_eof = false;
    let mut seen_server_bytes = false;
    loop {
        if !dispatched.load(Ordering::SeqCst) && !snapshot.still_valid_sync() {
            snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
            })?;
            rev_rx.borrow_and_update();
        }
        tokio::select! {
            biased;
            _ = ended.changed(), if !dispatched.load(Ordering::SeqCst) => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended"));
            }
            read_res = client_stream.read(&mut cbuf), if !client_eof => {
                let n = read_res?;
                if n == 0 {
                    client_eof = true;
                    let _ = upstream.shutdown().await;
                    continue;
                }
                let mut written = 0usize;
                while written < n {
                    if !snapshot.still_valid_sync() {
                        snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
                        })?;
                        rev_rx.borrow_and_update();
                    }
                    tokio::select! {
                        biased;
                        _ = ended.changed() => {
                            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended"));
                        }
                        ready = upstream.writable() => {
                            ready?;
                            let write_res = snapshot.with_read_fence(|| {
                                if ended.has_changed().unwrap_or(false)
                                    || gate.ending.load(Ordering::Acquire) != 0
                                    || !still_granted_sync()
                                {
                                    return Some(Err(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        "hosted access ended",
                                    )));
                                }
                                if !snapshot.still_valid_sync() {
                                    return None;
                                }
                                let is_http_payload = !is_tls
                                    || (seen_server_bytes
                                        && tls_buffer_contains_application_data(&cbuf[written..n]));
                                Some(match upstream.try_write(&cbuf[written..n]) {
                                    Ok(0) => Err(io::Error::new(io::ErrorKind::WriteZero, "upstream closed")),
                                    Ok(k) => {
                                        if is_http_payload && k > 0 {
                                            dispatched.store(true, Ordering::SeqCst);
                                        }
                                        Ok(k)
                                    }
                                    Err(e) => Err(e),
                                })
                            })
                            .flatten();
                            match write_res {
                                None => {
                                    snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                                        io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
                                    })?;
                                    rev_rx.borrow_and_update();
                                }
                                Some(Ok(k)) => written += k,
                                Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => continue,
                                Some(Err(e)) => return Err(e),
                            }
                        }
                        _ = rev_rx.changed() => {
                            snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                                io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
                            })?;
                            rev_rx.borrow_and_update();
                            continue;
                        }
                    }
                }
            }
            read_res = upstream.read(&mut ubuf) => {
                let n = read_res?;
                if n == 0 {
                    let _ = client_stream.shutdown().await;
                    return Ok(());
                }
                seen_server_bytes = true;
                client_stream.write_all(&ubuf[..n]).await?;
            }
            _ = rev_rx.changed(), if !dispatched.load(Ordering::SeqCst) => {
                snapshot = disk_probe.snapshot().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "hosted access ended")
                })?;
                rev_rx.borrow_and_update();
            }
        }
    }
}

pub(super) async fn write_chunk_admitted(
    stream: &mut UnixStream,
    bytes: &[u8],
    ended: &mut tokio::sync::watch::Receiver<u64>,
    still_granted_sync: impl Fn() -> bool,
    disk_probe: &DiskGrantProbe,
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let header = format!("{:X}\r\n", bytes.len());
    let mut frame = Vec::with_capacity(header.len() + bytes.len() + 2);
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(bytes);
    frame.extend_from_slice(b"\r\n");
    write_frame_admitted(stream, &frame, ended, still_granted_sync, disk_probe).await
}

pub(super) async fn end_stream_for_lost_access(
    stream: &mut UnixStream,
    event_stream: bool,
) -> io::Result<()> {
    if event_stream {
        let header = format!("{:X}\r\n", HOSTED_ACCESS_ENDED_LINE.len());
        let mut frame = Vec::with_capacity(header.len() + HOSTED_ACCESS_ENDED_LINE.len() + 2);
        frame.extend_from_slice(header.as_bytes());
        frame.extend_from_slice(HOSTED_ACCESS_ENDED_LINE);
        frame.extend_from_slice(b"\r\n");
        let _ = tokio::time::timeout(Duration::from_millis(200), stream.write_all(&frame)).await;
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "hosted access ended",
    ))
}

pub(super) async fn write_job_replay_admitted(
    stream: &mut UnixStream,
    job_id: &str,
    ended: &mut tokio::sync::watch::Receiver<u64>,
    still_granted_sync: impl Fn() -> bool,
    disk_probe: &DiskGrantProbe,
) -> io::Result<()> {
    let body = serde_json::json!({"job_id": job_id}).to_string();
    let head = format_response_head(reqwest::StatusCode::OK, "application/json");
    let chunk = format!("{head}{:X}\r\n{body}\r\n0\r\n\r\n", body.len());
    write_frame_admitted(
        stream,
        chunk.as_bytes(),
        ended,
        still_granted_sync,
        disk_probe,
    )
    .await
}

pub(super) async fn write_response_head_admitted(
    stream: &mut UnixStream,
    status: reqwest::StatusCode,
    content_type: &str,
    ended: &mut tokio::sync::watch::Receiver<u64>,
    still_granted_sync: impl Fn() -> bool,
    disk_probe: &DiskGrantProbe,
) -> io::Result<()> {
    let head = format_response_head(status, content_type);
    write_frame_admitted(
        stream,
        head.as_bytes(),
        ended,
        still_granted_sync,
        disk_probe,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn seqlock_write_guard_invalidates_snapshot_even_across_drop_error() {
        let dir = tempfile::tempdir().unwrap();
        let probe = DiskGrantProbe::always_ok_for(dir.path());
        let snap = probe.snapshot().await.unwrap();
        assert!(snap.still_valid_sync());

        // Dropping write guard (simulating post-rename sync error unwind) must invalidate `snap`.
        let err_res: Result<(), &'static str> = {
            let _guard =
                crate::api::hosted_egress_admission::begin_hosted_revocation_write(dir.path());
            assert!(!snap.still_valid_sync());
            Err("simulated sync_all failure after rename")
        };
        assert!(err_res.is_err());
        assert!(!snap.still_valid_sync());

        let fresh = probe.snapshot().await.unwrap();
        assert!(fresh.still_valid_sync());
    }

    #[tokio::test]
    async fn revocation_write_guard_blocks_concurrent_read_fence_write() {
        let dir = tempfile::tempdir().unwrap();
        let _guard = crate::api::hosted_egress_admission::begin_hosted_revocation_write(dir.path());
        assert!(
            revocation_domain(dir.path())
                .with_read_fence(|| ())
                .is_none(),
            "try_write read fence must refuse entry while a revocation write guard is held"
        );
    }

    #[tokio::test]
    async fn unrelated_revocation_epoch_bump_refreshes_snapshot_without_aborting_write() {
        let dir = tempfile::tempdir().unwrap();
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let (_tx, mut ended) = tokio::sync::watch::channel(0u64);
        let probe = DiskGrantProbe::always_ok_for(dir.path());
        let payload = vec![b'x'; 512 * 1024];
        let payload_copy = payload.clone();
        let write_task = tokio::spawn(async move {
            write_frame_admitted(&mut writer, &payload_copy, &mut ended, || true, &probe).await
        });

        // Simulate unrelated concurrent grant/decision mutations bumping this domain's epoch
        // while the stream is still admitted and granted.
        for _ in 0..5 {
            tokio::task::yield_now().await;
            let guard =
                crate::api::hosted_egress_admission::begin_hosted_revocation_write(dir.path());
            tokio::time::sleep(Duration::from_millis(5)).await;
            drop(guard);
        }

        let mut received = Vec::with_capacity(payload.len());
        tokio::time::timeout(Duration::from_secs(5), reader.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        write_task.await.unwrap().unwrap();
        assert_eq!(received.len(), payload.len());
    }
}
