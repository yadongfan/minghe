//! RTP/SRTP 媒体中继管理模块
//!
//! 管理 RTP 端口分配和媒体中继会话。
//! 每通通话分配两个 UDP RTP 端口，分别面向主叫和被叫，
//! 作为 SRTP B2BUA：解密一侧的 SRTP，用另一侧的密钥重新加密后转发。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::srtp::SrtpCryptoSuite;

/// 媒体中继会话信息
#[derive(Debug, Clone)]
pub struct RelaySession {
    /// 会话 ID (= Call-ID)
    pub session_id: String,
    /// 主叫方 RTP 中继端口
    pub caller_port: u16,
    /// 被叫方 RTP 中继端口
    pub callee_port: u16,
    /// 主叫方地址（从首个收到的包中学习）
    pub caller_addr: Option<SocketAddr>,
    /// 被叫方地址（从首个收到的包中学习）
    pub callee_addr: Option<SocketAddr>,
}

/// 媒体中继管理器
///
/// 负责 RTP 端口池的分配与回收，以及中继会话的生命周期管理。
pub struct MediaRelayManager {
    /// RTP 端口范围起始
    port_start: u16,
    /// RTP 端口范围结束
    port_end: u16,
    /// 下一个可分配的端口（原子操作）
    next_port: AtomicU16,
    /// 服务器媒体地址
    media_addr: String,
    /// 活跃的中继会话 (session_id -> RelaySession)
    sessions: Mutex<HashMap<String, RelaySession>>,
    /// 中继任务停止信号 (session_id -> sender)
    shutdown_senders: Mutex<HashMap<String, watch::Sender<bool>>>,
    /// 中继任务退出完成信号 (session_id -> receiver)，携带中继退出时已学习到的
    /// 远端媒体地址 (主叫侧, 被叫侧)；供盲转切换被叫侧时等待端口释放并沿用
    /// 主叫侧已学习到的 NAT 地址。
    completion_waiters: Mutex<HashMap<String, tokio::sync::oneshot::Receiver<LearnedAddrs>>>,
}

impl MediaRelayManager {
    /// 创建新的媒体中继管理器
    pub fn new(port_start: u16, port_end: u16, media_addr: String) -> Self {
        tracing::info!(
            "媒体中继管理器初始化: 端口范围 {}-{}, 媒体地址 {}",
            port_start,
            port_end,
            media_addr
        );
        Self {
            port_start,
            port_end,
            next_port: AtomicU16::new(port_start),
            media_addr,
            sessions: Mutex::new(HashMap::new()),
            shutdown_senders: Mutex::new(HashMap::new()),
            completion_waiters: Mutex::new(HashMap::new()),
        }
    }

    /// 分配一对 RTP/RTCP 端口（偶数为 RTP，偶数+1 为 RTCP）
    fn allocate_port_pair(&self) -> Option<u16> {
        let mut attempts = 0;
        loop {
            let port = self.next_port.fetch_add(2, Ordering::SeqCst);
            if port >= self.port_end {
                // 回绕
                let _ = self.next_port.compare_exchange(
                    port + 2,
                    self.port_start,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                );
                attempts += 1;
                if attempts > 3 {
                    tracing::error!("RTP 端口池已耗尽");
                    return None;
                }
                continue;
            }
            if port % 2 == 0 {
                tracing::debug!("分配 RTP 端口: {}", port);
                return Some(port);
            }
        }
    }

    /// 创建新的中继会话（如果已存在则返回现有会话）
    pub fn create_session(&self, session_id: String) -> Option<RelaySession> {
        // 检查是否已有此会话
        {
            let sessions = self.sessions.lock().unwrap();
            if let Some(existing) = sessions.get(&session_id) {
                tracing::debug!("媒体中继会话已存在: {}", session_id);
                return Some(existing.clone());
            }
        }

        let caller_port = self.allocate_port_pair()?;
        let callee_port = self.allocate_port_pair()?;

        let session = RelaySession {
            session_id: session_id.clone(),
            caller_port,
            callee_port,
            caller_addr: None,
            callee_addr: None,
        };

        let mut sessions = self.sessions.lock().unwrap();
        sessions.insert(session_id.clone(), session.clone());
        tracing::info!(
            "创建媒体中继会话 {}: 主叫侧 SDP 端口={}, 被叫侧 SDP 端口={}。这两个 UDP 端口都必须能被客户端访问",
            session_id,
            caller_port,
            callee_port
        );

        Some(session)
    }

    /// 移除中继会话并停止中继任务
    pub fn remove_session(&self, session_id: &str) -> Option<RelaySession> {
        // 发送停止信号
        {
            let mut senders = self.shutdown_senders.lock().unwrap();
            if let Some(tx) = senders.remove(session_id) {
                let _ = tx.send(true);
                tracing::debug!("已发送中继停止信号: {}", session_id);
            }
        }
        // 丢弃退出等待器，避免已清理会话残留
        self.completion_waiters.lock().unwrap().remove(session_id);

        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.remove(session_id);
        if session.is_some() {
            tracing::info!("移除媒体中继会话: {}", session_id);
        }
        session
    }

    /// 注册停止信号发送器
    pub fn register_shutdown(&self, session_id: &str, tx: watch::Sender<bool>) {
        let mut senders = self.shutdown_senders.lock().unwrap();
        senders.insert(session_id.to_string(), tx);
    }

    /// 注册中继任务退出完成信号（配合 stop_session_and_wait 等待 UDP 端口释放）
    pub fn register_completion(&self, session_id: &str, rx: tokio::sync::oneshot::Receiver<LearnedAddrs>) {
        let mut waiters = self.completion_waiters.lock().unwrap();
        waiters.insert(session_id.to_string(), rx);
    }

    /// 停止指定会话的中继任务并等待其真正退出（释放 UDP 端口）。
    /// 盲转成功切换被叫侧时复用原端口，必须先等旧任务退出再重新绑定，否则会端口冲突。
    /// 返回旧中继退出时已学习到的 (主叫侧远端地址, 被叫侧远端地址)。
    pub async fn stop_session_and_wait(&self, session_id: &str) -> Option<LearnedAddrs> {
        {
            let mut senders = self.shutdown_senders.lock().unwrap();
            if let Some(tx) = senders.remove(session_id) {
                let _ = tx.send(true);
            }
        }
        self.sessions.lock().unwrap().remove(session_id);
        let rx = self.completion_waiters.lock().unwrap().remove(session_id);
        if let Some(rx) = rx {
            if let Ok(Ok(addrs)) = tokio::time::timeout(std::time::Duration::from_secs(2), rx).await {
                return Some(addrs);
            }
        }
        None
    }

    /// 获取中继会话
    pub fn get_session(&self, session_id: &str) -> Option<RelaySession> {
        let sessions = self.sessions.lock().unwrap();
        sessions.get(session_id).cloned()
    }

    /// 获取媒体地址
    pub fn media_addr(&self) -> &str {
        &self.media_addr
    }

    /// 获取活跃会话数量
    pub fn active_session_count(&self) -> usize {
        let sessions = self.sessions.lock().unwrap();
        sessions.len()
    }
}

/// 中继退出时回报的已学习远端媒体地址：(主叫侧, 被叫侧)
pub type LearnedAddrs = (Option<SocketAddr>, Option<SocketAddr>);

/// 运行 SRTP B2BUA 媒体中继
///
/// 为指定的呼叫建立两个 UDP socket，双向中继 SRTP 数据包。
/// 采用"地址学习"机制：从首个收到的数据包中获取远端地址。
///
/// SRTP B2BUA 模式下会解密并重加密；普通 RTP 模式下透明转发。
pub async fn run_relay(
    call_id: &str,
    _media_addr: &str,
    caller_port: u16,
    callee_port: u16,
    caller_decrypt_crypto: Option<SrtpCryptoSuite>,
    callee_encrypt_crypto: Option<SrtpCryptoSuite>,
    callee_decrypt_crypto: Option<SrtpCryptoSuite>,
    caller_encrypt_crypto: Option<SrtpCryptoSuite>,
    caller_initial_addr: Option<SocketAddr>,
    callee_initial_addr: Option<SocketAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
) -> Result<LearnedAddrs, Box<dyn std::error::Error + Send + Sync>> {
    // 绑定两个 UDP socket
    // 使用 0.0.0.0 监听所有接口（Docker 容器内 media_addr 是宿主机 IP，不可直接绑定）
    let caller_bind = format!("0.0.0.0:{}", caller_port);
    let callee_bind = format!("0.0.0.0:{}", callee_port);

    let caller_socket = match UdpSocket::bind(&caller_bind).await {
        Ok(socket) => socket,
        Err(e) => {
            let msg = format!("无法绑定主叫侧 UDP 端口 {}: {}", caller_bind, e);
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(msg.clone()));
            }
            return Err(msg.into());
        }
    };
    let callee_socket = match UdpSocket::bind(&callee_bind).await {
        Ok(socket) => socket,
        Err(e) => {
            let msg = format!("无法绑定被叫侧 UDP 端口 {}: {}", callee_bind, e);
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(msg.clone()));
            }
            return Err(msg.into());
        }
    };
    if let Some(tx) = ready_tx {
        let _ = tx.send(Ok(()));
    }

    tracing::info!(
        "RTP/SRTP 媒体中继已启动: {} (主叫侧) <-> {} (被叫侧), Call-ID={}",
        caller_bind,
        callee_bind,
        call_id
    );

    let caller_socket = std::sync::Arc::new(caller_socket);
    let callee_socket = std::sync::Arc::new(callee_socket);

    if let Some(addr) = caller_initial_addr {
        tracing::info!("[{}] 使用主叫 SDP 媒体地址: {}", call_id, addr);
    }
    if let Some(addr) = callee_initial_addr {
        tracing::info!("[{}] 使用被叫 SDP 媒体地址: {}", call_id, addr);
    }

    // 共享的远端地址：优先使用 SDP 中声明的地址，收到实际 UDP 包后更新为源地址。
    let caller_remote = std::sync::Arc::new(tokio::sync::Mutex::new(caller_initial_addr));
    let callee_remote = std::sync::Arc::new(tokio::sync::Mutex::new(callee_initial_addr));
    tracing::info!(
        "[{}] 中继初始远端地址: 主叫侧={:?}, 被叫侧={:?}",
        call_id,
        caller_initial_addr,
        callee_initial_addr
    );

    let call_id_str = call_id.to_string();

    // 任务1: 主叫侧 → 被叫侧
    let cs1 = caller_socket.clone();
    let cs2 = callee_socket.clone();
    let cr1 = caller_remote.clone();
    let cr2 = callee_remote.clone();
    let cid1 = call_id_str.clone();
    let mut decrypt_caller = caller_decrypt_crypto;
    let mut encrypt_callee = callee_encrypt_crypto;

    let mut task1 = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut logged_first_forward = false;
        let mut caller_addr_locked = false;
        loop {
            match cs1.recv_from(&mut buf).await {
                Ok((n, addr)) => {
                    if n == 0 {
                        continue;
                    }
                    let packet = &buf[..n];
                    // SRTP 模式：先解密认证，认证成功后才学习/锁定对端地址。
                    // 盲转切换被叫时旧被叫可能仍向被叫端口发送 RTP（使用旧密钥）；
                    // 若在认证前就锁定地址，会把新被叫的媒体地址错锁成旧被叫地址，
                    // 导致主叫 -> 新被叫方向的媒体全部发往旧地址（新被叫听不到主叫）。
                    let rtp = match decrypt_caller.as_mut() {
                        Some(decrypt) => match decrypt.unprotect_rtp(packet) {
                            Ok(rtp) => rtp,
                            Err(e) => {
                                tracing::debug!(
                                    "[{}] 主叫侧 SRTP 解密失败（忽略未认证源 {}）: {}, {}",
                                    cid1,
                                    addr,
                                    e,
                                    describe_rtp_like_packet(packet)
                                );
                                continue;
                            }
                        },
                        None => {
                            tracing::debug!("[{}] 缺少 SRTP crypto，丢弃主叫侧媒体包", cid1);
                            continue;
                        }
                    };
                    // 锁定主叫方地址：以首个通过 SRTP 认证的 RTP 源地址为准，之后不再变更。
                    // SDP 地址可能因 NAT 不可达，因此即使 SDP 已给出地址也要用实际源地址修正一次。
                    if !caller_addr_locked {
                        let mut remote = cr1.lock().await;
                        match *remote {
                            Some(prev) if prev != addr => {
                                tracing::info!(
                                    "[{}] 主叫方媒体地址由 SDP {} 修正为实际源地址 {}",
                                    cid1,
                                    prev,
                                    addr
                                );
                            }
                            None => {
                                tracing::info!("[{}] 锁定主叫方媒体地址: {}", cid1, addr);
                            }
                            _ => {}
                        }
                        *remote = Some(addr);
                        caller_addr_locked = true;
                    }
                    {
                        let callee_now = *cr2.lock().await;
                        if callee_now == Some(addr) {
                            tracing::warn!(
                                "[{}] 主叫侧与被叫侧远端地址相同 ({}), 媒体可能回环",
                                cid1,
                                addr
                            );
                        }
                    }
                    // 如果被叫地址未知，暂时丢弃包（等待被叫包或 SDP 地址）
                    let callee_addr = {
                        let remote = cr2.lock().await;
                        *remote
                    };
                    let Some(dest) = callee_addr else {
                        continue;
                    };
                    let Some(encrypt) = encrypt_callee.as_mut() else {
                        tracing::debug!("[{}] 缺少被叫侧 SRTP crypto，丢弃主叫侧媒体包", cid1);
                        continue;
                    };
                    match encrypt.protect_rtp(&rtp) {
                        Ok(srtp) => {
                            if let Err(e) = cs2.send_to(&srtp, dest).await {
                                tracing::debug!("转发到被叫失败: {}", e);
                            } else if !logged_first_forward {
                                tracing::info!(
                                    "[{}] 主叫 -> 被叫 SRTP 首包已成功解密、重加密并转发到 {}",
                                    cid1,
                                    dest
                                );
                                logged_first_forward = true;
                            }
                        }
                        Err(e) => {
                            tracing::debug!("[{}] 主叫侧重加密失败: {}", cid1, e);
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("[{}] 主叫侧 UDP 读取错误: {}", cid1, e);
                    break;
                }
            }
        }
    });

    // 任务2: 被叫侧 → 主叫侧
    let cs3 = callee_socket.clone();
    let cs4 = caller_socket.clone();
    let cr3 = callee_remote.clone();
    let cr4 = caller_remote.clone();
    let cid2 = call_id_str.clone();
    let mut decrypt_callee = callee_decrypt_crypto;
    let mut encrypt_caller = caller_encrypt_crypto;

    let mut task2 = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut logged_first_forward = false;
        let mut callee_addr_locked = false;
        loop {
            match cs3.recv_from(&mut buf).await {
                Ok((n, addr)) => {
                    if n == 0 {
                        continue;
                    }
                    let packet = &buf[..n];
                    // 先解密认证，认证成功后才学习/锁定被叫方地址：
                    // 盲转后旧被叫的残余 RTP（旧密钥）不能把新被叫地址锁成旧地址。
                    let rtp = match decrypt_callee.as_mut() {
                        Some(decrypt) => match decrypt.unprotect_rtp(packet) {
                            Ok(rtp) => rtp,
                            Err(e) => {
                                tracing::debug!(
                                    "[{}] 被叫侧 SRTP 解密失败（忽略未认证源 {}）: {}, {}",
                                    cid2,
                                    addr,
                                    e,
                                    describe_rtp_like_packet(packet)
                                );
                                continue;
                            }
                        },
                        None => {
                            tracing::debug!("[{}] 缺少 SRTP crypto，丢弃被叫侧媒体包", cid2);
                            continue;
                        }
                    };
                    // 锁定被叫方地址：以首个通过 SRTP 认证的 RTP 源地址为准，之后不再变更。
                    // SDP 地址可能因 NAT 不可达，因此即使 SDP 已给出地址也要用实际源地址修正一次。
                    if !callee_addr_locked {
                        let mut remote = cr3.lock().await;
                        match *remote {
                            Some(prev) if prev != addr => {
                                tracing::info!(
                                    "[{}] 被叫方媒体地址由 SDP {} 修正为实际源地址 {}",
                                    cid2,
                                    prev,
                                    addr
                                );
                            }
                            None => {
                                tracing::info!("[{}] 锁定被叫方媒体地址: {}", cid2, addr);
                            }
                            _ => {}
                        }
                        *remote = Some(addr);
                        callee_addr_locked = true;
                    }
                    {
                        let caller_now = *cr4.lock().await;
                        if caller_now == Some(addr) {
                            tracing::warn!(
                                "[{}] 被叫侧与主叫侧远端地址相同 ({}), 媒体可能回环",
                                cid2,
                                addr
                            );
                        }
                    }
                    let caller_addr = {
                        let remote = cr4.lock().await;
                        *remote
                    };
                    let Some(dest) = caller_addr else {
                        continue;
                    };
                    let Some(encrypt) = encrypt_caller.as_mut() else {
                        tracing::debug!("[{}] 缺少主叫侧 SRTP crypto，丢弃被叫侧媒体包", cid2);
                        continue;
                    };
                    match encrypt.protect_rtp(&rtp) {
                        Ok(srtp) => {
                            if let Err(e) = cs4.send_to(&srtp, dest).await {
                                tracing::debug!("转发到主叫失败: {}", e);
                            } else if !logged_first_forward {
                                tracing::info!(
                                    "[{}] 被叫 -> 主叫 SRTP 首包已成功解密、重加密并转发到 {}",
                                    cid2,
                                    dest
                                );
                                logged_first_forward = true;
                            }
                        }
                        Err(e) => {
                            tracing::debug!("[{}] 被叫侧重加密失败: {}", cid2, e);
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("[{}] 被叫侧 UDP 读取错误: {}", cid2, e);
                    break;
                }
            }
        }
    });

    // 等待任一任务结束或呼叫清理信号
    tokio::select! {
        _ = &mut task1 => {},
        _ = &mut task2 => {},
        _ = shutdown_rx.changed() => {},
    }

    task1.abort();
    task2.abort();
    // 等待两个子任务真正退出，确保 socket 在返回前释放
    let _ = task1.await;
    let _ = task2.await;

    let caller_addr = *caller_remote.lock().await;
    let callee_addr = *callee_remote.lock().await;
    tracing::info!("媒体中继已停止: Call-ID={}", call_id_str);
    Ok((caller_addr, callee_addr))
}

fn describe_rtp_like_packet(packet: &[u8]) -> String {
    if packet.len() < 12 {
        return format!("packet_len={}", packet.len());
    }

    let version = packet[0] >> 6;
    let payload_byte = packet[1];
    let payload_type = payload_byte & 0x7f;
    let marker = packet[1] & 0x80 != 0;
    let sequence = u16::from_be_bytes([packet[2], packet[3]]);
    let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
    format!(
        "packet_len={}, rtp_version={}, marker={}, payload_byte={}, payload_type={}, seq={}, ssrc=0x{:08x}",
        packet.len(),
        version,
        marker,
        payload_byte,
        payload_type,
        sequence,
        ssrc
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rtp_packet(seq: u16, ssrc: u32, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(0x80);
        p.push(0x00);
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&(seq as u32 * 160).to_be_bytes());
        p.extend_from_slice(&ssrc.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn same_key_suite(key: &SrtpCryptoSuite) -> SrtpCryptoSuite {
        SrtpCryptoSuite::from_sdes_with_suite(key.suite(), &key.to_sdes_key()).unwrap()
    }

    fn free_udp_ports() -> (u16, u16) {
        let s1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let s2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        (
            s1.local_addr().unwrap().port(),
            s2.local_addr().unwrap().port(),
        )
    }

    /// 盲转时旧被叫（旧密钥）的残余 RTP 可能先到达新启动的媒体中继。
    /// 未通过 SRTP 认证的源地址不能锁定被叫媒体地址，否则主叫 -> 新被叫的
    /// 媒体会全部发往旧被叫地址，表现为"新被叫听不到主叫"。
    #[tokio::test]
    async fn unauthenticated_old_callee_packet_does_not_hijack_new_callee_address() {
        let (caller_port, callee_port) = free_udp_ports();
        let caller_key = SrtpCryptoSuite::new();
        let new_callee_key = SrtpCryptoSuite::new();
        let old_callee_key = SrtpCryptoSuite::new();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let relay_task = tokio::spawn(run_relay(
            "transfer-media-test",
            "127.0.0.1",
            caller_port,
            callee_port,
            Some(same_key_suite(&caller_key)),
            Some(same_key_suite(&new_callee_key)),
            Some(same_key_suite(&new_callee_key)),
            Some(same_key_suite(&caller_key)),
            None,
            None,
            shutdown_rx,
            None,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let caller_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let old_callee_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new_callee_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_caller: SocketAddr = format!("127.0.0.1:{}", caller_port).parse().unwrap();
        let relay_callee: SocketAddr = format!("127.0.0.1:{}", callee_port).parse().unwrap();

        // 1) 旧被叫 B 的残余 RTP（旧密钥）先到被叫端口
        let mut old_send = same_key_suite(&old_callee_key);
        let old_pkt = old_send
            .protect_rtp(&rtp_packet(1, 0x0b0b_0b0b, b"old-callee"))
            .unwrap();
        old_callee_sock.send_to(&old_pkt, relay_callee).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 2) 新被叫 C 用新密钥发包：认证成功后才锁定 C 的地址
        let mut c_send = same_key_suite(&new_callee_key);
        let c_rtp = rtp_packet(10, 0x0c0c_0c0c, b"new-callee");
        let c_pkt = c_send.protect_rtp(&c_rtp).unwrap();
        new_callee_sock.send_to(&c_pkt, relay_callee).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 3) 主叫 A 发媒体：必须转发给 C（而不是被旧被叫 B 抢先锁定的地址）
        let mut a_send = same_key_suite(&caller_key);
        let a_rtp = rtp_packet(20, 0x0a0a_0a0a, b"caller-audio");
        let a_pkt = a_send.protect_rtp(&a_rtp).unwrap();
        caller_sock.send_to(&a_pkt, relay_caller).await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), new_callee_sock.recv_from(&mut buf))
            .await
            .expect("新被叫 C 应收到主叫 A 的媒体")
            .unwrap();
        let mut c_recv = same_key_suite(&new_callee_key);
        let got = c_recv.unprotect_rtp(&buf[..n]).unwrap();
        assert_eq!(got, a_rtp);

        // 4) C 再发一包：应转发给 A
        let c_rtp2 = rtp_packet(11, 0x0c0c_0c0c, b"new-callee-2");
        let c_pkt2 = c_send.protect_rtp(&c_rtp2).unwrap();
        new_callee_sock.send_to(&c_pkt2, relay_callee).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), caller_sock.recv_from(&mut buf))
            .await
            .expect("主叫 A 应收到新被叫 C 的媒体")
            .unwrap();
        let mut a_recv = same_key_suite(&caller_key);
        assert_eq!(a_recv.unprotect_rtp(&buf[..n]).unwrap(), c_rtp2);

        // 5) 旧被叫 B 不应收到任何转发媒体
        let mut old_buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                old_callee_sock.recv_from(&mut old_buf)
            )
            .await
            .is_err(),
            "旧被叫 B 不应收到主叫发往新被叫的媒体"
        );

        let _ = shutdown_tx.send(true);
        let _ = relay_task.await;
    }

    /// 中继退出时应回报已学习到的远端媒体地址，供盲转重启时沿用主叫 NAT 地址。
    #[tokio::test]
    async fn run_relay_reports_learned_remote_addresses() {
        let (caller_port, callee_port) = free_udp_ports();
        let caller_key = SrtpCryptoSuite::new();
        let callee_key = SrtpCryptoSuite::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let relay_task = tokio::spawn(run_relay(
            "learned-addr-test",
            "127.0.0.1",
            caller_port,
            callee_port,
            Some(same_key_suite(&caller_key)),
            Some(same_key_suite(&callee_key)),
            Some(same_key_suite(&callee_key)),
            Some(same_key_suite(&caller_key)),
            Some("192.0.2.1:40000".parse().unwrap()),
            Some("192.0.2.2:40002".parse().unwrap()),
            shutdown_rx,
            None,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let caller_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let callee_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_caller: SocketAddr = format!("127.0.0.1:{}", caller_port).parse().unwrap();
        let relay_callee: SocketAddr = format!("127.0.0.1:{}", callee_port).parse().unwrap();

        let mut a_send = same_key_suite(&caller_key);
        let a_pkt = a_send
            .protect_rtp(&rtp_packet(1, 0x0a0a_0a0a, b"a"))
            .unwrap();
        caller_sock.send_to(&a_pkt, relay_caller).await.unwrap();
        let mut c_send = same_key_suite(&callee_key);
        let c_pkt = c_send
            .protect_rtp(&rtp_packet(1, 0x0c0c_0c0c, b"c"))
            .unwrap();
        callee_sock.send_to(&c_pkt, relay_callee).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let _ = shutdown_tx.send(true);
        let (caller_addr, callee_addr) = relay_task.await.unwrap().unwrap();
        assert_eq!(caller_addr, Some(caller_sock.local_addr().unwrap()));
        assert_eq!(callee_addr, Some(callee_sock.local_addr().unwrap()));
    }
}
