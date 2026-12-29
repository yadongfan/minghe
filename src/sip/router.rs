//! 呼叫路由模块
//!
//! 处理 INVITE、ACK、BYE、CANCEL 等呼叫相关的 SIP 请求。
//! 作为 B2BUA（Back-to-Back User Agent）工作，中继信令并管理媒体会话。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use tokio::net::UdpSocket;

use super::message::MessageService;
use super::parser;
use super::registrar::RegistrarService;
use super::trunk::{self, TrunkDecision};
use super::transport::{ConnectionSink, Transport};
use crate::config::TrunkRoute;
use crate::media::relay::MediaRelayManager;
use crate::media::srtp::{parse_crypto_attribute, SrtpCryptoSuite, SrtpSuite};

/// 呼叫状态
#[derive(Debug, Clone, PartialEq)]
pub enum CallState {
    /// 正在尝试建立
    Trying,
    /// 被叫振铃中
    Ringing,
    /// 通话已建立
    Established,
    /// 通话已终止
    Terminated,
}

/// 呼叫信息
#[derive(Debug, Clone)]
pub struct CallInfo {
    /// Call-ID
    pub call_id: String,
    /// 主叫分机号
    pub caller_ext: String,
    /// 被叫分机号
    pub callee_ext: String,
    /// 主叫 From tag
    pub caller_tag: String,
    /// 被叫 To tag
    pub callee_tag: Option<String>,
    /// 主叫侧远端 Contact（主叫对话的 remote target）
    pub caller_remote_contact: Option<String>,
    /// 被叫侧远端 Contact（被叫对话的 remote target）
    pub callee_remote_contact: Option<String>,
    /// 呼叫状态
    pub state: CallState,
    /// 主叫原始 INVITE 消息（用于构建后续响应）
    pub original_invite: String,
    /// 主叫侧发送出口（TLS 流通道或 UDP 数据报）
    pub caller_sink: ConnectionSink,
    /// 被叫侧发送出口（TLS 流通道或 UDP 数据报）
    pub callee_sink: Option<ConnectionSink>,
    /// 主叫原始 offer 中的 SRTP 密钥（用于解密主叫发来的媒体）
    pub caller_remote_crypto: Option<SrtpCryptoSuite>,
    /// 主叫原始 offer 中被选中的 crypto tag（回 answer 时必须使用相同 tag，RFC 4568）
    pub caller_remote_crypto_tag: u32,
    /// 服务端转发给主叫的 answer 密钥（用于加密发给主叫的媒体）
    pub caller_local_crypto: Option<SrtpCryptoSuite>,
    /// 被叫 answer 中的 SRTP 密钥（用于解密被叫发来的媒体）
    pub callee_remote_crypto: Option<SrtpCryptoSuite>,
    /// 服务端转发给被叫的 offer 密钥（AES_CM_128_HMAC_SHA1_80，tag 1，用于加密发给被叫的媒体）
    pub callee_local_crypto: Option<SrtpCryptoSuite>,
    /// 服务端转发给被叫的 offer 密钥（AEAD_AES_128_GCM，tag 2，被叫选择 GCM 时用于加密发给被叫的媒体）
    pub callee_local_crypto_gcm: Option<SrtpCryptoSuite>,
    /// 主叫 SDP 中声明的媒体地址
    pub caller_media_addr: Option<SocketAddr>,
    /// 被叫 answer SDP 中声明的媒体地址
    pub callee_media_addr: Option<SocketAddr>,
    /// 主叫侧中继端口
    pub caller_relay_port: u16,
    /// 被叫侧中继端口
    pub callee_relay_port: u16,
    /// 媒体中继是否已启动
    pub relay_started: bool,
    /// 盲转成功后当前被叫 leg 的 Call-ID（None 表示与原主叫 leg 共用 call_id）
    pub callee_leg_call_id: Option<String>,
    /// 发往当前被叫 leg 的对话内请求所用 From tag（None 表示沿用 caller_tag）
    pub callee_leg_local_tag: Option<String>,
    /// 当前被叫 leg 的 To tag（None 表示沿用 callee_tag）
    pub callee_leg_remote_tag: Option<String>,
}

impl CallInfo {
    /// 当前被叫 leg 的 Call-ID
    fn callee_leg_id(&self) -> &str {
        self.callee_leg_call_id.as_deref().unwrap_or(&self.call_id)
    }

    /// 发往当前被叫 leg 的对话内请求 From tag
    fn callee_leg_from_tag(&self) -> &str {
        self.callee_leg_local_tag
            .as_deref()
            .unwrap_or(&self.caller_tag)
    }

    /// 当前被叫 leg 的 To tag（远端 tag）
    fn callee_leg_to_tag(&self) -> Option<&str> {
        self.callee_leg_remote_tag
            .as_deref()
            .or(self.callee_tag.as_deref())
    }
}

/// 一次盲转（REFER）进行中的状态：minghe 作为 UAC 向目标分机发起的新被叫 leg
#[derive(Debug, Clone)]
struct TransferState {
    /// 原呼叫 Call-ID
    original_call_id: String,
    /// 目标分机号
    target_ext: String,
    /// 新 leg 的 Call-ID
    leg_call_id: String,
    /// 新 leg INVITE 的本端 From tag
    local_tag: String,
    /// 新 leg INVITE 的 Via branch（CANCEL 与非 2xx ACK 必须复用同一 branch）
    invite_branch: String,
    /// 新 leg INVITE 的 CSeq 序号
    invite_cseq: u32,
    /// 目标分机的注册 Contact（新 leg Request-URI）
    target_uri: String,
    /// 新 leg 的本端 Contact URI
    local_contact_uri: String,
    /// 新 leg 的 From URI（沿用原主叫 URI）
    caller_uri: String,
    /// 目标分机的发送出口
    target_sink: ConnectionSink,
    /// 发给 REFER 发起方 NOTIFY 的对话信息
    referrer_sink: ConnectionSink,
    referrer_request_uri: String,
    referrer_call_id: String,
    referrer_from_uri: String,
    referrer_from_tag: String,
    referrer_to_uri: String,
    referrer_to_tag: String,
    referrer_contact_uri: String,
    /// NOTIFY 的 CSeq 序号（每次发送前自增）
    notify_cseq: u32,
    /// 发往目标分机的 SDP offer 中被叫侧本地 SRTP 密钥
    local_crypto: SrtpCryptoSuite,
    local_crypto_gcm: SrtpCryptoSuite,
    /// 目标 200 OK 的 To tag / Contact / SRTP / 媒体地址
    remote_tag: Option<String>,
    remote_contact: Option<String>,
    remote_crypto: Option<SrtpCryptoSuite>,
    remote_media_addr: Option<SocketAddr>,
    /// 是否已向 REFER 发起方发送过 180 进度
    ringing_notified: bool,
    /// 原始主叫 offer SDP（用于给目标分机生成新被叫 leg 的 offer）
    offer_body: String,
    /// 复用原呼叫的被叫侧中继端口
    callee_relay_port: u16,
    /// 是否已收到目标 200 OK 并进入转接完成流程
    answered: bool,
}

/// 重建对话内 BYE 所需参数（转接后新被叫 leg 与原主叫 leg 的对话标识不同）
struct RebuiltBye {
    request_uri: String,
    from_uri: String,
    from_tag: String,
    to_uri: String,
    to_tag: String,
    call_id: String,
    cseq: u32,
}

/// 盲转切换被叫侧时记录的原被叫 leg 信息（用于向旧被叫发送 BYE）
struct OldCalleeLeg {
    ext: String,
    sink: Option<ConnectionSink>,
    contact: Option<String>,
    /// 旧被叫 leg 对话内的请求参数（旧被叫可能本身已是前一次盲转的新 leg）
    from_uri: String,
    from_tag: String,
    to_uri: String,
    to_tag: String,
    call_id: String,
    cseq: u32,
    /// 原主叫对话参数（主叫侧对话在整个呼叫中保持不变）
    caller_ext: String,
    caller_tag: String,
    caller_sink: ConnectionSink,
    caller_contact: Option<String>,
    caller_from_uri: String,
    caller_to_uri: String,
    caller_from_tag: String,
}

/// 盲转已完成 leg 的短期上下文：目标重传 200 OK 时需重发 ACK
#[derive(Clone)]
struct CompletedTransfer {
    original_call_id: String,
    state: TransferState,
    remote_tag: String,
    remote_contact: String,
    completed_at: std::time::Instant,
}

/// 启动媒体中继所需的 CallInfo 快照（释放 active_calls 锁后再 await 端口绑定）
struct RelayStartParams {
    call_id: String,
    caller_port: u16,
    callee_port: u16,
    media_addr: String,
    caller_decrypt_crypto: Option<SrtpCryptoSuite>,
    callee_encrypt_crypto: Option<SrtpCryptoSuite>,
    callee_decrypt_crypto: Option<SrtpCryptoSuite>,
    caller_encrypt_crypto: Option<SrtpCryptoSuite>,
    caller_media_addr: Option<SocketAddr>,
    callee_media_addr: Option<SocketAddr>,
}

/// 呼叫路由器
///
/// 管理所有活跃呼叫，处理呼叫建立、转发和拆除。
pub struct Router {
    /// 活跃呼叫 (Call-ID -> CallInfo)
    active_calls: RwLock<HashMap<String, CallInfo>>,
    /// 注册服务引用
    registrar: Arc<RegistrarService>,
    /// 媒体中继管理器
    media_manager: Arc<MediaRelayManager>,
    /// 服务器域名
    domain: String,
    /// 媒体地址
    media_addr: String,
    /// 分机号段起始（含）
    range_start: u32,
    /// 分机号段结束（含）
    range_end: u32,
    /// 中继路由表（启动时已校验；空 = 关闭中继路由，保持纯分机 PBX 行为）
    trunk_routes: Vec<TrunkRoute>,
    /// 连接映射：分机号 -> 发送出口（由 server 模块更新，与 MessageService 共享；
    /// 仅 TLS 等有持久连接的分机注册，UDP 分机由 [Router::get_outbound] 按注册表动态反查）
    connection_writers: Arc<RwLock<HashMap<String, ConnectionSink>>>,
    /// 明文 UDP 信令 socket（未启用明文 UDP 时为 None），用于向 UDP 分机转发信令
    udp_socket: Option<Arc<UdpSocket>>,
    /// 即时消息服务（MESSAGE 在线转发与离线暂存/补投）
    message_service: MessageService,
    /// 转接中的新被叫 leg（新 Call-ID -> 转接状态）
    pending_transfers: RwLock<HashMap<String, TransferState>>,
    /// 转接成功后新被叫 leg 的 Call-ID -> 原呼叫 Call-ID
    transferred_legs: RwLock<HashMap<String, String>>,
    /// 盲转已完成的新被叫 leg（新 Call-ID -> ACK 重传上下文）
    completed_transfers: RwLock<HashMap<String, CompletedTransfer>>,
}

impl Router {
    /// 创建新的路由器
    pub fn new(
        registrar: Arc<RegistrarService>,
        media_manager: Arc<MediaRelayManager>,
        domain: String,
        media_addr: String,
        range_start: u32,
        range_end: u32,
        udp_socket: Option<Arc<UdpSocket>>,
        trunk_routes: Vec<TrunkRoute>,
    ) -> Self {
        // 发送出口映射由 Router 与 MessageService 共享
        let connection_writers = Arc::new(RwLock::new(HashMap::new()));
        let message_service = MessageService::new(
            Arc::clone(&registrar),
            domain.clone(),
            Arc::clone(&connection_writers),
            range_start,
            range_end,
            udp_socket.clone(),
            trunk_routes.clone(),
        );
        Self {
            active_calls: RwLock::new(HashMap::new()),
            registrar,
            media_manager,
            domain,
            media_addr,
            range_start,
            range_end,
            trunk_routes,
            connection_writers,
            udp_socket,
            message_service,
            pending_transfers: RwLock::new(HashMap::new()),
            transferred_legs: RwLock::new(HashMap::new()),
            completed_transfers: RwLock::new(HashMap::new()),
        }
    }

    /// 注册分机的发送出口（由 server 模块在 TLS 分机注册成功后调用）
    pub fn register_writer(&self, extension: &str, sink: ConnectionSink) {
        let mut writers = self.connection_writers.write().unwrap();
        writers.insert(extension.to_string(), sink);
        tracing::debug!("已注册分机 {} 的发送出口", extension);
    }

    /// 注销分机的发送出口
    pub fn unregister_writer(&self, extension: &str) {
        let mut writers = self.connection_writers.write().unwrap();
        writers.remove(extension);
        tracing::debug!("已注销分机 {} 的发送出口", extension);
    }

    /// 获取分机的发送出口
    ///
    /// 优先取已注册的持久连接出口（TLS）；未找到时若分机以明文 UDP 注册，
    /// 则按注册表最新来源地址动态构造 UDP 出口（覆盖 NAT 重绑定后的新地址）。
    fn get_outbound(&self, extension: &str) -> Option<ConnectionSink> {
        if let Some(sink) = self
            .connection_writers
            .read()
            .unwrap()
            .get(extension)
            .cloned()
        {
            return Some(sink);
        }
        if let Some(socket) = &self.udp_socket {
            if let Some(reg) = self.registrar.lookup(extension) {
                if reg.transport == Transport::Udp {
                    return Some(ConnectionSink::Udp(socket.clone(), reg.transport_addr));
                }
            }
        }
        None
    }

    /// 处理 MESSAGE 请求（委托给 MessageService，实现在 message 模块）
    pub async fn handle_message(&self, request_text: &str, from_ext: &str) -> Vec<u8> {
        self.message_service
            .handle_message(request_text, from_ext)
            .await
    }

    /// 补投分机的离线即时消息（委托给 MessageService，实现在 message 模块）
    pub async fn deliver_offline_messages(&self, extension: &str) {
        self.message_service
            .deliver_offline_messages(extension)
            .await
    }

    /// 处理 INVITE 请求
    ///
    /// 流程：
    /// 1. 提取被叫号码
    /// 2. 检查被叫是否在线
    /// 3. 分配媒体中继端口
    /// 4. 生成 SRTP 密钥
    /// 5. 转发 INVITE 到被叫（修改 SDP）
    /// 6. 返回 100 Trying 给主叫
    pub async fn handle_invite(
        &self,
        request_text: &str,
        caller_sink: ConnectionSink,
        from_addr: SocketAddr,
        connection_ext: Option<&str>,
    ) -> Vec<u8> {
        let ip = from_addr.ip().to_string();

        // 已被 IP 封锁的来源直接拒绝，不进入任何处理（与 REGISTER 共用封锁表）
        if self.registrar.is_blocked(&ip) {
            return parser::build_response(request_text, 403, "Forbidden");
        }

        // 提取主叫分机号
        let caller_ext = parser::extract_uri_from_header(request_text, "From")
            .and_then(|uri| parser::extract_extension(&uri))
            .unwrap_or_default();

        // 提取被叫分机号。多数客户端放在 Request-URI；部分客户端会把
        // Request-URI 指向服务器本身，把真实被叫放在 To 头里。
        let callee_ext = extract_called_extension(request_text).unwrap_or_default();

        // 主叫身份校验：未注册的来源发起 INVITE 属于探测/扫描，直接拒绝并计入
        // 该 IP 的失败（累计达到阈值即封锁）。合法主叫必然先完成 REGISTER 认证，
        // 因此不会误伤正常用户。该拒绝路径打 debug，避免扫描日志刷屏。
        if caller_ext.is_empty() || !self.registrar.is_registered(&caller_ext) {
            tracing::debug!(
                ip = %ip,
                "拒绝未注册主叫 {} 的 INVITE（目标 {}），计入该 IP 失败",
                caller_ext,
                callee_ext
            );
            self.registrar.record_failure(&ip);
            return parser::build_response(request_text, 403, "Forbidden");
        }

        // 连接身份绑定：发起 INVITE 的连接必须已认证为 From 头中的分机，
        // 阻断"未认证连接冒用在线分机号发起呼叫"（Caller Spoofing）。
        match connection_ext {
            // 连接已认证且身份一致：放行
            Some(ext) if ext == caller_ext => {}
            // 连接认证身份与 From 头不一致：拒绝
            Some(ext) => {
                tracing::warn!(
                    ip = %ip,
                    "连接认证分机 {} 与 INVITE From 头分机 {} 不一致，拒绝冒充呼叫",
                    ext,
                    caller_ext
                );
                self.registrar.record_failure(&ip);
                return parser::build_response(request_text, 403, "Forbidden");
            }
            // 连接未绑定认证分机：
            None => {
                if caller_sink.transport() == Transport::Udp {
                    // 明文 UDP 分机经 NAT 重绑定后来源端口会变化，连接层可能取不到
                    // extension。此时回退校验"来源 IP 与该分机注册来源 IP 一致"，
                    // 仍阻断跨 IP 的 From 伪造。
                    let ip_ok = self
                        .registrar
                        .lookup(&caller_ext)
                        .map(|reg| reg.transport_addr.ip() == from_addr.ip())
                        .unwrap_or(false);
                    if !ip_ok {
                        tracing::warn!(
                            ip = %ip,
                            "未认证 UDP 来源冒用在线分机 {} 发起 INVITE，拒绝",
                            caller_ext
                        );
                        self.registrar.record_failure(&ip);
                        return parser::build_response(request_text, 403, "Forbidden");
                    }
                } else {
                    // TLS 连接未完成 REGISTER 认证：拒绝呼叫
                    tracing::warn!(
                        ip = %ip,
                        "未认证 TLS 连接冒用在线分机 {} 发起 INVITE，拒绝",
                        caller_ext
                    );
                    self.registrar.record_failure(&ip);
                    return parser::build_response(request_text, 403, "Forbidden");
                }
            }
        }

        let call_id = parser::extract_call_id(request_text).unwrap_or_default();
        let caller_tag = parser::extract_from_tag(request_text).unwrap_or_default();

        tracing::info!(
            "收到 INVITE: {} -> {} (Call-ID: {})",
            caller_ext,
            callee_ext,
            call_id
        );

        // 如果同一 Call-ID 已有活跃呼叫（上次呼叫残留），先清理
        {
            let calls = self.active_calls.read().unwrap();
            if calls.contains_key(&call_id) {
                tracing::warn!("发现残留呼叫，清理: Call-ID={}", call_id);
                drop(calls); // 释放读锁
                self.cleanup_call(&call_id);
            }
        }

        // 路由判定：
        // 1. 已注册分机（含网关分机本身）→ 原分机路径，行为不变；
        // 2. 分机号段内但未注册 → 仍返回 404，不会误拨到蜂窝；
        // 3. 号段外命中中继路由前缀 → 转发给网关分机，插入 X-VSA-Dial / X-VSA-SIMSLOT；
        // 4. 号段外未命中 → 404（保持现状）。
        let mut trunk_headers: Option<Vec<(&'static str, String)>> = None;
        let target_ext: String = if self.registrar.is_registered(&callee_ext) {
            callee_ext.clone()
        } else if trunk::is_extension_number(&callee_ext, self.range_start, self.range_end) {
            tracing::warn!(
                "被叫 {} 在分机号段 {}-{} 内但未注册，返回 404（不走中继）: request_uri={:?}, to={:?}",
                callee_ext,
                self.range_start,
                self.range_end,
                parser::extract_request_uri(request_text),
                parser::extract_uri_from_header(request_text, "To"),
            );
            return parser::build_response(request_text, 404, "Not Found");
        } else if let Some(decision) = trunk::decide(&callee_ext, &caller_ext, &self.trunk_routes) {
            match decision {
                TrunkDecision::Loop { gateway_extension } => {
                    tracing::warn!(
                        "拒绝中继环路：主叫 {} 命中的路由网关分机就是自己（被叫 {}）",
                        caller_ext,
                        callee_ext
                    );
                    return parser::build_response(request_text, 480, "Temporarily Unavailable");
                }
                TrunkDecision::Forward {
                    gateway_extension,
                    sim_slot,
                } => {
                    if !self.registrar.is_registered(&gateway_extension) {
                        tracing::warn!(
                            "中继路由命中网关分机 {}，但该网关未注册，返回 480（被叫 {}）",
                            gateway_extension,
                            callee_ext
                        );
                        return parser::build_response(request_text, 480, "Temporarily Unavailable");
                    }
                    tracing::info!(
                        "中继路由: 被叫 {} -> 网关分机 {}（sim_slot={:?}）",
                        callee_ext,
                        gateway_extension,
                        sim_slot
                    );
                    trunk_headers = Some(trunk::trunk_headers(&callee_ext, sim_slot));
                    gateway_extension
                }
            }
        } else {
            tracing::warn!(
                "被叫 {} 未注册且未命中中继路由，返回 404: request_uri={:?}, to={:?}, online_count={}",
                callee_ext,
                parser::extract_request_uri(request_text),
                parser::extract_uri_from_header(request_text, "To"),
                self.registrar.online_count()
            );
            return parser::build_response(request_text, 404, "Not Found");
        };

        // 获取目标（分机或中继网关分机）的发送出口（TLS 持久连接或 UDP 数据报）
        let callee_sink = match self.get_outbound(&target_ext) {
            Some(s) => s,
            None => {
                tracing::warn!("目标 {} 无可用连接", target_ext);
                return parser::build_response(request_text, 480, "Temporarily Unavailable");
            }
        };

        let invite_body = match parser::extract_body(request_text) {
            Some(body) => body,
            None => {
                tracing::warn!(
                    "拒绝 INVITE：强制 SRTP 模式要求初始 INVITE 携带 SDP (Call-ID={})",
                    call_id
                );
                return parser::build_response(request_text, 488, "Not Acceptable Here");
            }
        };
        tracing::debug!(
            "主叫 {} 的 offer 编码摘要 (Call-ID={}):\n{}",
            caller_ext,
            call_id,
            sdp_codec_summary(&invite_body)
        );

        let (caller_remote_crypto_tag, caller_remote_crypto) =
            match extract_srtp_crypto_from_sdp(&invite_body) {
                Some((tag, crypto)) => {
                    tracing::debug!(
                        "主叫 {} 提供 a=crypto (tag={}, suite={})，使用强制 SRTP B2BUA 模式",
                        caller_ext,
                        tag,
                        crypto.suite_name()
                    );
                    (tag, crypto)
                }
                None => {
                    tracing::warn!(
                        "拒绝 INVITE：强制 SRTP 模式要求主叫 SDP 携带 a=crypto (Call-ID={})",
                        call_id
                    );
                    return parser::build_response(request_text, 488, "Not Acceptable Here");
                }
            };
        let caller_media_addr = extract_audio_media_addr_from_sdp(&invite_body);

        // 分配媒体中继端口
        let relay_session = match self.media_manager.create_session(call_id.clone()) {
            Some(s) => s,
            None => {
                tracing::error!("无法分配媒体中继端口");
                return parser::build_response(request_text, 503, "Service Unavailable");
            }
        };

        // 强制 SRTP：服务端分别向主叫、被叫声明自己的 SRTP 密钥。
        // 主叫侧使用主叫 offer 中被选中的套件（与 answer 保持一致）；
        // 被叫侧同时提供 AES_CM_128 与 AEAD_AES_128_GCM 两种套件，供被叫选择。
        let caller_local_crypto = SrtpCryptoSuite::new_with_suite(caller_remote_crypto.suite());
        let callee_local_crypto = SrtpCryptoSuite::new(); // AES_CM_128 (tag 1)
        let callee_local_crypto_gcm = SrtpCryptoSuite::new_with_suite(SrtpSuite::AeadAes128Gcm); // AEAD_AES_128_GCM (tag 2)

        // 修改 SDP：替换媒体地址和端口，并强制声明 RTP/SAVP + SDES crypto
        let callee_cryptos = vec![
            parser::SdpCrypto {
                tag: 1,
                suite: callee_local_crypto.suite_name().to_string(),
                key_b64: callee_local_crypto.to_sdes_key(),
            },
            parser::SdpCrypto {
                tag: 2,
                suite: callee_local_crypto_gcm.suite_name().to_string(),
                key_b64: callee_local_crypto_gcm.to_sdes_key(),
            },
        ];
        let new_sdp = parser::rewrite_sdp_with_cryptos(
            &invite_body,
            &self.media_addr,
            relay_session.callee_port,
            &callee_cryptos,
        );
        tracing::debug!(
            "转发给被叫 {} 的 offer 编码摘要 (Call-ID={}):\n{}",
            target_ext,
            call_id,
            sdp_codec_summary(&new_sdp)
        );

        let target_uri = registered_contact_uri(&target_ext, &self.domain, &self.registrar);
        tracing::debug!(
            "转发 INVITE 到 {} 的注册 Contact: {}",
            target_ext,
            target_uri
        );

        let rebuilt = rebuild_request_with_sdp(request_text, &new_sdp, &self.domain);
        let callee_contact = server_contact_uri(&caller_ext, &self.domain, callee_sink.transport());
        let callee_invite = match &trunk_headers {
            Some(extra_headers) => build_outbound_request_bytes_with_trunk_headers(
                &rebuilt,
                &target_uri,
                &self.domain,
                &callee_contact,
                callee_sink.transport(),
                extra_headers,
            ),
            None => build_outbound_request_bytes(
                &rebuilt,
                &target_uri,
                &self.domain,
                &callee_contact,
                callee_sink.transport(),
            ),
        };

        // 存储呼叫信息
        let call_info = CallInfo {
            call_id: call_id.clone(),
            caller_ext: caller_ext.clone(),
            // 存实际目标（中继路径为网关分机号），供后续 ACK/BYE/CANCEL 与响应查找
            callee_ext: target_ext.clone(),
            caller_tag,
            callee_tag: None,
            caller_remote_contact: parser::extract_contact_uri(request_text),
            callee_remote_contact: None,
            state: CallState::Trying,
            original_invite: request_text.to_string(),
            caller_sink: caller_sink.clone(),
            callee_sink: Some(callee_sink.clone()),
            caller_remote_crypto: Some(caller_remote_crypto),
            caller_remote_crypto_tag,
            caller_local_crypto: Some(caller_local_crypto),
            callee_remote_crypto: None,
            callee_local_crypto: Some(callee_local_crypto),
            callee_local_crypto_gcm: Some(callee_local_crypto_gcm),
            caller_media_addr,
            callee_media_addr: None,
            caller_relay_port: relay_session.caller_port,
            callee_relay_port: relay_session.callee_port,
            relay_started: false,
            callee_leg_call_id: None,
            callee_leg_local_tag: None,
            callee_leg_remote_tag: None,
        };

        {
            let mut calls = self.active_calls.write().unwrap();
            calls.insert(call_id.clone(), call_info);
        }

        // 转发 INVITE 到被叫
        if let Err(e) = callee_sink.send(callee_invite).await {
            tracing::error!("无法转发 INVITE 到目标 {}: {}", target_ext, e);
            self.cleanup_call(&call_id);
            return parser::build_response(request_text, 500, "Internal Server Error");
        }

        tracing::info!("INVITE 已转发到目标 {}", target_ext);

        // 返回 100 Trying 给主叫
        parser::build_response(request_text, 100, "Trying")
    }

    /// 处理来自被叫的响应（100/180/200 等）
    ///
    /// 作为 B2BUA，使用原始 INVITE 的头部信息重建响应转发给主叫。
    /// 被叫的响应中包含被叫的 Via 头部，不能直接转发给主叫，
    /// 否则主叫会因 Via 不匹配而忽略响应。
    pub async fn handle_callee_response(&self, response_text: &str) {
        let call_id = match parser::extract_call_id(response_text) {
            Some(id) => id,
            None => return,
        };

        // 盲转的新被叫 leg（新 Call-ID）走独立状态机，响应不转发给原主叫
        if self
            .pending_transfers
            .read()
            .unwrap()
            .contains_key(&call_id)
        {
            self.handle_transfer_response(response_text, &call_id).await;
            return;
        }

        let status_code = match parser::extract_status_code(response_text) {
            Some(code) => code,
            None => return,
        };

        // 盲转已完成 leg 的 200 OK 重传：重发 ACK，不再切换或转发给主叫
        let completed = {
            let mut completed = self.completed_transfers.write().unwrap();
            let expired = completed
                .get(&call_id)
                .is_some_and(|c| c.completed_at.elapsed() > std::time::Duration::from_secs(64));
            if expired {
                completed.remove(&call_id);
                None
            } else {
                completed.get(&call_id).cloned()
            }
        };
        if let Some(done) = completed {
            if status_code == 200 {
                let ack = build_transfer_ack(
                    &done.state,
                    &self.domain,
                    &done.remote_contact,
                    &done.remote_tag,
                );
                let _ = done.state.target_sink.send(ack.into_bytes()).await;
            }
            return;
        }

        let caller_sink;
        let caller_relay_port;
        let media_addr;
        let original_invite;
        let callee_ext;
        let missing_required_srtp;

        {
            let mut calls = self.active_calls.write().unwrap();
            let call = match calls.get_mut(&call_id) {
                Some(c) => {
                    if c.callee_leg_call_id.is_some() {
                        // 盲转完成后，原被叫 leg 已不再是当前对话；
                        // 它重传的旧最终响应（如未收到 ACK 的 200 OK）不能覆盖
                        // 新 leg 的 SRTP/媒体地址，也不能把已转接的通话清理掉。
                        tracing::debug!(
                            "忽略盲转后旧被叫 leg 的迟到响应: Call-ID={}, status={}",
                            call_id,
                            status_code
                        );
                        return;
                    }
                    c
                }
                None => {
                    tracing::debug!("收到未知呼叫的响应: Call-ID={}", call_id);
                    return;
                }
            };

            // 更新状态
            match status_code {
                100 => { /* Trying - 不改变状态 */ }
                180 | 183 => {
                    call.state = CallState::Ringing;
                    tracing::info!("呼叫 {} 被叫振铃中", call_id);
                    if call.callee_tag.is_none() {
                        call.callee_tag = parser::extract_to_tag(response_text);
                    }
                }
                200 => {
                    if call.callee_tag.is_none() {
                        call.callee_tag = parser::extract_to_tag(response_text);
                    }
                    if call.callee_remote_contact.is_none() {
                        call.callee_remote_contact = parser::extract_contact_uri(response_text);
                    }
                    if let Some((tag, crypto)) = parser::extract_body(response_text)
                        .as_deref()
                        .and_then(extract_srtp_crypto_from_sdp)
                    {
                        if callee_answer_crypto_is_offered(tag, crypto.suite()) {
                            call.callee_remote_crypto = Some(crypto);
                            call.callee_media_addr = parser::extract_body(response_text)
                                .as_deref()
                                .and_then(extract_audio_media_addr_from_sdp);
                            if call.state != CallState::Established {
                                call.state = CallState::Established;
                                tracing::info!("呼叫 {} 已建立（SRTP）", call_id);
                            }
                        } else {
                            call.state = CallState::Terminated;
                            tracing::warn!(
                                "被叫 answer 选择了未提供的 SRTP tag/suite 组合: tag={}, suite={}, Call-ID={}",
                                tag,
                                crypto.suite_name(),
                                call_id
                            );
                        }
                    } else {
                        call.state = CallState::Terminated;
                        tracing::warn!(
                            "被叫 200 OK 缺少 a=crypto，强制 SRTP 模式下拒绝建立: Call-ID={}",
                            call_id
                        );
                    }
                }
                n if n >= 400 => {
                    call.state = CallState::Terminated;
                    tracing::warn!(
                        "被叫 {} 返回失败响应: status={}, reason='{}', Call-ID={}",
                        call.callee_ext,
                        status_code,
                        reason_phrase(response_text),
                        call_id
                    );
                    // 仅输出媒体行/编码映射摘要（不含 SDES 密钥），便于定位
                    // 被叫因编码或传输不兼容返回 488 的原因。
                    tracing::debug!(
                        "被叫失败时的主叫 offer 编码摘要 (Call-ID={}):\n{}",
                        call_id,
                        sdp_codec_summary(
                            &parser::extract_body(&call.original_invite).unwrap_or_default()
                        )
                    );
                }
                _ => {}
            }

            caller_sink = call.caller_sink.clone();
            caller_relay_port = call.caller_relay_port;
            media_addr = self.media_addr.clone();
            original_invite = call.original_invite.clone();
            callee_ext = call.callee_ext.clone();
            missing_required_srtp = status_code == 200 && call.callee_remote_crypto.is_none();
        };

        if missing_required_srtp {
            let response = parser::build_response(&original_invite, 488, "Not Acceptable Here");
            if let Err(e) = caller_sink.send(response).await {
                tracing::error!("无法向主叫发送 SRTP 强制失败响应: {}", e);
            }
            self.cleanup_call(&call_id);
            return;
        }

        // 用原始 INVITE 的头部重建响应给主叫
        // 这样 Via、From、To、CSeq、Call-ID 都和主叫的原始请求匹配
        let forwarded_response = if let Some(body) = parser::extract_body(response_text) {
            // 有 SDP body — 修改媒体地址和端口，并强制写回 SRTP 参数
            tracing::debug!(
                "被叫 {} 原始 answer SDP (Call-ID={}):\n{}",
                callee_ext,
                call_id,
                body
            );
            // 有 SDP body — 修改媒体地址和端口，并强制写回 SRTP 参数
            let caller_crypto = match {
                let calls = self.active_calls.read().unwrap();
                if let Some(call) = calls.get(&call_id) {
                    call.caller_local_crypto.clone()
                } else {
                    None
                }
            } {
                Some(crypto) => crypto,
                None => {
                    tracing::error!(
                        "内部错误：强制 SRTP 模式缺少主叫侧本地 crypto (Call-ID={})",
                        call_id
                    );
                    let response =
                        parser::build_response(&original_invite, 500, "Internal Server Error");
                    if let Err(e) = caller_sink.send(response).await {
                        tracing::error!("无法向主叫发送内部错误响应: {}", e);
                    }
                    self.cleanup_call(&call_id);
                    return;
                }
            };

            // 主叫侧 answer 注入与主叫 offer 协商一致的加密套件。
            // 关键：answer 必须使用主叫 offer 中被选中 crypto 的相同 tag（RFC 4568），
            // 否则严格实现的客户端会判定 SRTP 协商失败并立即挂断。
            let caller_crypto_tag = {
                let calls = self.active_calls.read().unwrap();
                calls
                    .get(&call_id)
                    .map(|c| c.caller_remote_crypto_tag)
                    .unwrap_or(1)
            };
            let caller_cryptos = vec![parser::SdpCrypto {
                tag: caller_crypto_tag,
                suite: caller_crypto.suite_name().to_string(),
                key_b64: caller_crypto.to_sdes_key(),
            }];
            let new_sdp = parser::rewrite_sdp_with_cryptos(
                &body,
                &media_addr,
                caller_relay_port,
                &caller_cryptos,
            );
            // 确保 crypto 行不是 SDP 最后一行：部分客户端严格的 SDP 解析器
            // 对"crypto 作为最后一行"的解析会提前终止，导致 crypto 丢失、
            // 主叫侧判定 answer 不兼容而挂断。这里在末尾补一行无副作用的
            // 媒体属性（a=ptime），使 crypto 不再位于最后一行。
            let new_sdp = ensure_answer_crypto_not_last_line(&new_sdp);
            // 补全 SDP 中缺失的 a=rtpmap 映射：部分终端在 answer 中回声了
            // offer 中的动态 payload type 却漏掉了对应的 a=rtpmap 行。
            // 从原始 offer 的音频段恢复真实的 rtpmap 并插入 answer 音频段，
            // 不要伪造 unknown/8000（会破坏 DTMF/编码协商，且追加到 SDP 末尾
            // 在存在 video 段时会落到错误媒体段）。
            let offer_sdp = parser::extract_body(&original_invite).unwrap_or_default();
            let new_sdp = fill_missing_rtpmap(&new_sdp, &offer_sdp);
            tracing::debug!(
                "转发给主叫 {} 的 answer SDP (Call-ID={}):\n{}",
                callee_ext,
                call_id,
                new_sdp
            );
            // 使用原始 INVITE 头部构建带 SDP 的响应
            let reason = match status_code {
                100 => "Trying",
                180 => "Ringing",
                183 => "Session Progress",
                200 => "OK",
                _ => reason_phrase(response_text),
            };
            build_forwarded_invite_response(
                &original_invite,
                response_text,
                status_code,
                reason,
                &server_contact_uri(&callee_ext, &self.domain, caller_sink.transport()),
                &new_sdp,
            )
        } else {
            // 无 SDP body — 使用原始 INVITE 头部构建简单响应
            let reason = match status_code {
                100 => "Trying",
                180 => "Ringing",
                183 => "Session Progress",
                200 => "OK",
                404 => "Not Found",
                486 => "Busy Here",
                487 => "Request Terminated",
                603 => "Decline",
                _ => reason_phrase(response_text),
            };
            build_forwarded_invite_response(
                &original_invite,
                response_text,
                status_code,
                reason,
                &server_contact_uri(&callee_ext, &self.domain, caller_sink.transport()),
                "",
            )
        };

        // 转发给主叫
        if let Err(e) = caller_sink.send(forwarded_response).await {
            tracing::error!("无法转发响应到主叫: {}", e);
        }

        // 如果呼叫被拒绝，清理资源
        if status_code >= 400 {
            self.cleanup_call(&call_id);
        }

        // 如果是 200 OK，且中继尚未启动，启动媒体中继
        if status_code == 200 {
            let should_start = {
                let mut calls = self.active_calls.write().unwrap();
                if let Some(call) = calls.get_mut(&call_id) {
                    if !call.relay_started && call.callee_remote_crypto.is_some() {
                        call.relay_started = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if should_start {
                if let Err(e) = self.start_media_relay(&call_id).await {
                    tracing::error!("媒体中继启动失败 (Call-ID={}): {}", call_id, e);
                    self.abort_established_call(&call_id).await;
                }
            } else {
                let calls = self.active_calls.read().unwrap();
                if let Some(call) = calls.get(&call_id) {
                    if call.callee_local_crypto.is_some() && call.callee_remote_crypto.is_none() {
                        tracing::warn!(
                            "媒体中继未启动：缺少被叫 SRTP crypto (Call-ID={})",
                            call_id
                        );
                    }
                }
            }
        }
    }

    /// 处理 ACK 请求
    pub async fn handle_ack(&self, request_text: &str) {
        let call_id = match parser::extract_call_id(request_text) {
            Some(id) => id,
            None => return,
        };

        let (callee_sink, target_uri) = {
            let calls = self.active_calls.read().unwrap();
            match calls.get(&call_id) {
                Some(call) => (
                    call.callee_sink.clone(),
                    call.callee_remote_contact.clone().unwrap_or_else(|| {
                        registered_contact_uri(&call.callee_ext, &self.domain, &self.registrar)
                    }),
                ),
                None => {
                    tracing::debug!("收到未知呼叫的 ACK: {}", call_id);
                    return;
                }
            }
        };

        // 转发 ACK 到被叫
        if let Some(sink) = callee_sink {
            let forwarded_ack = build_outbound_request(
                request_text,
                &target_uri,
                &self.domain,
                "",
                sink.transport(),
            );
            if let Err(e) = sink.send(forwarded_ack.into_bytes()).await {
                tracing::error!("无法转发 ACK: {}", e);
            } else {
                tracing::debug!("ACK 已转发 (Call-ID: {})", call_id);
            }
        }
    }

    /// 处理 BYE 请求
    pub async fn handle_bye(&self, request_text: &str, from_extension: &str) -> Vec<u8> {
        let incoming_call_id = match parser::extract_call_id(request_text) {
            Some(id) => id,
            None => {
                return parser::build_response(
                    request_text,
                    481,
                    "Call/Transaction Does Not Exist",
                );
            }
        };

        // 转接成功后，被叫（新 leg）的 BYE 使用新 Call-ID；先映射回原呼叫 Call-ID
        let call_id = {
            let mapped = {
                let calls = self.active_calls.read().unwrap();
                if calls.contains_key(&incoming_call_id) {
                    Some(incoming_call_id.clone())
                } else {
                    self.transferred_legs
                        .read()
                        .unwrap()
                        .get(&incoming_call_id)
                        .cloned()
                }
            };
            match mapped {
                Some(id) => id,
                None => {
                    tracing::warn!("收到未知呼叫的 BYE: {}", incoming_call_id);
                    return parser::build_response(
                        request_text,
                        481,
                        "Call/Transaction Does Not Exist",
                    );
                }
            }
        };

        // BYE 方向识别：优先使用对话级 From tag（UDP 设备也携带），
        // 连接层 from_extension 仅作后备——UDP 设备经 NAT 重绑定后
        // 来源端口可能变化，连接层识别会失败（from_extension 为空）。
        let bye_from_tag = parser::extract_from_tag(request_text).unwrap_or_default();

        let other_sink;
        let target_uri;
        let bye_from_caller;
        let bye_from_callee;
        let rebuild: Option<RebuiltBye>;

        {
            let calls = self.active_calls.read().unwrap();
            let call = match calls.get(&call_id) {
                Some(c) => c,
                None => {
                    tracing::warn!("收到未知呼叫的 BYE: {}", call_id);
                    return parser::build_response(
                        request_text,
                        481,
                        "Call/Transaction Does Not Exist",
                    );
                }
            };

            // 主叫 From tag 与消息 From tag 一致 → BYE 由主叫发出；
            // 当前被叫 leg 的 To tag 与消息 From tag 一致 → BYE 由被叫发出。
            let from_transferred_callee = incoming_call_id != call.call_id;
            bye_from_caller = !from_transferred_callee
                && !bye_from_tag.is_empty()
                && bye_from_tag == call.caller_tag;
            bye_from_callee = !bye_from_tag.is_empty()
                && call.callee_leg_to_tag() == Some(bye_from_tag.as_str());

            // 身份校验：仅接受由呼叫任一方发起的 BYE。
            // 1) tag 与对话匹配（标准场景）；
            // 2) 早媒体等对话 tag 尚未建立时，回退到"连接认证身份"精确匹配
            //    主叫/被叫分机（该身份来自连接层认证，不信任 From 头）。
            // 其余（未认证连接或身份不明）一律视为未授权挂断请求，拒绝转发与拆线。
            let conn_is_caller = !from_extension.is_empty() && from_extension == call.caller_ext;
            let conn_is_callee = !from_extension.is_empty() && from_extension == call.callee_ext;
            if !bye_from_caller && !bye_from_callee && !conn_is_caller && !conn_is_callee {
                tracing::warn!(
                    "BYE 身份无法验证 (caller_tag={}, callee_tag={:?}, from_tag={}, conn_ext={})，拒绝未授权挂断 Call-ID={}",
                    call.caller_tag,
                    call.callee_tag,
                    bye_from_tag,
                    from_extension,
                    call_id
                );
                return parser::build_response(
                    request_text,
                    481,
                    "Call/Transaction Does Not Exist",
                );
            }

            // 确定对端的发送出口：主叫方挂断 → 转发给被叫；被叫方挂断 → 转发给主叫。
            // 优先以对话 tag 判定；早媒体等 tag 未建立时以连接认证身份判定。
            let bye_from_caller_side = bye_from_caller || conn_is_caller;
            let bye_from_callee_side = bye_from_callee || conn_is_callee;
            if bye_from_caller_side && !bye_from_callee_side {
                other_sink = call.callee_sink.clone();
                target_uri = call.callee_remote_contact.clone().unwrap_or_else(|| {
                    registered_contact_uri(&call.callee_ext, &self.domain, &self.registrar)
                });
                if call.callee_leg_call_id.is_some() {
                    // 被叫已转接为独立 leg：按新 leg 的对话标识重建 BYE
                    rebuild = Some(RebuiltBye {
                        request_uri: target_uri.clone(),
                        from_uri: original_dialog_uri(
                            &call.original_invite,
                            "From",
                            &call.caller_ext,
                            &self.domain,
                        ),
                        from_tag: call.callee_leg_from_tag().to_string(),
                        to_uri: format!("sip:{}@{}", call.callee_ext, self.domain),
                        to_tag: call.callee_leg_to_tag().unwrap_or_default().to_string(),
                        call_id: call.callee_leg_id().to_string(),
                        cseq: cseq_number(&call.original_invite).unwrap_or(1) + 1,
                    });
                } else {
                    rebuild = None;
                }
            } else {
                other_sink = Some(call.caller_sink.clone());
                target_uri = call.caller_remote_contact.clone().unwrap_or_else(|| {
                    registered_contact_uri(&call.caller_ext, &self.domain, &self.registrar)
                });
                if incoming_call_id != call.call_id {
                    // 来自转接后的新被叫 leg：按原主叫侧对话标识重建 BYE
                    rebuild = Some(RebuiltBye {
                        request_uri: target_uri.clone(),
                        from_uri: original_dialog_uri(
                            &call.original_invite,
                            "To",
                            &call.callee_ext,
                            &self.domain,
                        ),
                        from_tag: call.callee_tag.clone().unwrap_or_default(),
                        to_uri: original_dialog_uri(
                            &call.original_invite,
                            "From",
                            &call.caller_ext,
                            &self.domain,
                        ),
                        to_tag: call.caller_tag.clone(),
                        call_id: call.call_id.clone(),
                        cseq: cseq_number(&call.original_invite).unwrap_or(1) + 1,
                    });
                } else {
                    rebuild = None;
                }
            }
        }

        let reason = parser::extract_header_value(request_text, "Reason")
            .unwrap_or_else(|| "无".to_string());
        let user_agent = parser::extract_header_value(request_text, "User-Agent")
            .or_else(|| parser::extract_header_value(request_text, "Server"))
            .unwrap_or_else(|| "未知".to_string());
        let session_expires = parser::extract_header_value(request_text, "Session-Expires")
            .or_else(|| parser::extract_header_value(request_text, "x"))
            .unwrap_or_else(|| "无".to_string());

        tracing::info!(
            "收到 BYE: 来自 {} (Call-ID: {}, FromTag: {}, 方向: {}, Reason: {}, User-Agent: {}, Session-Expires: {})",
            from_extension,
            call_id,
            bye_from_tag,
            if bye_from_caller {
                "主叫挂断"
            } else if bye_from_callee {
                "被叫挂断"
            } else {
                "未识别"
            },
            reason,
            user_agent,
            session_expires
        );

        // 转发 BYE 到对端
        if let Some(sink) = other_sink {
            let forwarded_bye = match rebuild {
                Some(r) => build_in_dialog_request(
                    "BYE",
                    &r.request_uri,
                    &r.from_uri,
                    &r.from_tag,
                    &r.to_uri,
                    &r.to_tag,
                    &r.call_id,
                    r.cseq,
                    sink.transport(),
                    &self.domain,
                    "",
                    &[],
                    None,
                    "",
                ),
                None => build_outbound_request(
                    request_text,
                    &target_uri,
                    &self.domain,
                    "",
                    sink.transport(),
                ),
            };
            match sink.send(forwarded_bye.into_bytes()).await {
                Ok(_) => tracing::debug!(
                    "BYE 已转发到对端 {} (Call-ID: {})",
                    target_uri,
                    call_id
                ),
                Err(e) => tracing::error!("无法转发 BYE 到 {}: {}", target_uri, e),
            }
        }

        // 清理呼叫和媒体资源
        self.cleanup_call(&call_id);

        // 返回 200 OK
        parser::build_response(request_text, 200, "OK")
    }

    /// 处理 CANCEL 请求
    pub async fn handle_cancel(&self, request_text: &str) -> Vec<u8> {
        let call_id = match parser::extract_call_id(request_text) {
            Some(id) => id,
            None => {
                return parser::build_response(
                    request_text,
                    481,
                    "Call/Transaction Does Not Exist",
                );
            }
        };

        let callee_sink;
        let target_uri;
        let original_invite;

        {
            let mut calls = self.active_calls.write().unwrap();
            let call = match calls.get_mut(&call_id) {
                Some(c) => c,
                None => {
                    return parser::build_response(
                        request_text,
                        481,
                        "Call/Transaction Does Not Exist",
                    );
                }
            };

            // 对话身份校验：CANCEL 由主叫发出，From tag 必须与 INVITE 的主叫 tag 一致，
            // 阻断第三方伪造 CANCEL 取消他人进行中的呼叫。
            let cancel_from_tag = parser::extract_from_tag(request_text).unwrap_or_default();
            if cancel_from_tag.is_empty() || cancel_from_tag != call.caller_tag {
                tracing::warn!(
                    "CANCEL From tag ({}) 与主叫 tag ({}) 不一致，拒绝未授权取消 Call-ID={}",
                    cancel_from_tag,
                    call.caller_tag,
                    call_id
                );
                return parser::build_response(
                    request_text,
                    481,
                    "Call/Transaction Does Not Exist",
                );
            }

            call.state = CallState::Terminated;
            callee_sink = call.callee_sink.clone();
            target_uri = call.callee_remote_contact.clone().unwrap_or_else(|| {
                registered_contact_uri(&call.callee_ext, &self.domain, &self.registrar)
            });
            original_invite = call.original_invite.clone();
        }

        tracing::info!("收到 CANCEL (Call-ID: {})", call_id);

        // 转发 CANCEL 到被叫
        if let Some(sink) = callee_sink {
            let forwarded_cancel = build_outbound_request(
                request_text,
                &target_uri,
                &self.domain,
                "",
                sink.transport(),
            );
            if let Err(e) = sink.send(forwarded_cancel.into_bytes()).await {
                tracing::error!("无法转发 CANCEL: {}", e);
            }

            // 发送 487 Request Terminated 给主叫
            let terminated = parser::build_response(&original_invite, 487, "Request Terminated");
            let caller_sink = {
                let calls = self.active_calls.read().unwrap();
                calls.get(&call_id).map(|c| c.caller_sink.clone())
            };
            if let Some(sink) = caller_sink {
                let _ = sink.send(terminated).await;
            }
        }

        // 清理呼叫
        self.cleanup_call(&call_id);

        // 返回 200 OK 给 CANCEL
        parser::build_response(request_text, 200, "OK")
    }

    /// 根据 Call-ID 查找呼叫中对端的分机号
    pub fn find_peer_extension(&self, call_id: &str, from_ext: &str) -> Option<String> {
        let calls = self.active_calls.read().unwrap();
        if let Some(call) = calls.get(call_id) {
            if call.caller_ext == from_ext {
                Some(call.callee_ext.clone())
            } else {
                Some(call.caller_ext.clone())
            }
        } else {
            None
        }
    }

    /// 检查是否有匹配的活跃呼叫
    pub fn has_active_call(&self, call_id: &str) -> bool {
        let calls = self.active_calls.read().unwrap();
        calls.contains_key(call_id)
    }

    /// 处理 REFER 请求（盲转）
    ///
    /// 返回（响应字节，新被叫 leg 的 Call-ID；仅 202 Accepted 时 Some）。
    /// 202 由调用方（server）发出后，再调用 [`Router::begin_refer_transfer`] 拨目标分机。
    pub async fn handle_refer(
        &self,
        request_text: &str,
        from_ext: &str,
    ) -> (Vec<u8>, Option<String>) {
        let reject = |code: u16, reason: &str| {
            (parser::build_response(request_text, code, reason), None)
        };

        let incoming_call_id = match parser::extract_call_id(request_text) {
            Some(id) => id,
            None => return reject(481, "Call/Transaction Does Not Exist"),
        };
        let from_tag = parser::extract_from_tag(request_text).unwrap_or_default();

        // 提取 Refer-To 目标分机号
        let refer_to = match parser::extract_header_value(request_text, "Refer-To") {
            Some(v) => v,
            None => return reject(400, "Bad Request"),
        };
        let target_ext = match parser::extract_extension(&refer_to) {
            Some(ext) => ext,
            None => return reject(400, "Bad Request"),
        };
        if !trunk::is_extension_number(&target_ext, self.range_start, self.range_end) {
            return reject(403, "Forbidden");
        }

        // 快照原呼叫信息（校验均在读锁内完成，随后释放锁）
        let call = {
            let calls = self.active_calls.read().unwrap();
            let call_id = if calls.contains_key(&incoming_call_id) {
                incoming_call_id.clone()
            } else {
                match self.transferred_legs.read().unwrap().get(&incoming_call_id) {
                    Some(id) => id.clone(),
                    None => return reject(481, "Call/Transaction Does Not Exist"),
                }
            };
            match calls.get(&call_id) {
                Some(c) => c.clone(),
                None => return reject(481, "Call/Transaction Does Not Exist"),
            }
        };

        if call.state != CallState::Established {
            return reject(403, "Forbidden");
        }

        // 对话身份校验：From tag 必须匹配当前主叫或被叫的远端 tag
        let referrer_is_caller = !from_tag.is_empty() && from_tag == call.caller_tag;
        let referrer_is_callee = !from_tag.is_empty()
            && call.callee_leg_to_tag() == Some(from_tag.as_str());
        if !referrer_is_caller && !referrer_is_callee {
            tracing::warn!(
                "REFER From tag ({}) 与对话不匹配，拒绝 (Call-ID={})",
                from_tag,
                incoming_call_id
            );
            return reject(481, "Call/Transaction Does Not Exist");
        }
        // 连接层身份校验（TLS 已认证连接）
        if !from_ext.is_empty() {
            let expected = if referrer_is_caller {
                &call.caller_ext
            } else {
                &call.callee_ext
            };
            if from_ext != expected {
                tracing::warn!(
                    "REFER 连接认证分机 {} 与对话身份 {} 不一致，拒绝",
                    from_ext,
                    expected
                );
                return reject(403, "Forbidden");
            }
        }
        // 不能转给当前通话双方
        if target_ext == call.caller_ext || target_ext == call.callee_ext {
            return reject(403, "Forbidden");
        }
        // 目标必须是已注册分机
        if !self.registrar.is_registered(&target_ext) {
            return reject(404, "Not Found");
        }
        let target_sink = match self.get_outbound(&target_ext) {
            Some(s) => s,
            None => return reject(480, "Temporarily Unavailable"),
        };
        let offer_body = match parser::extract_body(&call.original_invite) {
            Some(b) if !b.trim().is_empty() => b,
            _ => return reject(488, "Not Acceptable Here"),
        };
        let original_from_uri = original_dialog_uri(
            &call.original_invite,
            "From",
            &call.caller_ext,
            &self.domain,
        );
        let original_to_uri =
            original_dialog_uri(&call.original_invite, "To", &call.callee_ext, &self.domain);

        let leg_call_id = parser::generate_call_id();
        let local_tag = parser::generate_tag();
        let target_uri = registered_contact_uri(&target_ext, &self.domain, &self.registrar);
        let local_contact_uri =
            server_contact_uri(&call.caller_ext, &self.domain, target_sink.transport());
        let local_crypto = SrtpCryptoSuite::new();
        let local_crypto_gcm = SrtpCryptoSuite::new_with_suite(SrtpSuite::AeadAes128Gcm);

        // 通知对象：REFER 发起方所在对话
        let (
            referrer_sink,
            referrer_request_uri,
            referrer_call_id,
            referrer_from_uri,
            referrer_from_tag,
            referrer_to_uri,
            referrer_to_tag,
            referrer_contact_uri,
        ) = if referrer_is_caller {
            let callee_tag = call.callee_tag.clone().unwrap_or_default();
            let request_uri = call
                .caller_remote_contact
                .clone()
                .unwrap_or_else(|| {
                    registered_contact_uri(&call.caller_ext, &self.domain, &self.registrar)
                });
            (
                call.caller_sink.clone(),
                request_uri,
                call.call_id.clone(),
                original_to_uri.clone(),
                callee_tag,
                original_from_uri.clone(),
                call.caller_tag.clone(),
                server_contact_uri(
                    &call.callee_ext,
                    &self.domain,
                    call.caller_sink.transport(),
                ),
            )
        } else {
            let sink = call.callee_sink.clone().unwrap_or_else(|| target_sink.clone());
            let request_uri = call
                .callee_remote_contact
                .clone()
                .unwrap_or_else(|| {
                    registered_contact_uri(&call.callee_ext, &self.domain, &self.registrar)
                });
            // 盲转后的新被叫 leg 的对话 To URI 是当前被叫分机 URI；
            // 仅原被叫（未转接）才使用原始 INVITE 的 To URI。
            let referrer_to_uri = if call.callee_leg_call_id.is_some() {
                format!("sip:{}@{}", call.callee_ext, self.domain)
            } else {
                original_to_uri.clone()
            };
            (
                sink.clone(),
                request_uri,
                call.callee_leg_id().to_string(),
                original_from_uri.clone(),
                call.callee_leg_from_tag().to_string(),
                referrer_to_uri,
                call.callee_leg_to_tag().unwrap_or_default().to_string(),
                server_contact_uri(&call.caller_ext, &self.domain, sink.transport()),
            )
        };

        let invite_branch = parser::generate_branch();
        let state = TransferState {
            original_call_id: call.call_id.clone(),
            target_ext: target_ext.clone(),
            leg_call_id: leg_call_id.clone(),
            local_tag,
            invite_branch,
            invite_cseq: 1,
            target_uri,
            local_contact_uri,
            caller_uri: original_from_uri,
            target_sink,
            referrer_sink,
            referrer_request_uri,
            referrer_call_id,
            referrer_from_uri,
            referrer_from_tag,
            referrer_to_uri,
            referrer_to_tag,
            referrer_contact_uri,
            notify_cseq: 1,
            local_crypto,
            local_crypto_gcm,
            remote_tag: None,
            remote_contact: None,
            remote_crypto: None,
            remote_media_addr: None,
            ringing_notified: false,
            offer_body,
            callee_relay_port: call.callee_relay_port,
            answered: false,
        };

        // 同一原呼叫只允许一个进行中的转接，原子检查并插入
        {
            let mut pending = self.pending_transfers.write().unwrap();
            if pending
                .values()
                .any(|st| st.original_call_id == call.call_id && !st.answered)
            {
                return reject(491, "Request Pending");
            }
            pending.insert(leg_call_id.clone(), state);
        }

        let contact = format!(
            "<{}>",
            server_contact_uri(&call.caller_ext, &self.domain, call.caller_sink.transport())
        );
        let response = parser::build_response_with_headers(
            request_text,
            202,
            "Accepted",
            &[("Contact", contact.as_str())],
        );
        tracing::info!(
            "收到 REFER: 原呼叫 {} 请求盲转到分机 {}（新 leg Call-ID: {}）",
            call.call_id,
            target_ext,
            leg_call_id
        );
        (response, Some(leg_call_id))
    }

    /// 在 REFER 的 202 响应已发出后，启动向目标分机的新被叫 leg
    /// （先发 NOTIFY 100 Trying，再发新 INVITE）。
    pub async fn begin_refer_transfer(&self, leg_call_id: &str) {
        let state = {
            let pending = self.pending_transfers.read().unwrap();
            match pending.get(leg_call_id) {
                Some(st) => st.clone(),
                None => return,
            }
        };

        // NOTIFY 100 Trying：告知 REFER 发起方转接请求已受理
        self.send_transfer_notify(leg_call_id, "100 Trying").await;

        let cryptos = vec![
            parser::SdpCrypto {
                tag: 1,
                suite: state.local_crypto.suite_name().to_string(),
                key_b64: state.local_crypto.to_sdes_key(),
            },
            parser::SdpCrypto {
                tag: 2,
                suite: state.local_crypto_gcm.suite_name().to_string(),
                key_b64: state.local_crypto_gcm.to_sdes_key(),
            },
        ];
        let new_sdp = parser::rewrite_sdp_with_cryptos(
            &state.offer_body,
            &self.media_addr,
            state.callee_relay_port,
            &cryptos,
        );
        let invite = build_in_dialog_request_with_branch(
            Some(&state.invite_branch),
            "INVITE",
            &state.target_uri,
            &state.caller_uri,
            &state.local_tag,
            &format!("sip:{}@{}", state.target_ext, self.domain),
            "",
            &state.leg_call_id,
            state.invite_cseq,
            state.target_sink.transport(),
            &self.domain,
            &state.local_contact_uri,
            &[],
            Some(&new_sdp),
            "application/sdp",
        );
        if let Err(e) = state.target_sink.send(invite.into_bytes()).await {
            tracing::error!(
                "盲转：无法向目标 {} 发送 INVITE: {}",
                state.target_ext,
                e
            );
            self.send_transfer_notify(leg_call_id, "500 Internal Server Error")
                .await;
            self.pending_transfers.write().unwrap().remove(leg_call_id);
        }
    }

    /// 向 REFER 发起方发送 NOTIFY（sipfrag 转接进度/结果）
    async fn send_transfer_notify(&self, leg_call_id: &str, status_line: &str) -> bool {
        let (state, cseq) = {
            let mut pending = self.pending_transfers.write().unwrap();
            match pending.get_mut(leg_call_id) {
                Some(st) => {
                    let cseq = st.notify_cseq;
                    st.notify_cseq += 1;
                    (st.clone(), cseq)
                }
                None => return false,
            }
        };
        let subscription_state = if status_line.starts_with('1') {
            "active"
        } else {
            "terminated;reason=noresource"
        };
        let body = format!("SIP/2.0 {}\r\n", status_line);
        let notify = build_in_dialog_request(
            "NOTIFY",
            &state.referrer_request_uri,
            &state.referrer_from_uri,
            &state.referrer_from_tag,
            &state.referrer_to_uri,
            &state.referrer_to_tag,
            &state.referrer_call_id,
            cseq,
            state.referrer_sink.transport(),
            &self.domain,
            &state.referrer_contact_uri,
            &[
                ("Event", "refer".to_string()),
                ("Subscription-State", subscription_state.to_string()),
            ],
            Some(&body),
            "message/sipfrag;version=2.0",
        );
        match state.referrer_sink.send(notify.into_bytes()).await {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(
                    "盲转：向 REFER 发起方发送 NOTIFY ({}) 失败: {}",
                    status_line,
                    e
                );
                false
            }
        }
    }

    /// 处理盲转新被叫 leg 的响应（新 Call-ID，不转发给原主叫）
    async fn handle_transfer_response(&self, response_text: &str, leg_call_id: &str) {
        let status_code = match parser::extract_status_code(response_text) {
            Some(c) => c,
            None => return,
        };
        let state = {
            let pending = self.pending_transfers.read().unwrap();
            match pending.get(leg_call_id) {
                Some(st) => st.clone(),
                None => return,
            }
        };

        // 已完成/正在完成的 leg 再次收到 200 OK（重传）：只重发 ACK，不重复切换
        if status_code == 200 && state.answered {
            let remote_tag = parser::extract_to_tag(response_text)
                .or_else(|| state.remote_tag.clone())
                .unwrap_or_default();
            let remote_contact = parser::extract_contact_uri(response_text)
                .or_else(|| state.remote_contact.clone())
                .unwrap_or_else(|| state.target_uri.clone());
            let ack = build_transfer_ack(&state, &self.domain, &remote_contact, &remote_tag);
            let _ = state.target_sink.send(ack.into_bytes()).await;
            return;
        }

        match status_code {
            100 => {}
            180 | 183 => {
                let should_notify = {
                    let mut pending = self.pending_transfers.write().unwrap();
                    match pending.get_mut(leg_call_id) {
                        Some(st) if !st.ringing_notified => {
                            st.ringing_notified = true;
                            true
                        }
                        _ => false,
                    }
                };
                if should_notify {
                    let line = if status_code == 180 {
                        "180 Ringing"
                    } else {
                        "183 Session Progress"
                    };
                    self.send_transfer_notify(leg_call_id, line).await;
                }
            }
            200 => {
                self.handle_transfer_answered(&state, response_text).await;
            }
            n if n >= 300 => {
                tracing::info!(
                    "盲转失败：目标 {} 返回 {} {} (Call-ID={})",
                    state.target_ext,
                    status_code,
                    reason_phrase(response_text),
                    state.leg_call_id
                );
                let line = format!("{} {}", status_code, reason_phrase(response_text));
                self.send_transfer_notify(leg_call_id, &line).await;
                // 非 2xx 最终响应需要由 UAC 发送 ACK
                let to_tag = parser::extract_to_tag(response_text).unwrap_or_default();
                let ack = build_in_dialog_request_with_branch(
                    Some(&state.invite_branch),
                    "ACK",
                    &state.target_uri,
                    &state.caller_uri,
                    &state.local_tag,
                    &format!("sip:{}@{}", state.target_ext, self.domain),
                    &to_tag,
                    &state.leg_call_id,
                    state.invite_cseq,
                    state.target_sink.transport(),
                    &self.domain,
                    &state.local_contact_uri,
                    &[],
                    None,
                    "",
                );
                let _ = state.target_sink.send(ack.into_bytes()).await;
                self.pending_transfers.write().unwrap().remove(leg_call_id);
            }
            _ => {}
        }
    }

    /// 目标分机应答 200 OK：ACK、切换被叫侧与媒体中继、NOTIFY 200 并挂断旧被叫 leg
    async fn handle_transfer_answered(&self, state: &TransferState, response_text: &str) {
        // 先原子标记为已应答：无论后续 tag/SRTP 校验是否通过，目标 200 OK 已使
        // INVITE 事务进入终态，cleanup_call 不能再发 CANCEL；也防止重复 200 重复切换。
        let proceed = {
            let mut pending = self.pending_transfers.write().unwrap();
            match pending.get_mut(&state.leg_call_id) {
                Some(st) if !st.answered => {
                    st.answered = true;
                    true
                }
                _ => false,
            }
        };
        if !proceed {
            return;
        }

        let remote_tag = match parser::extract_to_tag(response_text) {
            Some(t) => t,
            None => {
                tracing::warn!("盲转：目标 {} 的 200 OK 缺少 To tag", state.target_ext);
                self.fail_transfer_answered(state, response_text, "500 Internal Server Error")
                    .await;
                return;
            }
        };
        let remote_contact = parser::extract_contact_uri(response_text)
            .unwrap_or_else(|| state.target_uri.clone());
        let body = parser::extract_body(response_text).unwrap_or_default();
        let remote_crypto = match extract_srtp_crypto_from_sdp(&body) {
            Some((tag, crypto)) if callee_answer_crypto_is_offered(tag, crypto.suite()) => crypto,
            _ => {
                tracing::warn!(
                    "盲转：目标 {} 的 200 OK 缺少兼容的 SRTP crypto (Call-ID={})",
                    state.target_ext,
                    state.leg_call_id
                );
                self.fail_transfer_answered(state, response_text, "488 Not Acceptable Here")
                    .await;
                return;
            }
        };
        let remote_media_addr = extract_audio_media_addr_from_sdp(&body);

        // 记录目标应答信息，供后续 200 OK 重传时重发 ACK
        {
            let mut pending = self.pending_transfers.write().unwrap();
            if let Some(st) = pending.get_mut(&state.leg_call_id) {
                st.remote_tag = Some(remote_tag.clone());
                st.remote_contact = Some(remote_contact.clone());
                st.remote_crypto = Some(remote_crypto.clone());
                st.remote_media_addr = remote_media_addr;
            }
        }

        // 先 ACK 目标的 200 OK（新 leg 由 minghe 作为 UAC 直接应答；2xx ACK 使用新 branch）
        let ack = build_transfer_ack(state, &self.domain, &remote_contact, &remote_tag);
        if let Err(e) = state.target_sink.send(ack.into_bytes()).await {
            tracing::warn!("盲转：无法向目标 {} 发送 ACK: {}", state.target_ext, e);
        }

        // 切换 CallInfo 被叫侧到新 leg，记录原被叫信息用于挂断；
        // transferred_legs 与 completed_transfers 在同一把 active_calls 写锁内更新，
        // 避免与并发的 BYE/cleanup_call 产生状态空窗。
        let switched = {
            let mut calls = self.active_calls.write().unwrap();
            match calls.get_mut(&state.original_call_id) {
                Some(call) => {
                    let callee_leg_transferred = call.callee_leg_call_id.is_some();
                    let original_from_uri = original_dialog_uri(
                        &call.original_invite,
                        "From",
                        &call.caller_ext,
                        &self.domain,
                    );
                    let original_to_uri = original_dialog_uri(
                        &call.original_invite,
                        "To",
                        &call.callee_ext,
                        &self.domain,
                    );
                    // 旧被叫若本身是前一次盲转的新 leg，其对话标识与原始主叫 leg 不同：
                    // 必须使用当前被叫 leg 的 Call-ID / From tag / To tag / To URI，
                    // 否则旧被叫会以 481 拒绝 BYE，继续停留在通话中。
                    let old_to_uri = if callee_leg_transferred {
                        format!("sip:{}@{}", call.callee_ext, self.domain)
                    } else {
                        original_to_uri.clone()
                    };
                    let old_cseq = cseq_number(&call.original_invite).unwrap_or(1) + 1;
                    let old = OldCalleeLeg {
                        ext: call.callee_ext.clone(),
                        sink: call.callee_sink.clone(),
                        contact: call.callee_remote_contact.clone(),
                        from_uri: original_from_uri.clone(),
                        from_tag: call.callee_leg_from_tag().to_string(),
                        to_uri: old_to_uri,
                        to_tag: call.callee_leg_to_tag().unwrap_or_default().to_string(),
                        call_id: call.callee_leg_id().to_string(),
                        cseq: old_cseq,
                        caller_ext: call.caller_ext.clone(),
                        caller_tag: call.caller_tag.clone(),
                        caller_sink: call.caller_sink.clone(),
                        caller_contact: call.caller_remote_contact.clone(),
                        caller_from_uri: original_to_uri,
                        caller_to_uri: original_from_uri,
                        caller_from_tag: call.callee_tag.clone().unwrap_or_default(),
                    };
                    call.callee_ext = state.target_ext.clone();
                    call.callee_sink = Some(state.target_sink.clone());
                    call.callee_remote_contact = Some(remote_contact.clone());
                    call.callee_remote_crypto = Some(remote_crypto);
                    call.callee_media_addr = remote_media_addr;
                    call.callee_local_crypto = Some(state.local_crypto.clone());
                    call.callee_local_crypto_gcm = Some(state.local_crypto_gcm.clone());
                    call.callee_leg_call_id = Some(state.leg_call_id.clone());
                    call.callee_leg_local_tag = Some(state.local_tag.clone());
                    call.callee_leg_remote_tag = Some(remote_tag.clone());
                    call.state = CallState::Established;
                    call.relay_started = false;
                    self.transferred_legs
                        .write()
                        .unwrap()
                        .insert(state.leg_call_id.clone(), state.original_call_id.clone());
                    let mut completed = self.completed_transfers.write().unwrap();
                    completed.retain(|_, d| {
                        d.completed_at.elapsed() < std::time::Duration::from_secs(64)
                    });
                    completed.insert(
                        state.leg_call_id.clone(),
                        CompletedTransfer {
                            original_call_id: state.original_call_id.clone(),
                            state: state.clone(),
                            remote_tag: remote_tag.clone(),
                            remote_contact: remote_contact.clone(),
                            completed_at: std::time::Instant::now(),
                        },
                    );
                    Some(old)
                }
                None => None,
            }
        };
        let Some(old) = switched else {
            // 原呼叫已结束：挂断新 leg
            let bye = build_in_dialog_request(
                "BYE",
                &remote_contact,
                &state.caller_uri,
                &state.local_tag,
                &format!("sip:{}@{}", state.target_ext, self.domain),
                &remote_tag,
                &state.leg_call_id,
                state.invite_cseq + 1,
                state.target_sink.transport(),
                &self.domain,
                &state.local_contact_uri,
                &[],
                None,
                "",
            );
            let _ = state.target_sink.send(bye.into_bytes()).await;
            self.pending_transfers
                .write()
                .unwrap()
                .remove(&state.leg_call_id);
            return;
        };

        // 停止旧媒体中继并等待端口释放，再用新被叫侧参数重启（复用同一对端口）。
        // 主叫侧对话与密钥在整个呼叫中不变，沿用旧中继已学习到的主叫 NAT 地址，
        // 避免重启后主叫暂时不发声（VAD/静音）时被叫→主叫媒体被发往不可达的 SDP 私网地址。
        let learned_addrs = self
            .media_manager
            .stop_session_and_wait(&state.original_call_id)
            .await;
        let still_active = {
            let mut calls = self.active_calls.write().unwrap();
            match calls.get_mut(&state.original_call_id) {
                Some(call) => {
                    if let Some((Some(caller_addr), _)) = learned_addrs {
                        if call.caller_media_addr != Some(caller_addr) {
                            tracing::info!(
                                "盲转：沿用旧中继学习到的主叫媒体地址 {}（SDP 地址 {:?}）",
                                caller_addr,
                                call.caller_media_addr
                            );
                        }
                        call.caller_media_addr = Some(caller_addr);
                    }
                    call.relay_started = true;
                    true
                }
                None => false,
            }
        };
        if still_active {
            if let Err(e) = self.start_media_relay(&state.original_call_id).await {
                tracing::error!(
                    "盲转：重启媒体中继失败 (Call-ID={}): {}",
                    state.original_call_id,
                    e
                );
                self.send_transfer_notify(&state.leg_call_id, "500 Internal Server Error")
                    .await;
                self.abort_transferred_call(state, &old, &remote_contact, &remote_tag)
                    .await;
                self.pending_transfers
                    .write()
                    .unwrap()
                    .remove(&state.leg_call_id);
                self.cleanup_call(&state.original_call_id);
                return;
            }
        }

        // NOTIFY 200 OK 通知 REFER 发起方转接成功
        self.send_transfer_notify(&state.leg_call_id, "200 OK").await;
        self.pending_transfers
            .write()
            .unwrap()
            .remove(&state.leg_call_id);

        // 挂断原被叫 leg（转接发起方）
        if let Some(old_sink) = old.sink.clone() {
            let old_contact = old
                .contact
                .clone()
                .unwrap_or_else(|| registered_contact_uri(&old.ext, &self.domain, &self.registrar));
            self.send_dialog_bye(
                &old_sink,
                &old_contact,
                &old.from_uri,
                &old.from_tag,
                &old.to_uri,
                &old.to_tag,
                &old.call_id,
                old.cseq,
            )
            .await;
        }
    }

    /// 发送一条对话内 BYE（尽力而为）
    #[allow(clippy::too_many_arguments)]
    async fn send_dialog_bye(
        &self,
        sink: &ConnectionSink,
        request_uri: &str,
        from_uri: &str,
        from_tag: &str,
        to_uri: &str,
        to_tag: &str,
        call_id: &str,
        cseq: u32,
    ) {
        let bye = build_in_dialog_request(
            "BYE",
            request_uri,
            from_uri,
            from_tag,
            to_uri,
            to_tag,
            call_id,
            cseq,
            sink.transport(),
            &self.domain,
            "",
            &[],
            None,
            "",
        );
        let _ = sink.send(bye.into_bytes()).await;
    }

    /// 盲转后媒体中继重启失败：向主叫、旧被叫、新被叫都发送 BYE 后结束呼叫
    async fn abort_transferred_call(
        &self,
        state: &TransferState,
        old: &OldCalleeLeg,
        remote_contact: &str,
        remote_tag: &str,
    ) {
        // 1) 主叫（B2BUA 以原被叫身份）
        let caller_contact = old.caller_contact.clone().unwrap_or_else(|| {
            registered_contact_uri(&old.caller_ext, &self.domain, &self.registrar)
        });
        self.send_dialog_bye(
            &old.caller_sink,
            &caller_contact,
            &old.caller_from_uri,
            &old.caller_from_tag,
            &old.caller_to_uri,
            &old.caller_tag,
            &state.original_call_id,
            old.cseq,
        )
        .await;

        // 2) 旧被叫（B2BUA 以主叫身份）
        if let Some(old_sink) = old.sink.clone() {
            let old_contact = old.contact.clone().unwrap_or_else(|| {
                registered_contact_uri(&old.ext, &self.domain, &self.registrar)
            });
            self.send_dialog_bye(
                &old_sink,
                &old_contact,
                &old.from_uri,
                &old.from_tag,
                &old.to_uri,
                &old.to_tag,
                &old.call_id,
                old.cseq,
            )
            .await;
        }

        // 3) 新被叫 leg
        self.send_dialog_bye(
            &state.target_sink,
            remote_contact,
            &state.caller_uri,
            &state.local_tag,
            &format!("sip:{}@{}", state.target_ext, self.domain),
            remote_tag,
            &state.leg_call_id,
            state.invite_cseq + 1,
        )
        .await;
    }

    /// 初始呼叫媒体中继启动失败：向主叫与被叫发送 BYE 后清理
    async fn abort_established_call(&self, call_id: &str) {
        let snap = {
            let calls = self.active_calls.read().unwrap();
            calls.get(call_id).map(|call| {
                let from_uri = original_dialog_uri(
                    &call.original_invite,
                    "From",
                    &call.caller_ext,
                    &self.domain,
                );
                let to_uri = original_dialog_uri(
                    &call.original_invite,
                    "To",
                    &call.callee_ext,
                    &self.domain,
                );
                let caller_contact = call.caller_remote_contact.clone().unwrap_or_else(|| {
                    registered_contact_uri(&call.caller_ext, &self.domain, &self.registrar)
                });
                let callee_contact = call.callee_remote_contact.clone().unwrap_or_else(|| {
                    registered_contact_uri(&call.callee_ext, &self.domain, &self.registrar)
                });
                (
                    call.caller_sink.clone(),
                    caller_contact,
                    call.callee_sink.clone(),
                    callee_contact,
                    call.caller_tag.clone(),
                    call.callee_tag.clone().unwrap_or_default(),
                    from_uri,
                    to_uri,
                    cseq_number(&call.original_invite).unwrap_or(1) + 1,
                )
            })
        };
        if let Some((
            caller_sink,
            caller_contact,
            callee_sink,
            callee_contact,
            caller_tag,
            callee_tag,
            from_uri,
            to_uri,
            cseq,
        )) = snap
        {
            self.send_dialog_bye(
                &caller_sink,
                &caller_contact,
                &to_uri,
                &callee_tag,
                &from_uri,
                &caller_tag,
                call_id,
                cseq,
            )
            .await;
            if let Some(sink) = callee_sink {
                self.send_dialog_bye(
                    &sink,
                    &callee_contact,
                    &from_uri,
                    &caller_tag,
                    &to_uri,
                    &callee_tag,
                    call_id,
                    cseq,
                )
                .await;
            }
        }
        self.cleanup_call(call_id);
    }

    /// 目标分机 200 OK 不可用（缺少 tag/SRTP 不兼容）时 ACK+BYE 新 leg 并通知 REFER 发起方失败
    async fn fail_transfer_answered(
        &self,
        state: &TransferState,
        response_text: &str,
        status_line: &str,
    ) {
        let remote_tag = parser::extract_to_tag(response_text).unwrap_or_default();
        let remote_contact = parser::extract_contact_uri(response_text)
            .unwrap_or_else(|| state.target_uri.clone());
        let ack = build_in_dialog_request(
            "ACK",
            &remote_contact,
            &state.caller_uri,
            &state.local_tag,
            &format!("sip:{}@{}", state.target_ext, self.domain),
            &remote_tag,
            &state.leg_call_id,
            state.invite_cseq,
            state.target_sink.transport(),
            &self.domain,
            &state.local_contact_uri,
            &[],
            None,
            "",
        );
        let _ = state.target_sink.send(ack.into_bytes()).await;
        let bye = build_in_dialog_request(
            "BYE",
            &remote_contact,
            &state.caller_uri,
            &state.local_tag,
            &format!("sip:{}@{}", state.target_ext, self.domain),
            &remote_tag,
            &state.leg_call_id,
            state.invite_cseq + 1,
            state.target_sink.transport(),
            &self.domain,
            &state.local_contact_uri,
            &[],
            None,
            "",
        );
        let _ = state.target_sink.send(bye.into_bytes()).await;
        self.send_transfer_notify(&state.leg_call_id, status_line).await;
        self.pending_transfers
            .write()
            .unwrap()
            .remove(&state.leg_call_id);
    }

    /// 启动媒体中继，并等待 UDP 端口绑定结果
    async fn start_media_relay(&self, call_id: &str) -> Result<(), String> {
        let params = {
            let calls = self.active_calls.read().unwrap();
            let Some(call) = calls.get(call_id) else {
                return Err(format!("呼叫不存在: {}", call_id));
            };
            // 根据被叫 answer 中选定的套件，选择对应的本地加密套件（被叫选 GCM 时使用 GCM 实例）
            let callee_encrypt_crypto = match call.callee_remote_crypto.as_ref().map(|c| c.suite())
            {
                Some(SrtpSuite::AeadAes128Gcm) => call
                    .callee_local_crypto_gcm
                    .clone()
                    .or_else(|| call.callee_local_crypto.clone()),
                _ => call.callee_local_crypto.clone(),
            };
            tracing::info!(
                "启动 SRTP B2BUA 媒体中继: Call-ID={}, 主叫端口={}, 被叫端口={}, 主叫初始远端={:?}, 被叫初始远端={:?}, 被叫加密套件={:?}, 被叫解密套件={:?}",
                call_id,
                call.caller_relay_port,
                call.callee_relay_port,
                call.caller_media_addr,
                call.callee_media_addr,
                callee_encrypt_crypto.as_ref().map(|c| c.suite_name()),
                call.callee_remote_crypto.as_ref().map(|c| c.suite_name())
            );
            RelayStartParams {
                call_id: call_id.to_string(),
                caller_port: call.caller_relay_port,
                callee_port: call.callee_relay_port,
                media_addr: self.media_addr.clone(),
                caller_decrypt_crypto: call.caller_remote_crypto.clone(),
                callee_encrypt_crypto,
                callee_decrypt_crypto: call.callee_remote_crypto.clone(),
                caller_encrypt_crypto: call.caller_local_crypto.clone(),
                caller_media_addr: call.caller_media_addr,
                callee_media_addr: call.callee_media_addr,
            }
        };

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        self.media_manager.register_shutdown(call_id, shutdown_tx);
        let (done_tx, done_rx) =
            tokio::sync::oneshot::channel::<crate::media::relay::LearnedAddrs>();
        self.media_manager.register_completion(call_id, done_rx);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();

        tokio::spawn(async move {
            let learned = match crate::media::relay::run_relay(
                &params.call_id,
                &params.media_addr,
                params.caller_port,
                params.callee_port,
                params.caller_decrypt_crypto,
                params.callee_encrypt_crypto,
                params.callee_decrypt_crypto,
                params.caller_encrypt_crypto,
                params.caller_media_addr,
                params.callee_media_addr,
                shutdown_rx,
                Some(ready_tx),
            )
            .await
            {
                Ok(addrs) => addrs,
                Err(e) => {
                    tracing::error!("媒体中继错误 ({}): {}", params.call_id, e);
                    (None, None)
                }
            };
            // 通知等待方：中继任务已退出、UDP 端口已释放
            let _ = done_tx.send(learned);
        });

        match tokio::time::timeout(std::time::Duration::from_secs(3), ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err("媒体中继任务在绑定端口前退出".to_string()),
            Err(_) => Err("媒体中继启动超时（等待 UDP 端口绑定）".to_string()),
        }
    }

    /// 清理呼叫资源
    fn cleanup_call(&self, call_id: &str) {
        let mut calls = self.active_calls.write().unwrap();
        if calls.remove(call_id).is_some() {
            tracing::info!("清理呼叫: {}", call_id);
            // 清理该呼叫的转接映射与尚未完成的新被叫 leg
            let mut pending_to_cancel = Vec::new();
            {
                let mut pending = self.pending_transfers.write().unwrap();
                let keys: Vec<String> = pending
                    .iter()
                    .filter(|(_, st)| st.original_call_id == call_id)
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in keys {
                    if let Some(st) = pending.remove(&key) {
                        // 已收到 200 OK 的 leg 不能再发 CANCEL（INVITE 事务已终态）
                        if !st.answered {
                            pending_to_cancel.push(st);
                        }
                    }
                }
            }
            {
                let mut legs = self.transferred_legs.write().unwrap();
                legs.retain(|_, orig| orig != call_id);
            }
            self.completed_transfers
                .write()
                .unwrap()
                .retain(|_, done| done.original_call_id != call_id);
            for st in pending_to_cancel {
                // 尽力取消正在振铃的新 leg，避免目标分机继续响铃
                let cancel = build_in_dialog_request_with_branch(
                    Some(&st.invite_branch),
                    "CANCEL",
                    &st.target_uri,
                    &st.caller_uri,
                    &st.local_tag,
                    &format!("sip:{}@{}", st.target_ext, self.domain),
                    "",
                    &st.leg_call_id,
                    st.invite_cseq,
                    st.target_sink.transport(),
                    &self.domain,
                    &st.local_contact_uri,
                    &[],
                    None,
                    "",
                );
                tokio::spawn(async move {
                    let _ = st.target_sink.send(cancel.into_bytes()).await;
                });
            }
            // 释放媒体中继端口
            self.media_manager.remove_session(call_id);
        }
    }
}

/// 重建带有新 SDP 的 SIP 请求
fn rebuild_request_with_sdp(request: &str, new_sdp: &str, _domain: &str) -> Vec<u8> {
    let header_end = request.find("\r\n\r\n").unwrap_or(request.len());
    let headers = &request[..header_end];
    let sdp_bytes = new_sdp.as_bytes();

    // 更新 Content-Length 并重建消息
    let mut new_headers = Vec::new();
    for line in headers.lines() {
        let lower = line.to_lowercase();
        if lower.starts_with("content-length:") || lower.starts_with("l:") {
            new_headers.push(format!("Content-Length: {}", sdp_bytes.len()));
        } else if lower.starts_with("content-type:") {
            // 保留原有的 Content-Type
            new_headers.push(line.to_string());
        } else {
            new_headers.push(line.to_string());
        }
    }

    // 确保有 Content-Type
    let has_content_type = new_headers
        .iter()
        .any(|h| h.to_lowercase().starts_with("content-type:"));
    if !has_content_type {
        new_headers.push("Content-Type: application/sdp".to_string());
    }

    // 确保有 Content-Length
    let has_content_length = new_headers
        .iter()
        .any(|h| h.to_lowercase().starts_with("content-length:"));
    if !has_content_length {
        new_headers.push(format!("Content-Length: {}", sdp_bytes.len()));
    }

    let mut result = new_headers.join("\r\n");
    result.push_str("\r\n\r\n");
    result.push_str(new_sdp);

    result.into_bytes()
}

fn build_outbound_request_bytes(
    request: &[u8],
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    transport: Transport,
) -> Vec<u8> {
    match std::str::from_utf8(request) {
        Ok(text) => {
            build_outbound_request(text, target_uri, domain, contact_uri, transport).into_bytes()
        }
        Err(_) => request.to_vec(),
    }
}

fn build_outbound_request_bytes_with_trunk_headers(
    request: &[u8],
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    transport: Transport,
    extra_headers: &[(&str, String)],
) -> Vec<u8> {
    match std::str::from_utf8(request) {
        Ok(text) => build_outbound_request_with_trunk_headers(
            text,
            target_uri,
            domain,
            contact_uri,
            transport,
            extra_headers,
        )
        .into_bytes(),
        Err(_) => request.to_vec(),
    }
}

pub(crate) fn build_outbound_request(
    request: &str,
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    transport: Transport,
) -> String {
    build_outbound_request_with_from(request, target_uri, domain, contact_uri, "", transport)
}

/// 带主叫身份重写的出站请求重建
///
/// 与 [`build_outbound_request`] 行为一致，额外在 `authenticated_from` 非空时把 From 头
/// 重写为认证后的主叫 URI（保留原 tag 参数），防止伪造 From 冒名；为空时保留原 From 头，
/// 以兼容 INVITE/ACK/BYE 等未启用主叫重写的路径。
/// `transport` 指出站传输类型，决定生成的 Via 头协议标识（如 `SIP/2.0/UDP`）。
pub(crate) fn build_outbound_request_with_from(
    request: &str,
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    authenticated_from: &str,
    transport: Transport,
) -> String {
    build_outbound_request_inner(
        request,
        target_uri,
        domain,
        contact_uri,
        authenticated_from,
        transport,
        None,
    )
}

/// 中继路径的初始 INVITE 重建：剥离客户端自带的 X-VSA-Dial / X-VSA-SIMSLOT
/// 后追加服务端生成的头。
///
/// 仅用于中继路径；分机路径继续使用 [`build_outbound_request`] /
/// [`build_outbound_request_with_from`]，保持 X-VSA-* 头原样透传
/// （Android 网关蜂窝来电转 SIP 时会带 X-VSA-SIMSLOT 告知分机来电卡槽）。
pub(crate) fn build_outbound_request_with_trunk_headers(
    request: &str,
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    transport: Transport,
    extra_headers: &[(&str, String)],
) -> String {
    build_outbound_request_inner(
        request,
        target_uri,
        domain,
        contact_uri,
        "",
        transport,
        Some(extra_headers),
    )
}

/// MESSAGE 中继路径：既把 From 重写为认证主叫，又剥离客户端自带的
/// X-VSA-Dial / X-VSA-SIMSLOT 并追加服务端生成的中继头（被叫号码 + 可选 SIM 槽）。
pub(crate) fn build_outbound_request_with_from_and_trunk_headers(
    request: &str,
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    authenticated_from: &str,
    transport: Transport,
    extra_headers: &[(&str, String)],
) -> String {
    build_outbound_request_inner(
        request,
        target_uri,
        domain,
        contact_uri,
        authenticated_from,
        transport,
        Some(extra_headers),
    )
}

fn build_outbound_request_inner(
    request: &str,
    target_uri: &str,
    domain: &str,
    contact_uri: &str,
    authenticated_from: &str,
    transport: Transport,
    trunk_headers: Option<&[(&str, String)]>,
) -> String {
    let mut lines = request.lines();
    let Some(first_line) = lines.next() else {
        return request.to_string();
    };

    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() != 3 || parts[0].starts_with("SIP/2.0") {
        return request.to_string();
    }

    let mut rewritten = Vec::new();
    let mut saw_contact = false;
    rewritten.push(format!("{} {} {}", parts[0], target_uri, parts[2]));
    rewritten.push(format!(
        "Via: SIP/2.0/{} {};branch={}",
        transport.via_token(),
        domain,
        parser::generate_branch()
    ));

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }

        let lower = trimmed.to_lowercase();
        if trunk_headers.is_some()
            && (lower.starts_with("x-vsa-dial:") || lower.starts_with("x-vsa-simslot:"))
        {
            continue;
        }
        if lower.starts_with("via:") || lower.starts_with("v:") {
            continue;
        }
        if lower.starts_with("route:") {
            continue;
        }
        if lower.starts_with("record-route:") {
            continue;
        }
        if lower.starts_with("contact:") || lower.starts_with("m:") {
            if !contact_uri.is_empty() {
                rewritten.push(format!("Contact: <{}>", contact_uri));
                saw_contact = true;
            }
            continue;
        }
        if lower.starts_with("from:") || lower.starts_with("f:") {
            if !authenticated_from.is_empty() {
                // 重写为认证主叫，保留原 From 头的 tag 参数
                let tag = trimmed.split(';').skip(1).find_map(|p| {
                    let p = p.trim();
                    p.starts_with("tag=").then(|| p.to_string())
                });
                match tag {
                    Some(t) => rewritten.push(format!("From: <{}>;{}", authenticated_from, t)),
                    None => rewritten.push(format!("From: <{}>", authenticated_from)),
                }
            } else {
                rewritten.push(line.to_string());
            }
            continue;
        }

        if let Some(line) = strip_unsupported_negotiation_header(trimmed) {
            rewritten.push(line);
        }
    }

    if !contact_uri.is_empty() && !saw_contact {
        rewritten.push(format!("Contact: <{}>", contact_uri));
    }

    if let Some(headers) = trunk_headers {
        for (name, value) in headers {
            rewritten.push(format!("{}: {}", name, value));
        }
    }

    let body = parser::extract_body(request).unwrap_or_default();
    let mut result = rewritten.join("\r\n");
    result.push_str("\r\n\r\n");
    result.push_str(&body);
    result
}

/// 构造一条对话内 SIP 请求（新 Via branch、完整对话标识）
///
/// 用于盲转场景：minghe 作为 UAC 向新被叫 leg 发起 INVITE/ACK/BYE/CANCEL，
/// 以及向 REFER 发起方发送 NOTIFY。空 `to_tag` 时不写 tag 参数（初始 INVITE/CANCEL）。
#[allow(clippy::too_many_arguments)]
fn build_in_dialog_request(
    method: &str,
    request_uri: &str,
    from_uri: &str,
    from_tag: &str,
    to_uri: &str,
    to_tag: &str,
    call_id: &str,
    cseq: u32,
    transport: Transport,
    domain: &str,
    contact_uri: &str,
    extra_headers: &[(&str, String)],
    body: Option<&str>,
    content_type: &str,
) -> String {
    build_in_dialog_request_with_branch(
        None,
        method,
        request_uri,
        from_uri,
        from_tag,
        to_uri,
        to_tag,
        call_id,
        cseq,
        transport,
        domain,
        contact_uri,
        extra_headers,
        body,
        content_type,
    )
}

/// 与 [`build_in_dialog_request`] 相同，但可指定 Via branch。
///
/// RFC 3261 要求 CANCEL 与非 2xx 最终响应的 ACK 复用 INVITE 的 top Via branch，
/// 2xx ACK 以及 BYE/NOTIFY 等新事务则传 `None` 生成新 branch。
#[allow(clippy::too_many_arguments)]
fn build_in_dialog_request_with_branch(
    branch: Option<&str>,
    method: &str,
    request_uri: &str,
    from_uri: &str,
    from_tag: &str,
    to_uri: &str,
    to_tag: &str,
    call_id: &str,
    cseq: u32,
    transport: Transport,
    domain: &str,
    contact_uri: &str,
    extra_headers: &[(&str, String)],
    body: Option<&str>,
    content_type: &str,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("{} {} SIP/2.0\r\n", method, request_uri));
    let branch = branch
        .map(|b| b.to_string())
        .unwrap_or_else(parser::generate_branch);
    out.push_str(&format!(
        "Via: SIP/2.0/{} {};branch={}\r\n",
        transport.via_token(),
        domain,
        branch
    ));
    out.push_str("Max-Forwards: 70\r\n");
    out.push_str(&format!("From: <{}>;tag={}\r\n", from_uri, from_tag));
    if to_tag.is_empty() {
        out.push_str(&format!("To: <{}>\r\n", to_uri));
    } else {
        out.push_str(&format!("To: <{}>;tag={}\r\n", to_uri, to_tag));
    }
    out.push_str(&format!("Call-ID: {}\r\n", call_id));
    out.push_str(&format!("CSeq: {} {}\r\n", cseq, method));
    if !contact_uri.is_empty() {
        out.push_str(&format!("Contact: <{}>\r\n", contact_uri));
    }
    for (name, value) in extra_headers {
        out.push_str(&format!("{}: {}\r\n", name, value));
    }
    let body_str = body.unwrap_or("");
    if !body_str.is_empty() {
        let ctype = if content_type.is_empty() {
            "application/sdp"
        } else {
            content_type
        };
        out.push_str(&format!("Content-Type: {}\r\n", ctype));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body_str.len()));
    out.push_str(body_str);
    out
}

/// 构造盲转新被叫 leg 的 2xx ACK（新事务，使用新的 Via branch）
fn build_transfer_ack(
    state: &TransferState,
    domain: &str,
    remote_contact: &str,
    remote_tag: &str,
) -> String {
    build_in_dialog_request(
        "ACK",
        remote_contact,
        &state.caller_uri,
        &state.local_tag,
        &format!("sip:{}@{}", state.target_ext, domain),
        remote_tag,
        &state.leg_call_id,
        state.invite_cseq,
        state.target_sink.transport(),
        domain,
        &state.local_contact_uri,
        &[],
        None,
        "",
    )
}

/// 从原始 INVITE 的指定头部提取对话 URI，缺失时回退到 sip:<ext>@<domain>
fn original_dialog_uri(original_invite: &str, header: &str, ext: &str, domain: &str) -> String {
    parser::extract_uri_from_header(original_invite, header)
        .unwrap_or_else(|| format!("sip:{}@{}", ext, domain))
}

/// 提取 CSeq 序号（第一个 token），用于构造同一对话内后续请求
fn cseq_number(msg: &str) -> Option<u32> {
    parser::extract_header_value(msg, "CSeq")
        .and_then(|v| v.split_whitespace().next().and_then(|n| n.parse::<u32>().ok()))
}

fn build_forwarded_invite_response(
    original_invite: &str,
    callee_response: &str,
    status_code: u16,
    reason: &str,
    contact_uri: &str,
    body: &str,
) -> Vec<u8> {
    let mut response = format!("SIP/2.0 {} {}\r\n", status_code, reason);

    for via in header_lines(original_invite, "Via", Some("v")) {
        response.push_str(&via);
        response.push_str("\r\n");
    }

    if let Some(from) = first_header_line(original_invite, "From", Some("f")) {
        response.push_str(&from);
        response.push_str("\r\n");
    }

    let to = first_header_line(callee_response, "To", Some("t"))
        .or_else(|| first_header_line(original_invite, "To", Some("t")))
        .unwrap_or_else(|| format!("To: <{}>", contact_uri));
    response.push_str(&to);
    response.push_str("\r\n");

    if let Some(call_id) = first_header_line(original_invite, "Call-ID", Some("i")) {
        response.push_str(&call_id);
        response.push_str("\r\n");
    }

    if let Some(cseq) = first_header_line(original_invite, "CSeq", None) {
        response.push_str(&cseq);
        response.push_str("\r\n");
    }

    if status_code >= 200 && status_code < 300 {
        response.push_str(&format!("Contact: <{}>\r\n", contact_uri));
    }

    let body_bytes = body.as_bytes();
    if !body.is_empty() {
        response.push_str("Content-Type: application/sdp\r\n");
    }
    response.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
    if !body.is_empty() {
        response.push_str(body);
    }

    response.into_bytes()
}

fn strip_unsupported_negotiation_header(line: &str) -> Option<String> {
    let Some((name, value)) = line.split_once(':') else {
        return Some(line.to_string());
    };
    let name = name.trim();
    let name_lower = name.to_ascii_lowercase();

    match name_lower.as_str() {
        "session-expires" | "x" | "min-se" => None,
        "supported" | "k" | "require" | "proxy-require" => {
            let option_tags: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|tag| {
                    !tag.is_empty()
                        && !tag.eq_ignore_ascii_case("timer")
                        && !tag.eq_ignore_ascii_case("100rel")
                })
                .collect();

            if option_tags.is_empty() {
                None
            } else {
                Some(format!("{}: {}", name, option_tags.join(", ")))
            }
        }
        _ => Some(line.to_string()),
    }
}

fn header_lines(msg: &str, name: &str, compact: Option<&str>) -> Vec<String> {
    let name_prefix = format!("{}:", name.to_lowercase());
    let compact_prefix = compact.map(|c| format!("{}:", c.to_lowercase()));

    msg.lines()
        .map(str::trim)
        .take_while(|line| !line.is_empty())
        .filter(|line| {
            let lower = line.to_lowercase();
            lower.starts_with(&name_prefix)
                || compact_prefix
                    .as_ref()
                    .map(|prefix| lower.starts_with(prefix))
                    .unwrap_or(false)
        })
        .map(ToString::to_string)
        .collect()
}

fn first_header_line(msg: &str, name: &str, compact: Option<&str>) -> Option<String> {
    header_lines(msg, name, compact).into_iter().next()
}

fn reason_phrase(response: &str) -> &str {
    response
        .lines()
        .next()
        .and_then(|line| line.splitn(3, ' ').nth(2))
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .unwrap_or("Unknown")
}

pub(crate) fn server_contact_uri(extension: &str, domain: &str, transport: Transport) -> String {
    format!(
        "sip:{}@{};transport={}",
        extension,
        domain,
        transport.uri_param()
    )
}

pub(crate) fn registered_contact_uri(
    extension: &str,
    domain: &str,
    registrar: &RegistrarService,
) -> String {
    registrar
        .lookup(extension)
        .map(|reg| reg.contact)
        .unwrap_or_else(|| server_contact_uri(extension, domain, Transport::Tls))
}

pub(crate) fn extract_called_extension(request: &str) -> Option<String> {
    parser::extract_request_uri(request)
        .and_then(|uri| parser::extract_extension(&uri))
        .or_else(|| {
            parser::extract_uri_from_header(request, "To")
                .and_then(|uri| parser::extract_extension(&uri))
        })
}

/// 确保 answer 的 crypto 行不是 SDP 最后一行
///
/// 部分客户端严格的 SDP 解析器对"crypto 作为最后一行"的 SDP 解析会在
/// crypto 行处提前终止（crypto 丢失 → 主叫侧判定 answer 不兼容而挂断）。
///
/// 这里在缺少 ptime 声明时在末尾补一行 `a=ptime:20`，使 crypto 不再位于最后一行。
/// 之所以不用 `a=rtcp` 补行：媒体中继只监听 RTP 端口、未监听 RTCP 端口，
/// 声明 `a=rtcp` 会向对端承诺一个并不存在的端口；而 `a=ptime` 只是媒体打包
/// 时长建议（20ms 为常见默认），无端口等副作用，且主流客户端的 answer 中通常
/// 不包含该行，不会造成重复。
fn ensure_answer_crypto_not_last_line(sdp: &str) -> String {
    // 检查最后一行是否为 crypto 行
    let trimmed = sdp.trim_end_matches('\n').trim_end_matches('\r');
    let last_line = trimmed.rsplit('\n').next().unwrap_or("");
    let last_is_crypto = last_line
        .trim()
        .to_ascii_lowercase()
        .starts_with("a=crypto:");
    if !last_is_crypto {
        return sdp.to_string();
    }
    // crypto 是最后一行：追加 a=ptime:20。
    // 即使已有 a=ptime 行也追加——解析器取最后值，20ms 是常见默认，不会改变语义。
    format!("{}\r\na=ptime:20\r\n", trimmed)
}

/// 提取 SDP 中与编码协商相关的摘要（m=audio 行 + rtpmap/fmtp），
/// 不包含 a=crypto / inline 密钥，可安全写入日志。
fn sdp_codec_summary(sdp: &str) -> String {
    let mut out = Vec::new();
    let mut in_audio = false;
    for line in sdp.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("m=") {
            in_audio = trimmed.starts_with("m=audio");
        }
        if in_audio
            && (trimmed.starts_with("m=audio")
                || trimmed.starts_with("a=rtpmap:")
                || trimmed.starts_with("a=fmtp:"))
        {
            out.push(trimmed.to_string());
        }
    }
    out.join("\n")
}

/// 补全 SDP 中缺失的 `a=rtpmap` 映射
///
/// 部分终端在 answer 中回声了 offer 的动态 payload type（如 DTMF 101 或
/// 自定义 codec 102）但未提供对应的 `a=rtpmap` 行。这里从原始 offer 的
/// 音频段恢复真实映射，并插入 answer 的音频段内；不伪造 unknown/8000，
/// 避免破坏编码/DTMF 协商或在多 m= 段 SDP 中插入到错误的媒体段。
fn fill_missing_rtpmap(sdp: &str, offer_sdp: &str) -> String {
    use std::collections::{HashMap, HashSet};

    // 从 offer 音频段收集 pt -> rtpmap 行
    let mut offer_map: HashMap<u16, String> = HashMap::new();
    {
        let mut in_audio = false;
        for line in offer_sdp.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("m=") {
                in_audio = trimmed.starts_with("m=audio");
                continue;
            }
            if !in_audio {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("a=rtpmap:") {
                if let Some(pt) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    offer_map
                        .entry(pt)
                        .or_insert_with(|| trimmed.to_string());
                }
            }
        }
    }
    if offer_map.is_empty() {
        return sdp.to_string();
    }

    let lines: Vec<&str> = sdp.lines().collect();
    let mut audio_start: Option<usize> = None;
    let mut audio_end = lines.len();
    let mut audio_pts: Vec<u16> = Vec::new();
    let mut existing: HashSet<u16> = HashSet::new();
    {
        let mut in_audio = false;
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("m=") {
                if in_audio {
                    audio_end = i;
                }
                in_audio = trimmed.starts_with("m=audio");
                if in_audio {
                    audio_start = Some(i);
                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                    if parts.len() >= 4 {
                        for pt_str in &parts[3..] {
                            if let Ok(num) = pt_str.parse::<u16>() {
                                audio_pts.push(num);
                            }
                        }
                    }
                }
                continue;
            }
            if !in_audio {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("a=rtpmap:") {
                if let Some(pt) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    existing.insert(pt);
                }
            }
        }
    }
    if audio_start.is_none() {
        return sdp.to_string();
    }

    let missing: Vec<u16> = audio_pts
        .into_iter()
        .filter(|pt| *pt > 95 && !existing.contains(pt) && offer_map.contains_key(pt))
        .collect();
    if missing.is_empty() {
        return sdp.to_string();
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + missing.len());
    for (i, line) in lines.iter().enumerate() {
        if i == audio_end {
            for pt in &missing {
                if let Some(mapping) = offer_map.get(pt) {
                    out.push(mapping.clone());
                }
            }
        }
        out.push((*line).to_string());
    }
    if audio_end == lines.len() {
        for pt in &missing {
            if let Some(mapping) = offer_map.get(pt) {
                out.push(mapping.clone());
            }
        }
    }
    let mut result = out.join("\r\n");
    result.push_str("\r\n");
    result
}

/// 从 SDP 中提取首个受支持的 SRTP crypto（tag, 密钥）
///
/// 返回 crypto 的 tag 与被选中的套件实例。tag 用于回 answer 时保持与 offer 一致（RFC 4568）。
///
/// 选择策略：优先 AES_CM_128_HMAC_SHA1_80（RFC 3711 的 30 字节密钥，所有 SRTP 客户端
/// 兼容性最好），AEAD_AES_128_GCM 作为备选——部分严格客户端作为 offerer 收到
/// GCM answer 时存在 SRTP 初始化兼容问题，而 AES_CM 路径稳定。
fn extract_srtp_crypto_from_sdp(sdp: &str) -> Option<(u32, SrtpCryptoSuite)> {
    let mut gcm_fallback: Option<(u32, SrtpCryptoSuite)> = None;

    for line in sdp.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("a=crypto") || lower.starts_with("crypto:") {
            match parse_crypto_attribute(trimmed) {
                Ok((tag, suite, key)) => match SrtpSuite::from_sdp_name(&suite) {
                    Some(srtp_suite) => {
                        match SrtpCryptoSuite::from_sdes_with_suite(srtp_suite, &key) {
                            Ok(crypto) => {
                                if srtp_suite == SrtpSuite::AesCm128HmacSha180 {
                                    return Some((tag, crypto));
                                }
                                if gcm_fallback.is_none() {
                                    gcm_fallback = Some((tag, crypto));
                                }
                            }
                            Err(e) => {
                                tracing::warn!("无法解析 SDP crypto 密钥 '{}': {}", trimmed, e);
                            }
                        }
                    }
                    None => {
                        // 常见：手机 offer 同时携带 AES_256/AES_192 等本服务不支持的
                        // 套件。只要 offer 中还有受支持的套件就会继续协商，此处降为
                        // debug 避免日志看起来像呼叫被拒绝。
                        tracing::debug!(
                            "忽略不支持的 SRTP crypto suite '{}'（当前支持 AES_CM_128_HMAC_SHA1_80 与 AEAD_AES_128_GCM）",
                            suite
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!("无法解析 SDP crypto 行 '{}': {}", trimmed, e);
                }
            }
        }
    }
    gcm_fallback
}

/// 被叫 answer 中的 (tag, suite) 必须与主叫 offer 提供的组合一致才允许建立呼叫。
///
/// 主叫 offer 侧固定提供 tag 1 = AES_CM_128_HMAC_SHA1_80、tag 2 = AEAD_AES_128_GCM；
/// 被叫若返回其它组合（tag/suite 错配，通常由畸形或伪造的 answer 导致），
/// 直接终止呼叫而非按错误密钥建立媒体。
fn callee_answer_crypto_is_offered(tag: u32, suite: SrtpSuite) -> bool {
    matches!(
        (tag, suite),
        (1, SrtpSuite::AesCm128HmacSha180) | (2, SrtpSuite::AeadAes128Gcm)
    )
}

fn extract_audio_media_addr_from_sdp(sdp: &str) -> Option<SocketAddr> {
    let mut session_addr = None::<String>;
    let mut audio_addr = None::<String>;
    let mut audio_port = None::<u16>;
    let mut in_audio = false;

    for line in sdp.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("c=") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("IN") {
                if in_audio {
                    audio_addr = Some(parts[2].to_string());
                } else {
                    session_addr = Some(parts[2].to_string());
                }
            }
        } else if trimmed.starts_with("m=") {
            in_audio = trimmed.starts_with("m=audio");
            if in_audio {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                audio_port = parts
                    .get(1)
                    .and_then(|port| port.parse::<u16>().ok())
                    .filter(|port| *port != 0);
            }
        }
    }

    let host = audio_addr.or(session_addr)?;
    let host = host.split('/').next().unwrap_or(&host);
    let port = audio_port?;
    let ip = host.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_invite_response_preserves_callee_to_tag_and_adds_server_contact() {
        let original_invite = concat!(
            "INVITE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );
        let callee_response = concat!(
            "SIP/2.0 200 OK\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>;tag=callee-tag\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let response = build_forwarded_invite_response(
            original_invite,
            callee_response,
            200,
            "OK",
            "sip:1002@example.com;transport=tls",
            "v=0\r\n",
        );
        let response_text = String::from_utf8(response).unwrap();

        assert!(response_text.contains("To: <sips:1002@example.com>;tag=callee-tag\r\n"));
        assert!(response_text.contains("Contact: <sip:1002@example.com;transport=tls>\r\n"));
        assert!(!response_text.contains("caller-tag;tag="));
    }

    #[test]
    fn outbound_invite_uses_server_via_and_contact() {
        let invite = concat!(
            "INVITE sip:1002@stale-contact.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "Route: <sip:old-proxy.invalid;lr>\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Contact: <sips:1001@caller-device.invalid;transport=tls>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            invite,
            "sip:1002@callee-device.invalid;transport=tls",
            "example.com",
            "sip:1001@example.com;transport=tls",
            Transport::Tls,
        );

        assert!(rewritten
            .starts_with("INVITE sip:1002@callee-device.invalid;transport=tls SIP/2.0\r\n"));
        assert!(rewritten.contains("Via: SIP/2.0/TLS example.com;branch=z9hG4bK"));
        assert!(rewritten.contains("Contact: <sip:1001@example.com;transport=tls>\r\n"));
        assert!(!rewritten.contains("caller-device.invalid"));
        assert!(!rewritten.contains("old-proxy.invalid"));
    }

    #[test]
    fn outbound_invite_strips_session_timer_negotiation() {
        let invite = concat!(
            "INVITE sip:1002@stale-contact.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Contact: <sips:1001@caller-device.invalid;transport=tls>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Supported: outbound, timer, replaces\r\n",
            "Require: timer\r\n",
            "Session-Expires: 1800;refresher=uac\r\n",
            "Min-SE: 90\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            invite,
            "sip:1002@callee-device.invalid;transport=tls",
            "example.com",
            "sip:1001@example.com;transport=tls",
            Transport::Tls,
        );

        assert!(rewritten.contains("Supported: outbound, replaces\r\n"));
        assert!(!rewritten.contains("Require:"));
        assert!(!rewritten.contains("Session-Expires:"));
        assert!(!rewritten.contains("Min-SE:"));
        assert!(!rewritten.to_ascii_lowercase().contains("timer"));
    }

    #[test]
    fn outbound_invite_strips_unsupported_reliable_provisional_negotiation() {
        let invite = concat!(
            "INVITE sip:1002@stale-contact.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Contact: <sips:1001@caller-device.invalid;transport=tls>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Supported: replaces, 100rel, outbound\r\n",
            "Require: 100rel\r\n",
            "Proxy-Require: 100rel\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            invite,
            "sip:1002@callee-device.invalid;transport=tls",
            "example.com",
            "sip:1001@example.com;transport=tls",
            Transport::Tls,
        );

        assert!(rewritten.contains("Supported: replaces, outbound\r\n"));
        assert!(!rewritten.contains("100rel"));
        assert!(!rewritten.contains("Require:"));
        assert!(!rewritten.contains("Proxy-Require:"));
    }

    #[test]
    fn outbound_invite_strips_compact_100rel_option_tag() {
        let invite = concat!(
            "INVITE sip:1002@stale-contact.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "k: 100rel, replaces\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            invite,
            "sip:1002@callee-device.invalid;transport=tls",
            "example.com",
            "sip:1001@example.com;transport=tls",
            Transport::Tls,
        );

        assert!(rewritten.contains("k: replaces\r\n"));
        assert!(!rewritten.contains("100rel"));
    }

    #[test]
    fn called_extension_falls_back_to_to_header() {
        let invite = concat!(
            "INVITE sips:pbx.example.com;transport=tls SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        assert_eq!(extract_called_extension(invite), Some("1002".to_string()));
    }

    #[test]
    fn initial_outbound_invite_targets_registered_contact() {
        let invite = concat!(
            "INVITE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Contact: <sips:1001@caller-device.invalid;transport=tls>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            invite,
            "sip:1002@callee-device.invalid;transport=tls",
            "example.com",
            "sip:1001@example.com;transport=tls",
            Transport::Tls,
        );

        assert!(rewritten
            .starts_with("INVITE sip:1002@callee-device.invalid;transport=tls SIP/2.0\r\n"));
        assert!(rewritten.contains("To: <sips:1002@example.com>\r\n"));
    }

    #[test]
    fn forwarded_error_response_preserves_reason_phrase() {
        let original_invite = concat!(
            "INVITE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );
        let callee_response = concat!(
            "SIP/2.0 404 Not Found\r\n",
            "To: <sips:1002@example.com>;tag=callee-tag\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let response = build_forwarded_invite_response(
            original_invite,
            callee_response,
            404,
            reason_phrase(callee_response),
            "sip:1002@example.com;transport=tls",
            "",
        );
        let response_text = String::from_utf8(response).unwrap();

        assert!(response_text.starts_with("SIP/2.0 404 Not Found\r\n"));
    }

    #[test]
    fn in_dialog_request_uri_is_rewritten_to_target_contact() {
        let ack = concat!(
            "ACK sips:1002@stale-contact.invalid SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKack\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>;tag=callee-tag\r\n",
            "Call-ID: call-1\r\n",
            "CSeq: 1 ACK\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            ack,
            "sip:1002@callee-device.invalid;transport=tls",
            "example.com",
            "",
            Transport::Tls,
        );

        assert!(
            rewritten.starts_with("ACK sip:1002@callee-device.invalid;transport=tls SIP/2.0\r\n")
        );
        assert!(rewritten.contains("Via: SIP/2.0/TLS example.com;branch=z9hG4bK"));
        assert!(!rewritten.contains("stale-contact.invalid"));
        assert!(rewritten.contains("To: <sips:1002@example.com>;tag=callee-tag\r\n"));
    }

    #[test]
    fn forced_srtp_rewrite_injects_savp_and_crypto() {
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.168.1.10\r\n",
            "c=IN IP4 192.168.1.10\r\n",
            "m=audio 4000 RTP/AVP 0 8 101\r\n",
            "a=rtpmap:0 PCMU/8000\r\n"
        );

        let rewritten = parser::rewrite_sdp(sdp, "203.0.113.10", 20000, "SERVERKEY");

        assert!(rewritten.contains("m=audio 20000 RTP/SAVP 0 8 101"));
        assert!(rewritten.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:SERVERKEY"));
    }

    #[test]
    fn ensure_answer_crypto_not_last_appends_ptime_when_missing() {
        // crypto 是最后一行时，补 a=ptime 行（无端口副作用），使 crypto 不再垫底。
        // 使用 RFC 5737 文档保留地址（192.0.2.0/24）作为示例 IP。
        let sdp = concat!(
            "v=0\r\n",
            "m=audio 20000 RTP/SAVP 0 101\r\n",
            "c=IN IP4 192.0.2.1\r\n",
            "a=sendrecv\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
        );

        let out = ensure_answer_crypto_not_last_line(sdp);

        assert!(out.ends_with("a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\na=ptime:20\r\n"));
        // 已存在 ptime 时保持原样
        let sdp2 = format!("{}\r\na=ptime:20\r\n", sdp.trim_end());
        assert_eq!(ensure_answer_crypto_not_last_line(&sdp2), sdp2);
    }

    #[test]
    fn ensure_answer_crypto_not_last_ignores_other_attributes() {
        // 带 a=rtcp-xr / a=record:off / a=rtcp-fb 等属性时仍需补 ptime，
        // 否则 crypto 仍是最后一行导致主叫侧解析失败。
        // 使用 RFC 5737 文档保留地址（192.0.2.0/24）作为示例 IP。
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1193 2764 IN IP4 192.0.2.55\r\n",
            "s=Talk\r\n",
            "c=IN IP4 192.0.2.1\r\n",
            "t=0 0\r\n",
            "a=rtcp-xr:rcvr-rtt=all:10000 stat-summary=loss,dup,jitt,TTL voip-metrics\r\n",
            "a=record:off\r\n",
            "m=audio 20016 RTP/SAVP 0 8 101\r\n",
"a=rtpmap:101 telephone-event/8000\r\n",
"a=rtpmap:101 telephone-event/8000\r\n",
            "a=rtcp-fb:* trr-int 1000\r\n",
            "a=rtcp-fb:* ccm tmmbr\r\n",
            "a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
        );

        let out = ensure_answer_crypto_not_last_line(sdp);

        assert!(out.ends_with("a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\na=ptime:20\r\n"));
        assert!(out.contains("a=rtcp-xr:rcvr-rtt=all:10000"));
    }

    #[test]
    fn extracts_only_supported_srtp_crypto_suite() {
        let supported = concat!(
            "v=0\r\n",
            "m=audio 4000 RTP/SAVP 0\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
        );
        let unsupported = concat!(
            "v=0\r\n",
            "m=audio 4000 RTP/SAVP 0\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_32 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
        );

        assert!(extract_srtp_crypto_from_sdp(supported).is_some());
        assert!(extract_srtp_crypto_from_sdp(unsupported).is_none());
    }

    #[test]
    fn extracts_gcm_crypto_with_offer_tag() {
        // offer 只提供 AEAD_AES_128_GCM（28 字节 key，RFC 7714）时回退到 GCM
        let sdp = concat!(
            "v=0\r\n",
            "m=audio 4000 RTP/SAVP 0\r\n",
            "a=crypto:1 AEAD_AES_128_GCM inline:T0iUsU5QGv2+xlg/kQvFyiymq969VLNgWOjf+w==\r\n"
        );

        let (tag, crypto) = extract_srtp_crypto_from_sdp(sdp).expect("应解析出 GCM crypto");
        assert_eq!(tag, 1);
        assert_eq!(crypto.suite(), SrtpSuite::AeadAes128Gcm);
    }

    #[test]
    fn prefers_aes_cm_over_gcm_when_offer_has_both() {
        // 常见客户端的典型 offer：tag1=GCM、tag2=AES_CM。
        // 兼容性策略：优先选择 AES_CM_128_HMAC_SHA1_80（tag2），GCM 仅作备选。
        let sdp = concat!(
            "v=0\r\n",
            "m=audio 4000 RTP/SAVP 0\r\n",
            "a=crypto:1 AEAD_AES_128_GCM inline:T0iUsU5QGv2+xlg/kQvFyiymq969VLNgWOjf+w==\r\n",
            "a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
        );

        let (tag, crypto) = extract_srtp_crypto_from_sdp(sdp).expect("应解析出 crypto");
        assert_eq!(tag, 2);
        assert_eq!(crypto.suite(), SrtpSuite::AesCm128HmacSha180);
    }

    #[test]
    fn extracts_aes_cm_crypto_with_offer_tag() {
        let sdp = concat!(
            "v=0\r\n",
            "m=audio 4000 RTP/SAVP 0\r\n",
            "a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
        );

        let (tag, crypto) = extract_srtp_crypto_from_sdp(sdp).expect("应解析出 AES_CM crypto");
        assert_eq!(tag, 2);
        assert_eq!(crypto.suite(), SrtpSuite::AesCm128HmacSha180);
    }

    #[test]
    fn extracts_audio_media_addr_from_sdp() {
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.168.1.10\r\n",
            "c=IN IP4 192.168.1.10\r\n",
            "m=audio 4000 RTP/SAVP 0 8 101\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:KEY\r\n"
        );

        assert_eq!(
            extract_audio_media_addr_from_sdp(sdp),
            Some("192.168.1.10:4000".parse().unwrap())
        );
    }

    #[test]
    fn media_level_connection_overrides_session_connection() {
        let sdp = concat!(
            "v=0\r\n",
            "c=IN IP4 192.168.1.10\r\n",
            "m=video 5000 RTP/SAVP 96\r\n",
            "m=audio 4000 RTP/SAVP 0 8 101\r\n",
            "c=IN IP4 192.168.1.20\r\n"
        );

        assert_eq!(
            extract_audio_media_addr_from_sdp(sdp),
            Some("192.168.1.20:4000".parse().unwrap())
        );
    }

    #[test]
    fn outbound_request_uses_udp_via_and_contact() {
        let invite = concat!(
            "INVITE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKcaller\r\n",
            "From: <sips:1001@example.com>;tag=caller-tag\r\n",
            "To: <sips:1002@example.com>\r\n",
            "Call-ID: call-udp\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        let rewritten = build_outbound_request(
            invite,
            "sip:1002@callee-device.invalid;transport=udp",
            "example.com",
            "sip:1001@example.com;transport=udp",
            Transport::Udp,
        );

        // UDP 出站请求必须使用 UDP Via 协议标识，Contact 携带 transport=udp
        assert!(rewritten
            .starts_with("INVITE sip:1002@callee-device.invalid;transport=udp SIP/2.0\r\n"));
        assert!(rewritten.contains("Via: SIP/2.0/UDP example.com;branch=z9hG4bK"));
        assert!(rewritten.contains("Contact: <sip:1001@example.com;transport=udp>\r\n"));
    }

    #[test]
    fn server_contact_uri_reflects_transport() {
        assert_eq!(
            server_contact_uri("1001", "example.com", Transport::Tls),
            "sip:1001@example.com;transport=tls"
        );
        assert_eq!(
            server_contact_uri("1001", "example.com", Transport::Udp),
            "sip:1001@example.com;transport=udp"
        );
    }

    /// 构造带内存通道出口的测试 Router，返回 (router, caller_tx, caller_rx, callee_tx, callee_rx)
    fn test_router_with_sinks() -> (
        Router,
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        test_router_with_routes(vec![])
    }

    /// 构造带中继路由表的测试 Router
    fn test_router_with_routes(
        routes: Vec<TrunkRoute>,
    ) -> (
        Router,
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
        tokio::sync::mpsc::Sender<Vec<u8>>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        let registrar = Arc::new(RegistrarService::new(
            "example.com".to_string(),
            "secret".to_string(),
            HashMap::new(),
            1000,
            1999,
            crate::sip::registrar::IpBlockPolicy::default(),
            vec![],
        ));
        let media = Arc::new(MediaRelayManager::new(
            41000,
            41999,
            "127.0.0.1".to_string(),
        ));
        let router = Router::new(
            Arc::clone(&registrar),
            media,
            "example.com".to_string(),
            "127.0.0.1".to_string(),
            1000,
            1999,
            None,
            routes,
        );
        let (caller_tx, caller_rx) = tokio::sync::mpsc::channel(8);
        let (callee_tx, callee_rx) = tokio::sync::mpsc::channel(8);
        (router, caller_tx, caller_rx, callee_tx, callee_rx)
    }

    fn trunk_route(gateway: &str, prefixes: &[&str], sim_slot: Option<u32>) -> TrunkRoute {
        TrunkRoute {
            gateway_extension: gateway.to_string(),
            sim_slot,
            route_prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// 模拟分机以 TLS 注册并绑定内存发送出口
    fn register_tls_extension(router: &Router, ext: &str, contact: &str, sink: ConnectionSink) {
        router
            .registrar
            .register(crate::sip::registrar::Registration {
                extension: ext.to_string(),
                contact: contact.to_string(),
                expires_at: u64::MAX,
                transport_addr: "127.0.0.1:5061".parse().unwrap(),
                transport: Transport::Tls,
            });
        router.register_writer(ext, sink);
    }

    /// 构造带 SDP（含 SRTP crypto）的初始 INVITE
    fn build_invite_with_sdp(
        call_id: &str,
        request_uri: &str,
        from_ext: &str,
        extra_headers: &str,
    ) -> String {
        let body = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "t=0 0\r\n",
            "m=audio 40000 RTP/SAVP 0 101\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
        );
        format!(
            "INVITE sip:{request_uri}@example.com SIP/2.0\r\n\
Via: SIP/2.0/TLS client.example.com;branch=z9hG4bK-{call_id}\r\n\
From: <sip:{from_ext}@example.com>;tag=tag-{from_ext}\r\n\
To: <sip:{request_uri}@example.com>\r\n\
Call-ID: {call_id}\r\n\
CSeq: 1 INVITE\r\n\
{extra_headers}\
Content-Type: application/sdp\r\n\
Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// 直接向 active_calls 写入一个已建立（Established）的呼叫
    fn insert_established_call(
        router: &Router,
        call_id: &str,
        caller_ext: &str,
        caller_tag: &str,
        callee_ext: &str,
        callee_tag: &str,
        caller_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        callee_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) {
        let call = CallInfo {
            call_id: call_id.to_string(),
            caller_ext: caller_ext.to_string(),
            callee_ext: callee_ext.to_string(),
            caller_tag: caller_tag.to_string(),
            callee_tag: Some(callee_tag.to_string()),
            caller_remote_contact: Some(format!("sip:{}@caller-device.invalid", caller_ext)),
            callee_remote_contact: Some(format!("sip:{}@callee-device.invalid", callee_ext)),
            state: CallState::Established,
            original_invite: String::new(),
            caller_sink: ConnectionSink::Stream(caller_tx),
            callee_sink: Some(ConnectionSink::Stream(callee_tx)),
            caller_remote_crypto: None,
            caller_remote_crypto_tag: 1,
            caller_local_crypto: None,
            callee_remote_crypto: None,
            callee_local_crypto: None,
            callee_local_crypto_gcm: None,
            caller_media_addr: None,
            callee_media_addr: None,
            caller_relay_port: 0,
            callee_relay_port: 0,
            relay_started: true,
            callee_leg_call_id: None,
            callee_leg_local_tag: None,
            callee_leg_remote_tag: None,
        };
        router.active_calls.write().unwrap().insert(call_id.to_string(), call);
    }

    #[tokio::test]
    async fn bye_from_udp_callee_with_empty_from_extension_forwards_to_caller() {
        let (router, _caller_tx, mut caller_rx, callee_tx, _callee_rx) = test_router_with_sinks();
        insert_established_call(
            &router,
            "call-bye-1",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            _caller_tx,
            callee_tx,
        );

        // 被叫（UDP 老设备）挂断。模拟 NAT 重绑定后来源地址无法识别
        // → from_extension 为空；方向必须由 BYE 的 From tag（callee-tag）识别。
        let bye = concat!(
            "BYE sip:1001@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP 36.148.81.8:1809;branch=z9hG4bKbye1\r\n",
            "From: <sip:1002@example.com>;tag=callee-tag\r\n",
            "To: <sip:1001@example.com>;tag=caller-tag\r\n",
            "Call-ID: call-bye-1\r\n",
            "CSeq: 2 BYE\r\n",
            "Content-Length: 0\r\n\r\n"
        );
        let response = router.handle_bye(bye, "").await;
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "BYE 应回 200 OK"
        );

        // 主叫必须收到转发的 BYE
        let delivered = caller_rx
            .try_recv()
            .expect("主叫应收到被叫挂断的 BYE");
        let text = String::from_utf8(delivered).unwrap();
        assert!(text.starts_with("BYE "));
        assert!(text.contains("Call-ID: call-bye-1"));
    }

    #[tokio::test]
    async fn bye_from_caller_with_empty_from_extension_forwards_to_callee() {
        let (router, caller_tx, _caller_rx, _callee_tx, mut callee_rx) = test_router_with_sinks();
        insert_established_call(
            &router,
            "call-bye-2",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            _callee_tx,
        );

        // 主叫挂断，from_extension 同样为空（识别失败场景）；
        // 由 From tag（caller-tag）识别为主叫挂断，必须转发给被叫而非转发回主叫。
        let bye = concat!(
            "BYE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKbye2\r\n",
            "From: <sip:1001@example.com>;tag=caller-tag\r\n",
            "To: <sip:1002@example.com>;tag=callee-tag\r\n",
            "Call-ID: call-bye-2\r\n",
            "CSeq: 2 BYE\r\n",
            "Content-Length: 0\r\n\r\n"
        );
        let response = router.handle_bye(bye, "").await;
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "BYE 应回 200 OK"
        );

        // 被叫必须收到转发的 BYE
        let delivered = callee_rx
            .try_recv()
            .expect("被叫应收到主叫挂断的 BYE");
        let text = String::from_utf8(delivered).unwrap();
        assert!(text.starts_with("BYE "));
        assert!(text.contains("Call-ID: call-bye-2"));
    }

    #[tokio::test]
    async fn invite_from_unregistered_extension_is_rejected_and_counts_failure() {
        let (router, caller_tx, _caller_rx, _callee_tx, _callee_rx) = test_router_with_sinks();
        let sink = ConnectionSink::Stream(caller_tx);
        let from: SocketAddr = "203.0.113.50:5061".parse().unwrap();

        let invite = concat!(
            "INVITE sip:0048422032120@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS scan.example.com;branch=z9hG4bKinv1\r\n",
            "From: <sip:5@example.com>;tag=tag1\r\n",
            "To: <sip:0048422032120@example.com>\r\n",
            "Call-ID: cid-scan\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        // 未注册主叫的 INVITE（攻击者探测）应被拒绝 403，且每次计入该 IP 失败
        for _ in 0..3 {
            let resp = router
                .handle_invite(&invite, sink.clone(), from, None)
                .await;
            assert_eq!(
                parser::extract_status_code(&String::from_utf8(resp).unwrap()),
                Some(403)
            );
        }

        // 累计 3 次失败后该 IP 被永久封锁
        assert!(router.registrar.is_blocked("203.0.113.50"));

        // 封锁后再次 INVITE 仍被直接拒绝
        let resp = router.handle_invite(&invite, sink.clone(), from, None).await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(403)
        );
    }

    #[tokio::test]
    async fn invite_from_registered_extension_is_not_rejected_by_auth_guard() {
        let (router, caller_tx, _caller_rx, _callee_tx, _callee_rx) = test_router_with_sinks();
        let sink = ConnectionSink::Stream(caller_tx);
        let from: SocketAddr = "127.0.0.1:5061".parse().unwrap();

        // 模拟 1001 已注册（合法主叫）
        router
            .registrar
            .register(crate::sip::registrar::Registration {
                extension: "1001".to_string(),
                contact: "<sip:1001@client.invalid>".to_string(),
                expires_at: u64::MAX,
                transport_addr: "127.0.0.1:5061".parse().unwrap(),
                transport: Transport::Tls,
            });

        let invite = concat!(
            "INVITE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS client.example.com;branch=z9hG4bKinv2\r\n",
            "From: <sip:1001@example.com>;tag=tag2\r\n",
            "To: <sip:1002@example.com>\r\n",
            "Call-ID: cid-ok\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        // 连接已认证为 1001（connection_ext=Some("1001")），From 头也写 1001 → 合法主叫。
        // 被叫 1002 未注册 → 应返回 404（而非 403 身份拒绝）。
        let resp = router
            .handle_invite(&invite, sink, from, Some("1001"))
            .await;
        let code = parser::extract_status_code(&String::from_utf8(resp).unwrap());
        // 合法主叫不应被 403 拦截；被叫 1002 未注册 → 应返回 404
        assert_eq!(code, Some(404));
    }

    #[tokio::test]
    async fn invite_from_registered_extension_without_authenticated_connection_rejected() {
        // 主叫分机 1001 在线，但发起连接未认证（connection_ext=None，TLS）
        // → 冒用呼叫必须被 403 拒绝（Caller Spoofing 防御）。
        let (router, caller_tx, _caller_rx, _callee_tx, _callee_rx) = test_router_with_sinks();
        let sink = ConnectionSink::Stream(caller_tx);
        let from: SocketAddr = "127.0.0.1:5061".parse().unwrap();

        // 模拟 1001 已注册（在线）
        router
            .registrar
            .register(crate::sip::registrar::Registration {
                extension: "1001".to_string(),
                contact: "<sip:1001@client.invalid>".to_string(),
                expires_at: u64::MAX,
                transport_addr: "127.0.0.1:5061".parse().unwrap(),
                transport: Transport::Tls,
            });

        let invite = concat!(
            "INVITE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS client.example.com;branch=z9hG4bKinv3\r\n",
            "From: <sip:1001@example.com>;tag=tag3\r\n",
            "To: <sip:1002@example.com>\r\n",
            "Call-ID: cid-spoof\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n\r\n"
        );

        // 连接未认证（None）→ TLS 未认证连接冒用在线分机 → 403
        let resp = router.handle_invite(&invite, sink, from, None).await;
        let code = parser::extract_status_code(&String::from_utf8(resp).unwrap());
        assert_eq!(code, Some(403));
    }

    #[tokio::test]
    async fn bye_with_unverifiable_identity_rejected_481() {
        // 未认证连接（from_extension 为空）且 From tag 与对话不匹配的 BYE
        // → 未授权挂断请求：必须 481 且不拆线。
        let (router, caller_tx, _caller_rx, callee_tx, _callee_rx) = test_router_with_sinks();
        insert_established_call(
            &router,
            "call-bye-guard",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
        );

        // 攻击者伪造 BYE：From tag 与 caller/callee tag 均不匹配，连接未认证
        let bye = concat!(
            "BYE sip:1001@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP attacker.invalid;branch=z9hG4bKbyespoof\r\n",
            "From: <sip:1001@example.com>;tag=forged-tag\r\n",
            "To: <sip:1002@example.com>;tag=caller-tag\r\n",
            "Call-ID: call-bye-guard\r\n",
            "CSeq: 2 BYE\r\n",
            "Content-Length: 0\r\n\r\n"
        );
        let response = router.handle_bye(bye, "").await;
        assert!(
            String::from_utf8_lossy(&response).contains("481"),
            "身份无法验证的 BYE 应返回 481，实际: {}",
            String::from_utf8_lossy(&response).lines().next().unwrap_or("")
        );
        // 呼叫未被拆线
        assert!(router.has_active_call("call-bye-guard"));
    }

    #[tokio::test]
    async fn bye_early_media_with_authenticated_connection_forwards() {
        // 早媒体场景：对话 tag 未建立，但连接已认证为主叫 1001
        // → 放行挂断（转发给被叫），不能误拒合法挂断。
        let (router, caller_tx, _caller_rx, _callee_tx, mut callee_rx) = test_router_with_sinks();
        insert_established_call(
            &router,
            "call-bye-early",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            _callee_tx,
        );

        // tag 用不匹配的值模拟"对话 tag 未建立/未知"；连接身份 1001（已认证主叫）
        let bye = concat!(
            "BYE sip:1002@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/TLS caller.example.com;branch=z9hG4bKbyeearly\r\n",
            "From: <sip:1001@example.com>;tag=unknown-tag\r\n",
            "To: <sip:1002@example.com>;tag=caller-tag\r\n",
            "Call-ID: call-bye-early\r\n",
            "CSeq: 2 BYE\r\n",
            "Content-Length: 0\r\n\r\n"
        );
        let response = router.handle_bye(bye, "1001").await;
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "已认证主叫的早媒体挂断应放行"
        );
        // 被叫应收到转发的 BYE
        let forwarded = tokio::time::timeout(std::time::Duration::from_secs(1), callee_rx.recv())
            .await
            .expect("应收到转发的 BYE")
            .expect("通道应正常");
        assert!(String::from_utf8_lossy(&forwarded).contains("BYE"));
    }

    // ------------------------------------------------------------------
    // 中继路由集成测试
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn invite_to_registered_extension_unchanged_even_with_trunk_configured() {
        // 已注册分机互拨：即使配置了中继路由，也走原分机路径，不出现任何 X-VSA-* 头
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["1"], Some(1))]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@client.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
        );

        let invite = build_invite_with_sdp("cid-ext-1", "1002", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(100)
        );

        let forwarded = callee_rx.try_recv().expect("被叫应收到 INVITE");
        let text = String::from_utf8(forwarded).unwrap();
        assert!(
            text.starts_with("INVITE sip:1002@client.invalid;transport=tls SIP/2.0"),
            "Request-URI 应指向被叫注册 Contact，实际: {}",
            text.lines().next().unwrap_or("")
        );
        let lower = text.to_lowercase();
        assert!(
            !lower.contains("x-vsa-dial:") && !lower.contains("x-vsa-simslot:"),
            "分机路径不应出现 X-VSA-* 头: {}",
            text
        );
    }

    #[tokio::test]
    async fn invite_to_unregistered_in_range_returns_404_even_with_catch_all_trunk() {
        // 号段内未注册 → 404，即使配置了兜底中继路由也不会误拨到蜂窝
        let (router, caller_tx, _caller_rx, _gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &[], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
        );

        let invite = build_invite_with_sdp("cid-inrange-1", "1500", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(404)
        );
        assert!(
            gateway_rx.try_recv().is_err(),
            "号段内未注册号码不应转发到网关"
        );
    }

    #[tokio::test]
    async fn invite_out_of_range_matches_route_forwarded_to_gateway() {
        // 号段外命中前缀 → 转发给网关分机，Request-URI 为网关 Contact，带 X-VSA-Dial
        let (router, caller_tx, _caller_rx, gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["0", "1", "+"], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );

        let invite = build_invite_with_sdp("cid-trunk-1", "13800138000", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(100)
        );

        let forwarded = gateway_rx.try_recv().expect("网关应收到 INVITE");
        let text = String::from_utf8(forwarded).unwrap();
        assert!(
            text.starts_with("INVITE sip:1602@gateway.invalid;transport=tls SIP/2.0"),
            "Request-URI 应指向网关注册 Contact，实际: {}",
            text.lines().next().unwrap_or("")
        );
        assert!(
            text.contains("X-VSA-Dial: 13800138000\r\n"),
            "应注入 X-VSA-Dial，实际:\n{}",
            text
        );
        assert!(
            !text.to_lowercase().contains("x-vsa-simslot:"),
            "未配置 sim_slot 时不应发送 X-VSA-SIMSLOT"
        );
        assert!(
            text.contains("To: <sip:13800138000@example.com>"),
            "To 头应保持原被叫号码不变"
        );

        // CallInfo.callee_ext 存实际目标（网关分机号）
        let calls = router.active_calls.read().unwrap();
        let call = calls.get("cid-trunk-1").expect("呼叫应已建立记录");
        assert_eq!(call.callee_ext, "1602");
    }

    #[tokio::test]
    async fn invite_trunk_sim_slot_zero_and_plus_number_passthrough() {
        let (router, caller_tx, _caller_rx, gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["+"], Some(0))]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );

        let invite = build_invite_with_sdp("cid-trunk-2", "+8613800138000", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(100)
        );

        let text = String::from_utf8(gateway_rx.try_recv().unwrap()).unwrap();
        assert!(
            text.contains("X-VSA-Dial: +8613800138000\r\n"),
            "含 + 的号码应原样透传，实际:\n{}",
            text
        );
        assert!(
            text.contains("X-VSA-SIMSLOT: 0\r\n"),
            "sim_slot=0 应显式发送，实际:\n{}",
            text
        );
    }

    #[tokio::test]
    async fn invite_out_of_range_unmatched_prefix_returns_404() {
        let (router, caller_tx, _caller_rx, gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["0"], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );

        let invite = build_invite_with_sdp("cid-nomatch-1", "13800138000", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(404)
        );
        assert!(gateway_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn invite_trunk_gateway_not_registered_returns_480() {
        // 命中路由但网关分机未注册 → 480
        let (router, caller_tx, _caller_rx, _gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["1"], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );

        let invite = build_invite_with_sdp("cid-gwoff-1", "13800138000", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(480)
        );
        assert!(gateway_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn invite_trunk_gateway_registered_without_sink_returns_480() {
        // 网关分机已注册但没有可用连接 → 480
        let (router, caller_tx, _caller_rx, _gateway_tx, _gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["1"], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        // 只注册，不绑定 connection writer
        router
            .registrar
            .register(crate::sip::registrar::Registration {
                extension: "1602".to_string(),
                contact: "sip:1602@gateway.invalid;transport=tls".to_string(),
                expires_at: u64::MAX,
                transport_addr: "127.0.0.1:5061".parse().unwrap(),
                transport: Transport::Tls,
            });

        let invite = build_invite_with_sdp("cid-gwnosink-1", "13800138000", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(480)
        );
    }

    #[tokio::test]
    async fn invite_trunk_strips_client_supplied_vsa_headers() {
        // 主叫伪造的 X-VSA-Dial / X-VSA-SIMSLOT 应被剥离并替换为服务端值
        let (router, caller_tx, _caller_rx, gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["1"], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );

        let extra = "X-VSA-Dial: 999\r\nX-VSA-SIMSLOT: 1\r\nx-vsa-dial: 888\r\n";
        let invite = build_invite_with_sdp("cid-spoof-hdr", "13800138000", "1001", extra);
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(100)
        );

        let text = String::from_utf8(gateway_rx.try_recv().unwrap()).unwrap();
        let lower = text.to_lowercase();
        assert_eq!(
            lower.matches("x-vsa-dial:").count(),
            1,
            "应只保留服务端注入的一个 X-VSA-Dial，实际:\n{}",
            text
        );
        assert!(
            text.contains("X-VSA-Dial: 13800138000\r\n"),
            "应使用服务端计算的 X-VSA-Dial，实际:\n{}",
            text
        );
        assert!(!text.contains("999") && !text.contains("888"));
        assert!(
            !lower.contains("x-vsa-simslot:"),
            "伪造的 X-VSA-SIMSLOT 应被剥离，实际:\n{}",
            text
        );
    }

    #[tokio::test]
    async fn invite_trunk_loop_when_gateway_calls_out_returns_480() {
        // 网关分机自己发起的呼叫命中转发给自己的路由 → 480（防环路）
        let (router, gateway_tx, _gateway_rx, _callee_tx, _callee_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["1"], None)]);
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );

        let invite = build_invite_with_sdp("cid-loop-1", "13800138000", "1602", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1602"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(480)
        );
    }

    #[tokio::test]
    async fn invite_extension_path_preserves_x_vsa_simslot_from_gateway() {
        // 蜂窝来电转 SIP：网关 → 分机 的 INVITE 带 X-VSA-SIMSLOT，
        // 分机路径必须原样透传（不能因中继功能被剥离）
        let (router, gateway_tx, _gateway_rx, callee_tx, mut callee_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["1"], None)]);
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx),
        );

        let invite = build_invite_with_sdp("cid-inbound-sim", "1001", "1602", "X-VSA-SIMSLOT: 1\r\n");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1602"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(100)
        );

        let text = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(
            text.contains("X-VSA-SIMSLOT: 1\r\n"),
            "分机路径应保留网关带来的 X-VSA-SIMSLOT，实际:\n{}",
            text
        );
    }

    #[tokio::test]
    async fn invite_trunk_leading_zero_number_not_treated_as_extension() {
        // 01000 不能被当成号段内 1000：应作为号段外号码匹配前缀 "0" 走中继
        let (router, caller_tx, _caller_rx, gateway_tx, mut gateway_rx) =
            test_router_with_routes(vec![trunk_route("1602", &["0"], None)]);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@client.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx),
        );
        register_tls_extension(
            &router,
            "1602",
            "sip:1602@gateway.invalid;transport=tls",
            ConnectionSink::Stream(gateway_tx),
        );

        let invite = build_invite_with_sdp("cid-leadingzero-1", "01000", "1001", "");
        let resp = router
            .handle_invite(
                &invite,
                ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
                "127.0.0.1:5061".parse().unwrap(),
                Some("1001"),
            )
            .await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(100)
        );

        let text = String::from_utf8(gateway_rx.try_recv().unwrap()).unwrap();
        assert!(
            text.contains("X-VSA-Dial: 01000\r\n"),
            "前导零号码应走中继并原样透传，实际:\n{}",
            text
        );
    }

    /// 构造一条可转接的已建立呼叫（含原始 INVITE SDP 与 SRTP 参数）
    fn insert_transferable_call(
        router: &Router,
        call_id: &str,
        caller_ext: &str,
        caller_tag: &str,
        callee_ext: &str,
        callee_tag: &str,
        caller_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        callee_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        caller_port: u16,
        callee_port: u16,
    ) {
        let original_invite = build_invite_with_sdp(call_id, callee_ext, caller_ext, "");
        let call = CallInfo {
            call_id: call_id.to_string(),
            caller_ext: caller_ext.to_string(),
            callee_ext: callee_ext.to_string(),
            caller_tag: caller_tag.to_string(),
            callee_tag: Some(callee_tag.to_string()),
            caller_remote_contact: Some(format!("sip:{}@caller-device.invalid", caller_ext)),
            callee_remote_contact: Some(format!("sip:{}@callee-device.invalid", callee_ext)),
            state: CallState::Established,
            original_invite,
            caller_sink: ConnectionSink::Stream(caller_tx),
            callee_sink: Some(ConnectionSink::Stream(callee_tx)),
            caller_remote_crypto: Some(SrtpCryptoSuite::new()),
            caller_remote_crypto_tag: 1,
            caller_local_crypto: Some(SrtpCryptoSuite::new()),
            callee_remote_crypto: Some(SrtpCryptoSuite::new()),
            callee_local_crypto: Some(SrtpCryptoSuite::new()),
            callee_local_crypto_gcm: Some(SrtpCryptoSuite::new_with_suite(
                SrtpSuite::AeadAes128Gcm,
            )),
            caller_media_addr: Some("127.0.0.1:40000".parse().unwrap()),
            callee_media_addr: Some("127.0.0.1:40002".parse().unwrap()),
            caller_relay_port: caller_port,
            callee_relay_port: callee_port,
            relay_started: true,
            callee_leg_call_id: None,
            callee_leg_local_tag: None,
            callee_leg_remote_tag: None,
        };
        router
            .active_calls
            .write()
            .unwrap()
            .insert(call_id.to_string(), call);
    }

    fn build_refer(
        call_id: &str,
        from_ext: &str,
        from_tag: &str,
        to_ext: &str,
        to_tag: &str,
        refer_to: &str,
    ) -> String {
        format!(
            "REFER sip:{to_ext}@example.com SIP/2.0\r\n\
Via: SIP/2.0/TLS client.invalid;branch=z9hG4bK-refer-{call_id}\r\n\
From: <sip:{from_ext}@example.com>;tag={from_tag}\r\n\
To: <sip:{to_ext}@example.com>;tag={to_tag}\r\n\
Call-ID: {call_id}\r\n\
CSeq: 2 REFER\r\n\
Refer-To: <{refer_to}>\r\n\
Content-Length: 0\r\n\r\n"
        )
    }

    fn build_transfer_200_ok(
        leg_call_id: &str,
        from_tag: &str,
        to_uri: &str,
        to_tag: &str,
        contact: &str,
    ) -> String {
        let body = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "t=0 0\r\n",
            "m=audio 40000 RTP/SAVP 0 101\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
            "a=ptime:20\r\n",
        );
        format!(
            "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/TLS target.invalid;branch=z9hG4bK-ok\r\n\
From: <sip:1001@example.com>;tag={from_tag}\r\n\
To: <{to_uri}>;tag={to_tag}\r\n\
Call-ID: {leg_call_id}\r\n\
CSeq: 1 INVITE\r\n\
Contact: <{contact}>\r\n\
Content-Type: application/sdp\r\n\
Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn refer_to_unregistered_target_returns_404() {
        let (router, caller_tx, _caller_rx, callee_tx, _callee_rx) = test_router_with_sinks();
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        insert_transferable_call(
            &router,
            "cid-refer-404",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45300,
            45302,
        );
        let refer = build_refer(
            "cid-refer-404",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (resp, leg) = router.handle_refer(&refer, "1002").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(404)
        );
        assert!(leg.is_none());
        assert!(router.pending_transfers.read().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refer_with_unknown_from_tag_rejected_481() {
        let (router, caller_tx, _caller_rx, callee_tx, _callee_rx) = test_router_with_sinks();
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(tokio::sync::mpsc::channel(8).0),
        );
        insert_transferable_call(
            &router,
            "cid-refer-481",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45310,
            45312,
        );
        let refer = build_refer(
            "cid-refer-481",
            "1002",
            "attacker-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (resp, leg) = router.handle_refer(&refer, "1002").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(481)
        );
        assert!(leg.is_none());
    }

    #[tokio::test]
    async fn refer_to_self_or_peer_rejected_403() {
        let (router, caller_tx, _caller_rx, callee_tx, _callee_rx) = test_router_with_sinks();
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        insert_transferable_call(
            &router,
            "cid-refer-self",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45320,
            45322,
        );
        for target in ["1001", "1002"] {
            let refer = build_refer(
                "cid-refer-self",
                "1002",
                "callee-tag",
                "1001",
                "caller-tag",
                &format!("sip:{}@example.com", target),
            );
            let (resp, leg) = router.handle_refer(&refer, "1002").await;
            assert_eq!(
                parser::extract_status_code(&String::from_utf8(resp).unwrap()),
                Some(403)
            );
            assert!(leg.is_none());
        }
    }

    #[tokio::test]
    async fn refer_from_callee_dials_target_and_notifies() {
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) = test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-dial",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45330,
            45332,
        );
        let refer = build_refer(
            "cid-refer-dial",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (resp, leg) = router.handle_refer(&refer, "1002").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(202)
        );
        let leg = leg.expect("202 应返回新 leg Call-ID");
        assert_eq!(router.pending_transfers.read().unwrap().len(), 1);

        router.begin_refer_transfer(&leg).await;

        let notify = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(notify.starts_with("NOTIFY "), "应先收到 NOTIFY，实际:\n{}", notify);
        assert!(notify.contains("Event: refer\r\n"));
        assert!(notify.contains("Subscription-State: active\r\n"));
        assert!(notify.contains("SIP/2.0 100 Trying"));
        assert!(notify.contains(&format!("Call-ID: cid-refer-dial\r\n")));

        let invite = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(invite.starts_with("INVITE sip:1003@target.invalid"), "实际:\n{}", invite);
        assert!(invite.contains(&format!("Call-ID: {}\r\n", leg)));
        assert!(invite.contains("RTP/SAVP"));
        assert!(invite.contains("a=crypto:"));
        assert!(invite.contains("Content-Type: application/sdp"));
    }

    #[tokio::test]
    async fn transfer_answered_switches_callee_and_forwards_bye_to_caller() {
        let (router, caller_tx, mut caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-full",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45340,
            45342,
        );
        let refer = build_refer(
            "cid-refer-full",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (resp, leg) = router.handle_refer(&refer, "1002").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(202)
        );
        let leg = leg.expect("应返回新 leg Call-ID");
        router.begin_refer_transfer(&leg).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let invite = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        let local_tag = parser::extract_from_tag(&invite).expect("新 INVITE 应带 From tag");

        // 目标分机 1003 应答 200 OK（带兼容 SRTP）
        let ok = build_transfer_200_ok(
            &leg,
            &local_tag,
            "sip:1003@example.com",
            "target-tag",
            "sip:1003@target.invalid;transport=tls",
        );
        router.handle_callee_response(&ok).await;

        // 目标收到 ACK
        let ack = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(ack.starts_with("ACK sip:1003@target.invalid"), "实际:\n{}", ack);
        assert!(ack.contains("To: <sip:1003@example.com>;tag=target-tag\r\n"));
        assert!(ack.contains(&format!("Call-ID: {}\r\n", leg)));

        // REFER 发起方收到 NOTIFY 200 与 BYE
        let notify = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(notify.starts_with("NOTIFY "));
        assert!(notify.contains("SIP/2.0 200 OK"));
        assert!(notify.contains("Subscription-State: terminated;reason=noresource\r\n"));
        let old_bye = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(old_bye.starts_with("BYE "), "旧被叫应收到 BYE，实际:\n{}", old_bye);
        assert!(old_bye.contains("Call-ID: cid-refer-full\r\n"));
        assert!(old_bye.contains("To: <sip:1002@example.com>;tag=callee-tag\r\n"));

        // 原呼叫被叫侧已切换到 1003
        {
            let calls = router.active_calls.read().unwrap();
            let call = calls.get("cid-refer-full").unwrap();
            assert_eq!(call.callee_ext, "1003");
            assert_eq!(call.callee_leg_call_id.as_deref(), Some(leg.as_str()));
            assert_eq!(call.callee_leg_remote_tag.as_deref(), Some("target-tag"));
            assert!(router
                .transferred_legs
                .read()
                .unwrap()
                .contains_key(&leg));
        }

        // 目标 1003 挂断（新 leg Call-ID）→ 按原主叫对话标识转发 BYE 给 1001
        let target_bye = format!(
            "BYE sip:1001@example.com SIP/2.0\r\n\
Via: SIP/2.0/TLS target.invalid;branch=z9hG4bK-bye\r\n\
From: <sip:1003@example.com>;tag=target-tag\r\n\
To: <sip:1001@example.com>;tag={local_tag}\r\n\
Call-ID: {leg}\r\n\
CSeq: 2 BYE\r\n\
Content-Length: 0\r\n\r\n"
        );
        let resp = router.handle_bye(&target_bye, "1003").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(200)
        );
        let caller_bye = String::from_utf8(caller_rx.try_recv().unwrap()).unwrap();
        assert!(caller_bye.starts_with("BYE sip:1001@caller-device.invalid"), "实际:\n{}", caller_bye);
        assert!(caller_bye.contains("Call-ID: cid-refer-full\r\n"));
        assert!(caller_bye.contains("From: <sip:1002@example.com>;tag=callee-tag\r\n"));
        assert!(caller_bye.contains("To: <sip:1001@example.com>;tag=caller-tag\r\n"));
        assert!(router.active_calls.read().unwrap().is_empty());
        assert!(router.transferred_legs.read().unwrap().is_empty());
    }

    fn build_transfer_failure_response(
        status_code: u16,
        reason: &str,
        leg_call_id: &str,
        from_tag: &str,
        to_uri: &str,
        to_tag: &str,
    ) -> String {
        format!(
            "SIP/2.0 {status_code} {reason}\r\n\
Via: SIP/2.0/TLS target.invalid;branch=z9hG4bK-fail\r\n\
From: <sip:1001@example.com>;tag={from_tag}\r\n\
To: <{to_uri}>;tag={to_tag}\r\n\
Call-ID: {leg_call_id}\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n"
        )
    }

    /// 修复2：盲转新 leg 的非 2xx ACK 必须复用 INVITE 的 Via branch
    #[tokio::test]
    async fn transfer_non_2xx_ack_reuses_invite_branch() {
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-fail",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45400,
            45402,
        );
        let refer = build_refer(
            "cid-refer-fail",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (resp, leg) = router.handle_refer(&refer, "1002").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(202)
        );
        let leg = leg.unwrap();
        router.begin_refer_transfer(&leg).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let invite = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        let invite_branch = parser::extract_via_branch(&invite).unwrap();
        let local_tag = parser::extract_from_tag(&invite).unwrap();

        let busy = build_transfer_failure_response(
            486,
            "Busy Here",
            &leg,
            &local_tag,
            "sip:1003@example.com",
            "target-tag",
        );
        router.handle_callee_response(&busy).await;

        let ack = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(ack.starts_with("ACK "), "实际:\n{}", ack);
        assert_eq!(
            parser::extract_via_branch(&ack).as_deref(),
            Some(invite_branch.as_str()),
            "非 2xx ACK 必须复用 INVITE branch，实际:\n{}",
            ack
        );
        let notify = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(notify.contains("SIP/2.0 486 Busy Here"));
        assert!(router.pending_transfers.read().unwrap().is_empty());
    }

    /// 修复2：清理尚未应答的盲转 leg 时，CANCEL 必须复用 INVITE 的 Via branch
    #[tokio::test]
    async fn cleanup_pending_transfer_cancel_reuses_invite_branch() {
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-cancel",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45410,
            45412,
        );
        let refer = build_refer(
            "cid-refer-cancel",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (_resp, leg) = router.handle_refer(&refer, "1002").await;
        let leg = leg.unwrap();
        router.begin_refer_transfer(&leg).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let invite = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        let invite_branch = parser::extract_via_branch(&invite).unwrap();

        router.cleanup_call("cid-refer-cancel");

        // cleanup_call 用 tokio::spawn 发送 CANCEL，等待其投递
        let cancel = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            target_rx.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        let cancel = String::from_utf8(cancel).unwrap();
        assert!(cancel.starts_with("CANCEL "), "实际:\n{}", cancel);
        assert_eq!(
            parser::extract_via_branch(&cancel).as_deref(),
            Some(invite_branch.as_str()),
            "CANCEL 必须复用 INVITE branch，实际:\n{}",
            cancel
        );
    }

    /// 修复6：已收到 200 OK 的 leg 在 cleanup 时不能再发送 CANCEL
    #[tokio::test]
    async fn cleanup_answered_transfer_does_not_send_cancel() {
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-answered",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45420,
            45422,
        );
        let refer = build_refer(
            "cid-refer-answered",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (_resp, leg) = router.handle_refer(&refer, "1002").await;
        let leg = leg.unwrap();
        router.begin_refer_transfer(&leg).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let _invite = target_rx.try_recv().unwrap();

        // 模拟 handle_transfer_answered 已收到 200 OK 并标记 answered
        {
            let mut pending = router.pending_transfers.write().unwrap();
            pending.get_mut(&leg).unwrap().answered = true;
        }
        router.cleanup_call("cid-refer-answered");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            target_rx.try_recv().is_err(),
            "已应答的 leg 不应收到 CANCEL"
        );
    }

    /// 修复3+5：转接完成后旧被叫迟到响应被忽略；目标 200 OK 重传时重发 ACK
    #[tokio::test]
    async fn transfer_ignores_old_callee_late_response_and_reacks_retransmit() {
        let (router, caller_tx, mut caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-late",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45430,
            45432,
        );
        let refer = build_refer(
            "cid-refer-late",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (_resp, leg) = router.handle_refer(&refer, "1002").await;
        let leg = leg.unwrap();
        router.begin_refer_transfer(&leg).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let invite = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        let local_tag = parser::extract_from_tag(&invite).unwrap();
        let ok = build_transfer_200_ok(
            &leg,
            &local_tag,
            "sip:1003@example.com",
            "target-tag",
            "sip:1003@target.invalid;transport=tls",
        );
        router.handle_callee_response(&ok).await;
        let _ack = target_rx.try_recv().unwrap();
        let _notify_200 = callee_rx.try_recv().unwrap();
        let _old_bye = callee_rx_drain(&mut callee_rx);

        // 目标重传 200 OK → 应重发 ACK
        router.handle_callee_response(&ok).await;
        let reack = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(reack.starts_with("ACK "), "实际:\n{}", reack);
        assert!(reack.contains(&format!("Call-ID: {}\r\n", leg)));

        // 旧被叫迟到的 200 OK 不应转发给主叫，也不应覆盖新 leg 状态
        let old_ok = build_transfer_200_ok(
            "cid-refer-late",
            "caller-tag",
            "sip:1002@example.com",
            "callee-tag",
            "sip:1002@callee.invalid;transport=tls",
        );
        router.handle_callee_response(&old_ok).await;
        assert!(
            caller_rx.try_recv().is_err(),
            "旧被叫的迟到 200 OK 不应转发给主叫"
        );
        {
            let calls = router.active_calls.read().unwrap();
            let call = calls.get("cid-refer-late").expect("转接通话应保持");
            assert_eq!(call.callee_ext, "1003");
            assert_eq!(call.callee_leg_call_id.as_deref(), Some(leg.as_str()));
        }

        // 旧被叫迟到的失败响应不应拆掉已转接通话
        let old_fail = build_transfer_failure_response(
            486,
            "Busy Here",
            "cid-refer-late",
            "caller-tag",
            "sip:1002@example.com",
            "callee-tag",
        );
        router.handle_callee_response(&old_fail).await;
        assert!(
            router.active_calls.read().unwrap().contains_key("cid-refer-late"),
            "旧被叫迟到 486 不应清理已转接通话"
        );
        router.cleanup_call("cid-refer-late");
    }

    fn callee_rx_drain(
        rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> String {
        String::from_utf8(rx.try_recv().unwrap()).unwrap()
    }

    /// 修复4：转接后由新被叫再次 REFER，NOTIFY 的 To URI 应为当前被叫
    #[tokio::test]
    async fn second_refer_from_transferred_callee_uses_current_callee_to_uri() {
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        let (target2_tx, mut target2_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        register_tls_extension(
            &router,
            "1004",
            "sip:1004@target2.invalid;transport=tls",
            ConnectionSink::Stream(target2_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-twice",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45440,
            45442,
        );
        let refer1 = build_refer(
            "cid-refer-twice",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (_resp, leg1) = router.handle_refer(&refer1, "1002").await;
        let leg1 = leg1.unwrap();
        router.begin_refer_transfer(&leg1).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let invite1 = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        let local_tag1 = parser::extract_from_tag(&invite1).unwrap();
        let ok = build_transfer_200_ok(
            &leg1,
            &local_tag1,
            "sip:1003@example.com",
            "target-tag",
            "sip:1003@target.invalid;transport=tls",
        );
        router.handle_callee_response(&ok).await;
        let _ack = target_rx.try_recv().unwrap();
        let _notify_200 = callee_rx.try_recv().unwrap();
        let _old_bye = callee_rx.try_recv().unwrap();

        // 当前被叫 1003 在新 leg 对话内再次发起 REFER
        let refer2 = build_refer(
            &leg1,
            "1003",
            "target-tag",
            "1001",
            &local_tag1,
            "sip:1004@example.com",
        );
        let (resp, leg2) = router.handle_refer(&refer2, "1003").await;
        assert_eq!(
            parser::extract_status_code(&String::from_utf8(resp).unwrap()),
            Some(202)
        );
        let leg2 = leg2.unwrap();
        router.begin_refer_transfer(&leg2).await;

        let notify = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(notify.starts_with("NOTIFY "), "实际:\n{}", notify);
        assert!(
            notify.contains("To: <sip:1003@example.com>;tag=target-tag\r\n"),
            "NOTIFY 的 To 应为当前被叫 1003，实际:\n{}",
            notify
        );
        assert!(notify.contains(&format!("Call-ID: {}\r\n", leg1)));
        let invite2 = String::from_utf8(target2_rx.try_recv().unwrap()).unwrap();
        assert!(invite2.starts_with("INVITE "), "实际:\n{}", invite2);
        assert!(invite2.contains(&format!("Call-ID: {}\r\n", leg2)));
        router.cleanup_call("cid-refer-twice");
    }

    /// 二次盲转（C 转 D）：旧被叫 C 本身是前一次转接的新 leg，
    /// 挂断 C 的 BYE 必须使用 leg1 的 Call-ID / From tag / To tag / To URI；
    /// 同时重启中继时必须沿用旧中继学习到的主叫 NAT 媒体地址。
    #[tokio::test]
    async fn second_transfer_byes_old_callee_with_its_leg_dialog_and_keeps_caller_addr() {
        let (router, caller_tx, _caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(16);
        let (target2_tx, mut target2_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1004",
            "sip:1004@target2.invalid;transport=tls",
            ConnectionSink::Stream(target2_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-twice-full",
            "1001",
            "caller-tag",
            "1003",
            "target-tag",
            caller_tx,
            target_tx.clone(),
            45460,
            45462,
        );

        // 模拟第一次盲转已完成：当前被叫为 C(1003)，使用 leg1 对话
        let leg1 = "leg1-cid-second-transfer";
        let local_tag1 = "local-tag1";
        {
            let mut calls = router.active_calls.write().unwrap();
            let call = calls.get_mut("cid-refer-twice-full").unwrap();
            call.callee_leg_call_id = Some(leg1.to_string());
            call.callee_leg_local_tag = Some(local_tag1.to_string());
            call.callee_leg_remote_tag = Some("target-tag".to_string());
            call.callee_remote_contact =
                Some("sip:1003@target.invalid;transport=tls".to_string());
            call.relay_started = false;
        }
        router
            .transferred_legs
            .write()
            .unwrap()
            .insert(leg1.to_string(), "cid-refer-twice-full".to_string());

        // 模拟旧中继退出时已学习到主叫 NAT 媒体地址
        let learned_caller: SocketAddr = "127.0.0.1:55555".parse().unwrap();
        let (learned_tx, learned_rx) =
            tokio::sync::oneshot::channel::<crate::media::relay::LearnedAddrs>();
        router
            .media_manager
            .register_completion("cid-refer-twice-full", learned_rx);
        learned_tx.send((Some(learned_caller), None)).unwrap();

        // 第二次盲转 C(1003) -> D(1004)
        let refer2 = build_refer(
            &leg1,
            "1003",
            "target-tag",
            "1001",
            &local_tag1,
            "sip:1004@example.com",
        );
        let (_resp, leg2) = router.handle_refer(&refer2, "1003").await;
        let leg2 = leg2.unwrap();
        router.begin_refer_transfer(&leg2).await;
        let _notify_100_2 = target_rx.try_recv().unwrap();
        let invite2 = String::from_utf8(target2_rx.try_recv().unwrap()).unwrap();
        let local_tag2 = parser::extract_from_tag(&invite2).unwrap();
        // 绑定真实 UDP socket 作为 D 的媒体地址，避免 Windows 下向死端口发包触发 ICMP 重置
        let dummy_media = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dummy_port = dummy_media.local_addr().unwrap().port();
        let ok2 = build_transfer_200_ok(
            &leg2,
            &local_tag2,
            "sip:1004@example.com",
            "target2-tag",
            "sip:1004@target2.invalid;transport=tls",
        )
        .replace("m=audio 40000", &format!("m=audio {}", dummy_port));
        router.handle_callee_response(&ok2).await;
        let _ack2 = target2_rx.try_recv().unwrap();

        // C(1003) 收到 NOTIFY 200 OK 和 BYE
        let notify2 = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(notify2.starts_with("NOTIFY "), "实际:\n{}", notify2);
        assert!(notify2.contains("SIP/2.0 200 OK"));
        assert!(notify2.contains(&format!("Call-ID: {}\r\n", leg1)));
        let bye_c = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(bye_c.starts_with("BYE "), "旧被叫 C 应收到 BYE，实际:\n{}", bye_c);
        assert!(
            bye_c.contains(&format!("Call-ID: {}\r\n", leg1)),
            "BYE 给 C 必须使用 leg1 的 Call-ID，实际:\n{}",
            bye_c
        );
        assert!(
            bye_c.contains(&format!("From: <sip:1001@example.com>;tag={}\r\n", local_tag1)),
            "BYE 给 C 的 From tag 必须为 leg1 的本地 tag，实际:\n{}",
            bye_c
        );
        assert!(
            bye_c.contains("To: <sip:1003@example.com>;tag=target-tag\r\n"),
            "BYE 给 C 的 To 必须为 C 的对话标识，实际:\n{}",
            bye_c
        );

        let calls = router.active_calls.read().unwrap();
        let call = calls.get("cid-refer-twice-full").unwrap();
        assert_eq!(call.callee_ext, "1004");
        assert_eq!(call.callee_leg_call_id.as_deref(), Some(leg2.as_str()));
        assert_eq!(
            call.caller_media_addr,
            Some(learned_caller),
            "重启中继应沿用旧中继学习到的主叫媒体地址"
        );
        drop(calls);
        router
            .media_manager
            .stop_session_and_wait("cid-refer-twice-full")
            .await;
        router.cleanup_call("cid-refer-twice-full");
    }

    /// 修复5：盲转后重启媒体中继失败时通知失败、给三方发 BYE 并清理呼叫
    #[tokio::test]
    async fn transfer_relay_restart_failure_notifies_and_byes_all_parties() {
        // 预先占用端口，使 start_media_relay 绑定失败
        let _hold1 = std::net::UdpSocket::bind("0.0.0.0:45450").unwrap();
        let _hold2 = std::net::UdpSocket::bind("0.0.0.0:45452").unwrap();
        let (router, caller_tx, mut caller_rx, callee_tx, mut callee_rx) =
            test_router_with_sinks();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(8);
        register_tls_extension(
            &router,
            "1001",
            "sip:1001@caller.invalid;transport=tls",
            ConnectionSink::Stream(caller_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1002",
            "sip:1002@callee.invalid;transport=tls",
            ConnectionSink::Stream(callee_tx.clone()),
        );
        register_tls_extension(
            &router,
            "1003",
            "sip:1003@target.invalid;transport=tls",
            ConnectionSink::Stream(target_tx),
        );
        insert_transferable_call(
            &router,
            "cid-refer-norelay",
            "1001",
            "caller-tag",
            "1002",
            "callee-tag",
            caller_tx,
            callee_tx,
            45450,
            45452,
        );
        let refer = build_refer(
            "cid-refer-norelay",
            "1002",
            "callee-tag",
            "1001",
            "caller-tag",
            "sip:1003@example.com",
        );
        let (_resp, leg) = router.handle_refer(&refer, "1002").await;
        let leg = leg.unwrap();
        router.begin_refer_transfer(&leg).await;
        let _notify_100 = callee_rx.try_recv().unwrap();
        let invite = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        let local_tag = parser::extract_from_tag(&invite).unwrap();
        let ok = build_transfer_200_ok(
            &leg,
            &local_tag,
            "sip:1003@example.com",
            "target-tag",
            "sip:1003@target.invalid;transport=tls",
        );
        router.handle_callee_response(&ok).await;

        // 目标先收到 ACK，随后收到 BYE
        let ack = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(ack.starts_with("ACK "), "实际:\n{}", ack);
        let target_bye = String::from_utf8(target_rx.try_recv().unwrap()).unwrap();
        assert!(target_bye.starts_with("BYE "), "实际:\n{}", target_bye);

        // REFER 发起方收到 NOTIFY 500 与 BYE
        let notify_fail = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(
            notify_fail.contains("SIP/2.0 500 Internal Server Error"),
            "实际:\n{}",
            notify_fail
        );
        let old_bye = String::from_utf8(callee_rx.try_recv().unwrap()).unwrap();
        assert!(old_bye.starts_with("BYE "), "实际:\n{}", old_bye);

        // 主叫也收到 BYE
        let caller_bye = String::from_utf8(caller_rx.try_recv().unwrap()).unwrap();
        assert!(caller_bye.starts_with("BYE "), "实际:\n{}", caller_bye);

        assert!(router.active_calls.read().unwrap().is_empty());
        assert!(router.pending_transfers.read().unwrap().is_empty());
        assert!(router.transferred_legs.read().unwrap().is_empty());
        assert!(router.completed_transfers.read().unwrap().is_empty());
    }

    /// answer 缺失的动态 PT rtpmap 必须从原始 offer 恢复，并插入 audio 段内；
    /// 不能伪造 unknown/8000，也不能追加到 video 段末尾。
    #[test]
    fn fill_missing_rtpmap_restores_offer_mapping_inside_audio_section() {
        let offer = concat!(
            "v=0\r\n",
            "m=audio 1000 RTP/SAVP 0 101 102\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=rtpmap:102 opus/48000/2\r\n",
            "m=video 1002 RTP/SAVP 96\r\n",
            "a=rtpmap:96 H264/90000\r\n",
        );
        let answer = concat!(
            "v=0\r\n",
            "m=audio 2000 RTP/SAVP 0 101 102\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "m=video 2002 RTP/SAVP 96\r\n",
            "a=rtpmap:96 H264/90000\r\n",
        );
        let fixed = fill_missing_rtpmap(answer, offer);
        assert!(
            fixed.contains("a=rtpmap:101 telephone-event/8000"),
            "应恢复 101 的真实映射:\n{}",
            fixed
        );
        assert!(
            fixed.contains("a=rtpmap:102 opus/48000/2"),
            "应恢复 102 的真实映射:\n{}",
            fixed
        );
        assert!(!fixed.contains("unknown/8000"), "不应伪造编码:\n{}", fixed);
        let audio_pos = fixed.find("m=audio").unwrap();
        let video_pos = fixed.find("m=video").unwrap();
        let te_pos = fixed.find("a=rtpmap:101").unwrap();
        assert!(
            audio_pos < te_pos && te_pos < video_pos,
            "rtpmap 应位于 audio 段内:\n{}",
            fixed
        );
    }
}
