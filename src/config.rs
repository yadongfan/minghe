//! 配置模块
//!
//! 从 config.toml 加载服务器配置，包括 SIP 服务、分机范围、TLS 证书和媒体中继等设置。

use serde::Deserialize;
use std::collections::HashMap;
use std::net::UdpSocket;

/// 应用程序顶层配置
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    /// SIP 服务器配置
    pub server: ServerConfig,
    /// 分机配置
    pub extensions: ExtensionConfig,
    /// TLS 证书配置
    pub tls: TlsConfig,
    /// 媒体中继配置
    pub media: MediaConfig,
    /// IP 封锁（黑名单）配置
    #[serde(default)]
    pub ip_block: IpBlockConfig,
    /// 分机独立密码（可选，覆盖 default_password）
    #[serde(default)]
    pub passwords: HashMap<String, String>,
    /// 中继路由配置（可选；缺省关闭，保持纯分机 PBX 行为）
    #[serde(default)]
    pub trunk: TrunkConfig,
}

/// SIP 服务器基本配置
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// 监听地址（如 "0.0.0.0"）
    pub listen_addr: String,
    /// SIP TLS 端口（默认 5061）
    pub sip_port: u16,
    /// 服务器域名或 IP 地址
    /// 用于 SIP URI 和 TLS 证书生成
    /// 支持域名（如 "minghe.local"）和 IP 地址（如 "192.168.1.100"）
    pub host: String,
    /// 是否启用明文 UDP 信令（默认 false）
    ///
    /// 启用后仅在 `insecure_extensions` 白名单内的分机允许通过 UDP 注册，
    /// 白名单外分机从 UDP 注册将被拒绝（403）。媒体始终为 SRTP/UDP，不受影响。
    #[serde(default)]
    pub insecure_enabled: bool,
    /// 明文 UDP 信令端口（默认 5060）
    #[serde(default = "default_insecure_port")]
    pub insecure_port: u16,
    /// 允许使用明文 UDP 信令的分机白名单
    ///
    /// `insecure_enabled = true` 时生效；列表为空表示全部拒绝（安全默认）。
    /// 分机号必须是 `range_start` ~ `range_end` 范围内的数字。
    #[serde(default)]
    pub insecure_extensions: Vec<String>,
}

/// 明文 UDP 信令端口默认值（SIP 标准端口）
fn default_insecure_port() -> u16 {
    5060
}

impl ServerConfig {
    /// 判断 host 是否为 IP 地址
    pub fn is_ip_host(&self) -> bool {
        self.host.parse::<std::net::IpAddr>().is_ok()
    }
}

/// 分机号码配置
#[derive(Debug, Clone, Deserialize)]
pub struct ExtensionConfig {
    /// 分机起始号码（含）
    pub range_start: u32,
    /// 分机结束号码（含）
    pub range_end: u32,
    /// 所有分机的默认密码
    pub default_password: String,
}

/// 中继路由配置（可选）
///
/// 不写 `[trunk]` 段、或没有任何有效路由时，中继路由关闭，保持纯分机 PBX 行为。
/// 支持两种写法，不能同时使用：
/// - 多路由：`[[trunk.route]]`
/// - 单路由简写：`[trunk]` 下直接写 `gateway_extension` / `sim_slot` / `route_prefixes`
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TrunkConfig {
    /// 多路由列表（按最长前缀优先匹配）
    #[serde(default)]
    pub route: Vec<TrunkRoute>,
    /// 单路由简写：网关分机号（为空表示关闭中继路由）
    #[serde(default)]
    pub gateway_extension: String,
    /// 单路由简写：固定使用某个 SIM 卡槽（0 起始逻辑卡槽号；不填则用 Android 网关默认 SIM）
    #[serde(default)]
    pub sim_slot: Option<u32>,
    /// 单路由简写：只允许这些前缀走中继（空 = 所有非分机号段的号码都走中继）
    #[serde(default)]
    pub route_prefixes: Vec<String>,
}

/// 一条中继路由
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrunkRoute {
    /// 网关分机号：必须是分机号段内、可正常注册的数字分机
    #[serde(default)]
    pub gateway_extension: String,
    /// 可选：固定使用某个 SIM 卡槽；不填则使用 Android 网关的默认 SIM
    #[serde(default)]
    pub sim_slot: Option<u32>,
    /// 可选：只允许这些前缀走中继；空数组表示所有非分机号段的号码都走中继（兜底）
    #[serde(default)]
    pub route_prefixes: Vec<String>,
}

impl TrunkConfig {
    /// 校验并展开为生效路由表
    ///
    /// - 单路由简写（`[trunk] gateway_extension = ...`）展开为一条路由；
    /// - `gateway_extension` 为空/空白视为关闭（数组条目跳过并告警）；
    /// - 其余非法配置返回错误，由启动流程中止。
    pub fn effective_routes(
        &self,
        range_start: u32,
        range_end: u32,
    ) -> Result<Vec<TrunkRoute>, String> {
        let has_shorthand = !self.gateway_extension.trim().is_empty()
            || self.sim_slot.is_some()
            || !self.route_prefixes.is_empty();
        if !self.route.is_empty() && has_shorthand {
            return Err(
                "trunk 配置冲突: [[trunk.route]] 数组与单路由简写字段（gateway_extension/sim_slot/route_prefixes）不能同时使用"
                    .to_string(),
            );
        }

        let candidates: Vec<TrunkRoute> = if !self.route.is_empty() {
            self.route.clone()
        } else if !self.gateway_extension.trim().is_empty() {
            vec![TrunkRoute {
                gateway_extension: self.gateway_extension.clone(),
                sim_slot: self.sim_slot,
                route_prefixes: self.route_prefixes.clone(),
            }]
        } else {
            if self.sim_slot.is_some() || !self.route_prefixes.is_empty() {
                tracing::warn!(
                    "trunk 未配置 gateway_extension（或为空），中继路由关闭；sim_slot/route_prefixes 将被忽略"
                );
            }
            return Ok(Vec::new());
        };

        let mut routes = Vec::with_capacity(candidates.len());
        let mut seen_prefixes: HashMap<String, String> = HashMap::new();

        for route in candidates {
            let gateway_extension = route.gateway_extension.trim().to_string();
            if gateway_extension.is_empty() {
                tracing::warn!("trunk.route 的 gateway_extension 为空，已忽略该条中继路由");
                continue;
            }
            if !gateway_extension.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "trunk 网关分机 '{}' 格式无效（应为数字分机号）",
                    gateway_extension
                ));
            }
            let ext_num: u32 = gateway_extension.parse().map_err(|_| {
                format!(
                    "trunk 网关分机 '{}' 格式无效（应为数字分机号）",
                    gateway_extension
                )
            })?;
            if ext_num < range_start || ext_num > range_end {
                return Err(format!(
                    "trunk 网关分机 {} 不在分机号段 {}-{} 内，无法注册为中继网关",
                    gateway_extension, range_start, range_end
                ));
            }
            if let Some(slot) = route.sim_slot {
                if slot > i32::MAX as u32 {
                    return Err(format!(
                        "trunk 网关分机 {} 的 sim_slot ({}) 超出范围（应为 0..={}）",
                        gateway_extension,
                        slot,
                        i32::MAX
                    ));
                }
            }
            for prefix in &route.route_prefixes {
                if !is_valid_route_prefix(prefix) {
                    return Err(format!(
                        "trunk 网关分机 {} 的路由前缀 '{}' 无效（应为数字前缀，或 '+' 后跟数字）",
                        gateway_extension, prefix
                    ));
                }
            }

            // 空数组 = 兜底路由，按空前缀参与重复检查
            let prefixes: Vec<String> = if route.route_prefixes.is_empty() {
                vec![String::new()]
            } else {
                route.route_prefixes.clone()
            };
            for prefix in &prefixes {
                if let Some(prev) = seen_prefixes.insert(prefix.clone(), gateway_extension.clone()) {
                    return Err(format!(
                        "trunk 路由前缀 '{}' 重复（网关分机 {} 与 {}），请合并或调整",
                        if prefix.is_empty() {
                            "(兜底)"
                        } else {
                            prefix.as_str()
                        },
                        prev,
                        gateway_extension
                    ));
                }
            }

            routes.push(TrunkRoute {
                gateway_extension,
                sim_slot: route.sim_slot,
                route_prefixes: route.route_prefixes,
            });
        }

        Ok(routes)
    }
}

/// 校验单个路由前缀：纯数字，或 '+' 后跟零个或多个数字（`"+"` 合法）
fn is_valid_route_prefix(prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    match prefix.strip_prefix('+') {
        Some(rest) => rest.bytes().all(|b| b.is_ascii_digit()),
        None => prefix.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// TLS 证书配置
#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    /// 证书文件路径（留空则自动生成自签名证书）
    pub cert_path: String,
    /// 私钥文件路径（留空则自动生成自签名证书）
    pub key_path: String,
    /// TLS 最低协议版本（"1.0"/"1.1"/"1.2"/"1.3"，默认 "1.2"）
    ///
    /// 默认 TLS 1.2。接入 HX4G 等老式网关时，若设备仅支持 TLS 1.0/1.1，
    /// 可下调到 "1.0" 或 "1.1"（会降低安全性，请仅在受信网络中使用）。
    #[serde(default = "default_tls_min_version")]
    pub tls_min_version: String,
}

/// tls_min_version 默认值
fn default_tls_min_version() -> String {
    "1.2".to_string()
}

/// 媒体（RTP）中继配置
#[derive(Debug, Clone, Deserialize)]
pub struct MediaConfig {
    /// RTP 端口范围起始
    pub rtp_port_start: u16,
    /// RTP 端口范围结束
    pub rtp_port_end: u16,
    /// 服务器媒体地址（用于 SDP，留空则自动检测本机 IP）
    pub media_addr: String,
}

/// IP 封锁（黑名单）配置
///
/// 控制注册/认证失败计数与 IP 封锁行为。可完全关闭，也可调整
/// 封锁阈值与统计窗口，无需改代码或重新编译。所有字段均有默认值，
/// 即使完全不写 `[ip_block]` 段也能正常启动。
#[derive(Debug, Clone, Deserialize)]
pub struct IpBlockConfig {
    /// 是否启用 IP 封锁
    ///
    /// - `true`：窗口内累计失败达到阈值后封锁该 IP（默认）。
    /// - `false`：完全关闭封锁与失败计数，所有来源均放行进入认证流程。
    #[serde(default = "default_ip_block_enabled")]
    pub enabled: bool,
    /// 封锁阈值：统计窗口内同一 IP 累计失败达到该次数即被封锁
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    /// 失败计数统计窗口（秒）：窗口外的失败自动过期，避免合法用户被长期累计误伤
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    /// 失败计数表（`failed_ips`）最大条目数，防止攻击者用海量不同 IP 撑爆内存
    #[serde(default = "default_max_failed_ips")]
    pub max_failed_ips: usize,
    /// 封锁表（`blocked_ips`）最大条目数，达到上限后不再新增封锁（内存保护，降级为仅告警）
    #[serde(default = "default_max_blocked_ips")]
    pub max_blocked_ips: usize,
}

impl Default for IpBlockConfig {
    fn default() -> Self {
        Self {
            enabled: default_ip_block_enabled(),
            max_failures: default_max_failures(),
            window_secs: default_window_secs(),
            max_failed_ips: default_max_failed_ips(),
            max_blocked_ips: default_max_blocked_ips(),
        }
    }
}

fn default_ip_block_enabled() -> bool {
    true
}

fn default_max_failures() -> u32 {
    3
}

fn default_window_secs() -> u64 {
    600
}

fn default_max_failed_ips() -> usize {
    100_000
}

fn default_max_blocked_ips() -> usize {
    50_000
}

impl AppConfig {
    /// 从指定路径加载并解析 TOML 配置文件
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("无法读取配置文件 '{}': {}", path, e))?;
        let config: AppConfig =
            toml::from_str(&content).map_err(|e| format!("配置文件解析错误 '{}': {}", path, e))?;
        config.validate()?;
        Ok(config)
    }

    /// 校验配置（启动时调用；测试辅助函数也复用此处，避免校验逻辑分叉）
    pub fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        // 基本校验
        if self.extensions.range_start > self.extensions.range_end {
            return Err(format!(
                "分机范围无效: range_start ({}) > range_end ({})",
                self.extensions.range_start, self.extensions.range_end
            )
            .into());
        }

        if self.server.insecure_enabled && self.server.insecure_port == self.server.sip_port {
            return Err(format!(
                "端口冲突: insecure_port ({}) 与 sip_port ({}) 相同，明文 UDP 与 TLS 不能共用一个端口",
                self.server.insecure_port, self.server.sip_port
            )
            .into());
        }

        if self.media.rtp_port_start > self.media.rtp_port_end {
            return Err(format!(
                "RTP 端口范围无效: rtp_port_start ({}) > rtp_port_end ({})",
                self.media.rtp_port_start, self.media.rtp_port_end
            )
            .into());
        }

        if self.media.rtp_port_start % 2 != 0 {
            return Err("RTP 端口起始必须为偶数（RTP 使用偶数端口，RTCP 使用奇数端口）".into());
        }

        if self.media.media_addr.trim().is_empty() {
            return Err("media_addr 不能为空。请填写客户端可访问的服务器公网或内网 IP，否则接听后可能无声。".into());
        }

        if self.media.media_addr.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "media_addr '{}' 不是有效 IP。请填写 Bria、Linkvil 等客户端可访问的公网或内网 IP。",
                self.media.media_addr
            )
            .into());
        }

// 校验 TLS 最低版本
        match self.tls.tls_min_version.trim() {
            "1.0" | "1.1" | "1.2" | "1.3" => {}
            other => {
                return Err(format!(
                    "tls_min_version '{}' 无效，支持的值: \"1.0\" / \"1.1\" / \"1.2\" / \"1.3\"",
                    other
                )
                .into());
            }
        }

        // 校验 IP 封锁配置
        if self.ip_block.enabled {
            if self.ip_block.max_failures == 0 {
                return Err("ip_block.max_failures 必须大于 0（或设置 ip_block.enabled = false 关闭封锁）".into());
            }
            if self.ip_block.window_secs == 0 {
                return Err("ip_block.window_secs 必须大于 0（或设置 ip_block.enabled = false 关闭封锁）".into());
            }
            if self.ip_block.max_failed_ips == 0 {
                return Err("ip_block.max_failed_ips 必须大于 0（或设置 ip_block.enabled = false 关闭封锁）".into());
            }
            if self.ip_block.max_blocked_ips == 0 {
                return Err("ip_block.max_blocked_ips 必须大于 0（或设置 ip_block.enabled = false 关闭封锁）".into());
            }
        }
        if self.ip_block.enabled {
            tracing::info!(
                "IP 封锁已启用：阈值 {} 次 / {}s 窗口（失败表上限 {}、封锁表上限 {}）",
                self.ip_block.max_failures,
                self.ip_block.window_secs,
                self.ip_block.max_failed_ips,
                self.ip_block.max_blocked_ips
            );
        } else {
            tracing::warn!("IP 封锁已关闭（ip_block.enabled = false），所有来源均可进入认证流程");
        }

        // 校验独立密码中的分机号是否在范围内
        for (ext_str, _) in &self.passwords {
            if let Ok(ext_num) = ext_str.parse::<u32>() {
                if ext_num < self.extensions.range_start || ext_num > self.extensions.range_end
                {
                    tracing::warn!(
                        "密码配置中的分机 {} 不在有效范围 {}-{} 内，将被忽略",
                        ext_str,
                        self.extensions.range_start,
                        self.extensions.range_end
                    );
                }
            } else {
                return Err(
                    format!("密码配置中的分机号 '{}' 格式无效（应为数字）", ext_str).into(),
                );
            }
        }

        if !self.passwords.is_empty() {
            tracing::info!("已加载 {} 个分机独立密码配置", self.passwords.len());
        }

        // 校验明文 UDP 白名单
        if self.server.insecure_enabled {
            for ext in &self.server.insecure_extensions {
                if let Ok(ext_num) = ext.parse::<u32>() {
                    if ext_num < self.extensions.range_start
                        || ext_num > self.extensions.range_end
                    {
                        tracing::warn!(
                            "明文 UDP 白名单中的分机 {} 不在有效范围 {}-{} 内，该分机的 UDP 注册将被拒绝",
                            ext,
                            self.extensions.range_start,
                            self.extensions.range_end
                        );
                    }
                } else {
                    return Err(format!(
                        "明文 UDP 白名单中的分机号 '{}' 格式无效（应为数字）",
                        ext
                    )
                    .into());
                }
            }
            if self.server.insecure_extensions.is_empty() {
                tracing::warn!(
                    "已启用明文 UDP 信令但白名单为空，所有分机的 UDP 注册都将被拒绝（安全默认）"
                );
            } else {
                tracing::info!(
                    "明文 UDP 信令已启用（端口 {}），白名单分机: {}",
                    self.server.insecure_port,
                    self.server.insecure_extensions.join(", ")
                );
            }
        }

        // 校验中继路由配置（可选；未配置时保持纯分机 PBX 行为）
        let trunk_routes = self
            .trunk
            .effective_routes(self.extensions.range_start, self.extensions.range_end)?;
        if trunk_routes.is_empty() {
            tracing::info!("中继路由未配置或已关闭（保持纯分机 PBX 行为）");
        } else {
            for route in &trunk_routes {
                tracing::info!(
                    "中继路由: 网关分机={}, sim_slot={:?}, 前缀={}",
                    route.gateway_extension,
                    route.sim_slot,
                    if route.route_prefixes.is_empty() {
                        "(兜底：所有号段外号码)".to_string()
                    } else {
                        route.route_prefixes.join(", ")
                    }
                );
            }
        }

        Ok(())
    }

    /// 检查给定的分机号码是否在配置的有效范围内
    pub fn is_valid_extension(&self, ext: u32) -> bool {
        ext >= self.extensions.range_start && ext <= self.extensions.range_end
    }

    /// 获取指定分机的密码
    ///
    /// 优先返回 [passwords] 中的独立密码，未配置则返回 default_password
    pub fn get_password(&self, extension: &str) -> &str {
        if let Some(pwd) = self.passwords.get(extension) {
            pwd
        } else {
            &self.extensions.default_password
        }
    }

    /// 获取媒体地址
    ///
    /// 如果配置中 `media_addr` 为空，则自动检测本机 IP 地址。
    pub fn get_media_addr(&self) -> String {
        if !self.media.media_addr.is_empty() {
            return self.media.media_addr.clone();
        }

        // 自动检测本机 IP
        match UdpSocket::bind("0.0.0.0:0") {
            Ok(socket) => {
                if socket.connect("8.8.8.8:80").is_ok() {
                    if let Ok(local_addr) = socket.local_addr() {
                        let ip = local_addr.ip().to_string();
                        tracing::info!("自动检测到本机 IP 地址: {}", ip);
                        return ip;
                    }
                }
                tracing::warn!("无法自动检测本机 IP，使用 127.0.0.1");
                "127.0.0.1".to_string()
            }
            Err(e) => {
                tracing::warn!("无法创建 UDP socket 检测本机 IP: {}，使用 127.0.0.1", e);
                "127.0.0.1".to_string()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_block_config_defaults_match_original_constants() {
        // 缺省值应与原写死常量一致：启用、阈值 3、窗口 600s、失败表 10 万、封锁表 5 万
        let cfg = IpBlockConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.max_failures, 3);
        assert_eq!(cfg.window_secs, 600);
        assert_eq!(cfg.max_failed_ips, 100_000);
        assert_eq!(cfg.max_blocked_ips, 50_000);
    }

    #[test]
    fn ip_block_config_absent_section_uses_defaults() {
        // 配置文件未写 [ip_block] 段时，serde(default) 应回退到默认值
        let toml = r#"
[server]
listen_addr = "0.0.0.0"
sip_port = 5061
host = "minghe.local"

[extensions]
range_start = 1000
range_end = 2000
default_password = "pw"

[tls]
cert_path = ""
key_path = ""

[media]
rtp_port_start = 20000
rtp_port_end = 20020
media_addr = "192.168.1.100"
"#;
        let config: AppConfig = toml::from_str(toml).unwrap();
        assert!(config.ip_block.enabled);
        assert_eq!(config.ip_block.max_failures, 3);
        assert_eq!(config.ip_block.window_secs, 600);
        assert_eq!(config.ip_block.max_failed_ips, 100_000);
        assert_eq!(config.ip_block.max_blocked_ips, 50_000);
    }

    #[test]
    fn ip_block_config_parses_custom_values() {
        let toml = r#"
[server]
listen_addr = "0.0.0.0"
sip_port = 5061
host = "minghe.local"

[extensions]
range_start = 1000
range_end = 2000
default_password = "pw"

[tls]
cert_path = ""
key_path = ""

[media]
rtp_port_start = 20000
rtp_port_end = 20020
media_addr = "192.168.1.100"

[ip_block]
enabled = false
max_failures = 10
window_secs = 120
max_failed_ips = 5000
max_blocked_ips = 2000
"#;
        let config: AppConfig = toml::from_str(toml).unwrap();
        assert!(!config.ip_block.enabled);
        assert_eq!(config.ip_block.max_failures, 10);
        assert_eq!(config.ip_block.window_secs, 120);
        assert_eq!(config.ip_block.max_failed_ips, 5000);
        assert_eq!(config.ip_block.max_blocked_ips, 2000);
    }

    #[test]
    fn load_rejects_zero_max_failures_when_enabled() {
        let toml = r#"
[server]
listen_addr = "0.0.0.0"
sip_port = 5061
host = "minghe.local"

[extensions]
range_start = 1000
range_end = 2000
default_password = "pw"

[tls]
cert_path = ""
key_path = ""

[media]
rtp_port_start = 20000
rtp_port_end = 20020
media_addr = "192.168.1.100"

[ip_block]
enabled = true
max_failures = 0
window_secs = 600
"#;
        let config: Result<AppConfig, Box<dyn std::error::Error>> = AppConfig::load_from_str_for_test(toml);
        assert!(config.is_err(), "启用时 max_failures=0 应被拒绝");
    }

    impl AppConfig {
        /// 测试辅助：从 TOML 字符串加载（绕过文件读取），复用 load 的校验逻辑
        fn load_from_str_for_test(content: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let config: AppConfig = toml::from_str(content)
                .map_err(|e| format!("配置文件解析错误: {}", e))?;
            config.validate()?;
            Ok(config)
        }
    }

    /// 构造带分机号段 1000-2000 的基础配置，用于中继路由测试
    fn base_toml(extra: &str) -> String {
        format!(
            r#"
[server]
listen_addr = "0.0.0.0"
sip_port = 5061
host = "minghe.local"

[extensions]
range_start = 1000
range_end = 2000
default_password = "pw"

[tls]
cert_path = ""
key_path = ""

[media]
rtp_port_start = 20000
rtp_port_end = 20020
media_addr = "192.168.1.100"
{}
"#,
            extra
        )
    }

    #[test]
    fn trunk_absent_disables_trunk_routes() {
        let config = AppConfig::load_from_str_for_test(&base_toml("")).unwrap();
        assert!(config
            .trunk
            .effective_routes(1000, 2000)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn trunk_route_array_parses_multiple_routes() {
        let extra = r#"
[[trunk.route]]
gateway_extension = "1602"
route_prefixes = ["0", "1", "+"]

[[trunk.route]]
gateway_extension = "1603"
route_prefixes = ["13", "15", "18"]
sim_slot = 1
"#;
        let config = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap();
        let routes = config.trunk.effective_routes(1000, 2000).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].gateway_extension, "1602");
        assert_eq!(routes[0].sim_slot, None);
        assert_eq!(routes[0].route_prefixes, vec!["0", "1", "+"]);
        assert_eq!(routes[1].gateway_extension, "1603");
        assert_eq!(routes[1].sim_slot, Some(1));
        assert_eq!(routes[1].route_prefixes, vec!["13", "15", "18"]);
    }

    #[test]
    fn trunk_shorthand_parses_single_route_and_sim_slot_zero() {
        let extra = r#"
[trunk]
gateway_extension = "1602"
sim_slot = 0
route_prefixes = ["0", "1", "+"]
"#;
        let config = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap();
        let routes = config.trunk.effective_routes(1000, 2000).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_extension, "1602");
        assert_eq!(routes[0].sim_slot, Some(0));
        assert_eq!(routes[0].route_prefixes, vec!["0", "1", "+"]);
    }

    #[test]
    fn trunk_shorthand_with_empty_gateway_extension_disables() {
        let extra = r#"
[trunk]
gateway_extension = ""
route_prefixes = ["0", "1", "+"]
"#;
        let config = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap();
        assert!(config
            .trunk
            .effective_routes(1000, 2000)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn trunk_route_array_and_shorthand_conflict_is_rejected() {
        let extra = r#"
[trunk]
gateway_extension = "1602"

[[trunk.route]]
gateway_extension = "1603"
route_prefixes = ["13"]
"#;
        // [trunk] 简写字段与 [[trunk.route]] 数组不能同时使用
        let toml = base_toml(extra);
        let err = AppConfig::load_from_str_for_test(&toml).unwrap_err();
        assert!(
            err.to_string().contains("不能同时使用"),
            "应报配置冲突，实际: {}",
            err
        );
    }

    #[test]
    fn trunk_rejects_gateway_extension_outside_range_or_non_numeric() {
        let extra_out = r#"
[trunk]
gateway_extension = "602"
route_prefixes = ["0"]
"#;
        let err = AppConfig::load_from_str_for_test(&base_toml(extra_out)).unwrap_err();
        assert!(
            err.to_string().contains("不在分机号段"),
            "号段外网关分机应被拒绝，实际: {}",
            err
        );

        let extra_bad = r#"
[trunk]
gateway_extension = "android-gw"
"#;
        let err = AppConfig::load_from_str_for_test(&base_toml(extra_bad)).unwrap_err();
        assert!(
            err.to_string().contains("格式无效"),
            "非数字网关分机应被拒绝，实际: {}",
            err
        );
    }

    #[test]
    fn trunk_rejects_invalid_prefixes() {
        for bad in ["", "12a", "+86x", "++1", "*", "#", "1+2", " 1"] {
            let extra = format!(
                r#"
[trunk]
gateway_extension = "1602"
route_prefixes = ["{}"]
"#,
                bad
            );
            let err = AppConfig::load_from_str_for_test(&base_toml(&extra))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("路由前缀"),
                "前缀 '{}' 应被拒绝，实际: {}",
                bad,
                err
            );
        }
    }

    #[test]
    fn trunk_rejects_duplicate_prefix_and_duplicate_catch_all() {
        let extra_dup = r#"
[[trunk.route]]
gateway_extension = "1602"
route_prefixes = ["1"]

[[trunk.route]]
gateway_extension = "1603"
route_prefixes = ["1"]
"#;
        let err = AppConfig::load_from_str_for_test(&base_toml(extra_dup)).unwrap_err();
        assert!(err.to_string().contains("重复"), "实际: {}", err);

        let extra_catch_all = r#"
[[trunk.route]]
gateway_extension = "1602"
route_prefixes = []

[[trunk.route]]
gateway_extension = "1603"
route_prefixes = []
"#;
        let err = AppConfig::load_from_str_for_test(&base_toml(extra_catch_all)).unwrap_err();
        assert!(err.to_string().contains("重复"), "实际: {}", err);
    }

    #[test]
    fn trunk_allows_same_gateway_with_multiple_routes() {
        let extra = r#"
[[trunk.route]]
gateway_extension = "1602"
route_prefixes = ["0", "1"]

[[trunk.route]]
gateway_extension = "1602"
route_prefixes = ["13"]
sim_slot = 1
"#;
        let config = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap();
        let routes = config.trunk.effective_routes(1000, 2000).unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|r| r.gateway_extension == "1602"));
    }

    #[test]
    fn trunk_rejects_sim_slot_out_of_int_range() {
        let extra = r#"
[trunk]
gateway_extension = "1602"
sim_slot = 2147483648
"#;
        let err = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap_err();
        assert!(
            err.to_string().contains("sim_slot"),
            "超界 sim_slot 应被拒绝，实际: {}",
            err
        );

        let extra_ok = r#"
[trunk]
gateway_extension = "1602"
sim_slot = 2147483647
"#;
        assert!(AppConfig::load_from_str_for_test(&base_toml(extra_ok)).is_ok());
    }

    #[test]
    fn trunk_unknown_field_is_rejected() {
        let extra = r#"
[trunk]
gateway_extension = "1602"
route_prefix = ["0"]
"#;
        let err = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap_err();
        assert!(
            err.to_string().contains("route_prefix"),
            "未知字段应被拒绝，实际: {}",
            err
        );
    }

    #[test]
    fn trunk_route_entry_with_empty_gateway_extension_is_skipped() {
        let extra = r#"
[[trunk.route]]
gateway_extension = ""
route_prefixes = ["0"]

[[trunk.route]]
gateway_extension = "1602"
route_prefixes = ["1"]
"#;
        let config = AppConfig::load_from_str_for_test(&base_toml(extra)).unwrap();
        let routes = config.trunk.effective_routes(1000, 2000).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_extension, "1602");
    }
}
