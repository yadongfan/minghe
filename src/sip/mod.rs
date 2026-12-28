//! SIP 协议模块
//!
//! 包含 SIP 信令服务器的所有核心组件：
//! - `server`: TLS SIP 服务器主循环（可选明文 UDP）
//! - `parser`: SIP 消息解析与构建
//! - `registrar`: 注册服务与 Digest 认证
//! - `router`: 呼叫路由（INVITE/BYE/CANCEL/ACK）
//! - `message`: 即时消息服务（MESSAGE 在线转发与离线补投）
//! - `transaction`: 事务管理
//! - `transport`: 信令传输抽象（TLS/UDP 与统一发送出口）
//! - `trunk`: 中继路由判定（可选：号段外号码转发到 Android 语音网关）

pub mod message;
pub mod parser;
pub mod registrar;
pub mod router;
pub mod server;
pub mod transaction;
pub mod transport;
pub mod trunk;
