//! 中继路由判定
//!
//! 纯函数集合，供路由器的 INVITE 与 MESSAGE 处理使用：
//! - 已注册分机（含网关分机本身）走原分机路径；
//! - 分机号段内但未注册 → 仍返回 404，不会误拨到蜂窝；
//! - 分机号段外且命中 `route_prefixes` → 转发给对应网关分机，并注入
//!   `X-VSA-Dial`（可选 `X-VSA-SIMSLOT`），由 Android 网关 App 拨蜂窝。

use crate::config::TrunkRoute;

/// 中继路由命中结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrunkDecision {
    /// 命中路由，转发给该网关分机
    Forward {
        /// 网关分机号
        gateway_extension: String,
        /// 可选 SIM 卡槽（不填则不发送 X-VSA-SIMSLOT）
        sim_slot: Option<u32>,
    },
    /// 命中路由但网关分机就是主叫自身（防环路，返回 480）
    Loop {
        /// 网关分机号
        gateway_extension: String,
    },
}

/// 判断号码是否为“规范分机号”：纯数字、无前导零（`"0"` 除外）、且数值在分机号段内。
///
/// 前导零号码（如 `01000`）不视为分机号，避免被误判为号段内的 `1000`
/// 从而吞掉本该走中继的拨号。
pub fn is_extension_number(number: &str, range_start: u32, range_end: u32) -> bool {
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if number.len() > 1 && number.starts_with('0') {
        return false;
    }
    match number.parse::<u32>() {
        Ok(n) => n >= range_start && n <= range_end,
        Err(_) => false,
    }
}

/// 判断号码是否为可拨号码：可选前导 `+` 后跟至少一位数字。
pub fn is_dialable_number(number: &str) -> bool {
    let digits = number.strip_prefix('+').unwrap_or(number);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// 前缀匹配：返回最长匹配前缀对应的路由。
///
/// - 空 `route_prefixes` 视为兜底（空前缀），优先级最低；
/// - 多个路由配置了相同前缀会在启动校验阶段被拒绝；这里按“最长前缀、
///   同长度先配置者”处理，保证结果确定。
pub fn match_route<'a>(number: &str, routes: &'a [TrunkRoute]) -> Option<&'a TrunkRoute> {
    if !is_dialable_number(number) {
        return None;
    }

    let mut best: Option<(&TrunkRoute, usize)> = None;
    for route in routes {
        if route.route_prefixes.is_empty() {
            // 兜底路由：空前缀；仅当当前没有更具体匹配时采用
            if best.is_none() {
                best = Some((route, 0));
            }
            continue;
        }
        for prefix in &route.route_prefixes {
            if number.starts_with(prefix.as_str()) {
                let len = prefix.len();
                if best.map_or(true, |(_, best_len)| len > best_len) {
                    best = Some((route, len));
                }
            }
        }
    }

    best.map(|(route, _)| route)
}

/// 完整判定：命中哪条路由，以及是否构成环路（主叫 == 网关分机）。
pub fn decide(callee: &str, caller: &str, routes: &[TrunkRoute]) -> Option<TrunkDecision> {
    let route = match_route(callee, routes)?;
    if route.gateway_extension == caller {
        Some(TrunkDecision::Loop {
            gateway_extension: route.gateway_extension.clone(),
        })
    } else {
        Some(TrunkDecision::Forward {
            gateway_extension: route.gateway_extension.clone(),
            sim_slot: route.sim_slot,
        })
    }
}

/// 生成中继 INVITE 需要注入的 `X-VSA-*` 头。
///
/// `X-VSA-Dial` 原样透传被叫号码（含前导 `+`，不做规范化）；
/// 仅在配置了 `sim_slot` 时追加 `X-VSA-SIMSLOT`。
pub fn trunk_headers(callee: &str, sim_slot: Option<u32>) -> Vec<(&'static str, String)> {
    let mut headers = vec![("X-VSA-Dial", callee.to_string())];
    if let Some(slot) = sim_slot {
        headers.push(("X-VSA-SIMSLOT", slot.to_string()));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(gateway: &str, prefixes: &[&str], sim_slot: Option<u32>) -> TrunkRoute {
        TrunkRoute {
            gateway_extension: gateway.to_string(),
            sim_slot,
            route_prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn extension_number_is_canonical_digits_within_range() {
        assert!(is_extension_number("1000", 1000, 2000));
        assert!(is_extension_number("2000", 1000, 2000));
        assert!(!is_extension_number("999", 1000, 2000));
        assert!(!is_extension_number("2001", 1000, 2000));
        assert!(
            !is_extension_number("01000", 1000, 2000),
            "前导零不算分机号"
        );
        assert!(!is_extension_number("0", 1000, 2000));
        assert!(!is_extension_number("", 1000, 2000));
        assert!(!is_extension_number("+1000", 1000, 2000));
        assert!(!is_extension_number("1a00", 1000, 2000));
        assert!(!is_extension_number("99999999999999999999", 1000, 2000));
    }

    #[test]
    fn dialable_number_requires_digits_with_optional_plus() {
        assert!(is_dialable_number("13800138000"));
        assert!(is_dialable_number("+8613800138000"));
        assert!(!is_dialable_number(""));
        assert!(!is_dialable_number("+"));
        assert!(!is_dialable_number("12+3"));
        assert!(!is_dialable_number("138 0013"));
        assert!(!is_dialable_number("*100#"));
        assert!(!is_dialable_number("abc"));
    }

    #[test]
    fn longest_prefix_wins_and_catch_all_has_lowest_priority() {
        let routes = vec![
            route("1602", &[], None),              // 兜底
            route("1603", &["1"], None),           // 前缀 1
            route("1604", &["13", "15"], Some(1)), // 前缀 13 / 15
        ];

        let hit = match_route("13800138000", &routes).unwrap();
        assert_eq!(hit.gateway_extension, "1604");
        assert_eq!(hit.sim_slot, Some(1));

        let hit = match_route("18800138000", &routes).unwrap();
        assert_eq!(hit.gateway_extension, "1603");

        let hit = match_route("+8613800138000", &routes).unwrap();
        assert_eq!(hit.gateway_extension, "1602", "未命中具体前缀时落到兜底");
    }

    #[test]
    fn plus_prefix_matches_international_dial() {
        let routes = vec![
            route("1602", &["0", "1", "+"], None),
            route("1603", &["+86"], Some(0)),
        ];
        let hit = match_route("+8613800138000", &routes).unwrap();
        assert_eq!(hit.gateway_extension, "1603");

        let hit = match_route("+447700900000", &routes).unwrap();
        assert_eq!(hit.gateway_extension, "1602");
    }

    #[test]
    fn non_dialable_number_never_matches_even_with_catch_all() {
        let routes = vec![route("1602", &[], None)];
        assert!(match_route("", &routes).is_none());
        assert!(match_route("abc", &routes).is_none());
        assert!(match_route("1*2", &routes).is_none());
    }

    #[test]
    fn decide_detects_loop_when_caller_is_gateway_extension() {
        let routes = vec![route("1602", &["1"], None)];
        assert_eq!(
            decide("13800138000", "1602", &routes),
            Some(TrunkDecision::Loop {
                gateway_extension: "1602".to_string()
            })
        );
        assert_eq!(
            decide("13800138000", "1001", &routes),
            Some(TrunkDecision::Forward {
                gateway_extension: "1602".to_string(),
                sim_slot: None
            })
        );
        // 未命中任何前缀 → 不进入中继判定
        assert_eq!(decide("2002", "1001", &routes), None);
    }

    #[test]
    fn trunk_headers_pass_through_callee_and_optional_sim_slot() {
        let headers = trunk_headers("+8613800138000", None);
        assert_eq!(headers, vec![("X-VSA-Dial", "+8613800138000".to_string())]);

        let headers = trunk_headers("13800138000", Some(0));
        assert_eq!(
            headers,
            vec![
                ("X-VSA-Dial", "13800138000".to_string()),
                ("X-VSA-SIMSLOT", "0".to_string()),
            ]
        );
    }
}
