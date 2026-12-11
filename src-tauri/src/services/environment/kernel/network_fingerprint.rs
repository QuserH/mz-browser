use crate::infrastructure::{
    proxy::{client::build_proxy_client, detector, types::IpInfo},
    runtime::FingerprintConfig,
};
use serde_json::Value;
use std::collections::HashSet;

use super::{
    language::infer_language_from_country_code,
    types::{ProxyConfig, TIMEZONE_DETECTION_TIMEOUT_SECS},
};

fn automatic(value: &Option<String>) -> bool {
    value
        .as_deref()
        .is_none_or(|value| value.trim().is_empty() || value.trim().eq_ignore_ascii_case("ip"))
}

fn automatic_geolocation(config: &FingerprintConfig) -> bool {
    config
        .geolocation
        .as_deref()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("ip"))
}

/// Windows 自带的中文字体。前端创建环境时为了不给西文身份塞中文字体，
/// 字体白名单默认不包含它们；当语言解析成中文（通常来自出口国家）时，
/// 在启动前补回白名单，否则页面用宽度探测会看到一个"没有正黑体/雅黑"的 Windows。
const CHINESE_WINDOWS_FONTS: &[&str] = &[
    "Microsoft YaHei",
    "Microsoft YaHei UI",
    "微软雅黑",
    "SimSun",
    "宋体",
    "NSimSun",
    "新宋体",
    "SimHei",
    "黑体",
    "KaiTi",
    "楷体",
    "FangSong",
    "仿宋",
    "DengXian",
    "等线",
    "Microsoft JhengHei",
    "Microsoft JhengHei UI",
    "微软正黑体",
    "MingLiU",
    "PMingLiU",
    "DFKai-SB",
];

fn is_chinese_language(language: Option<&str>) -> bool {
    language.is_some_and(|language| {
        let language = language.trim().to_ascii_lowercase();
        language == "zh" || language.starts_with("zh-") || language.starts_with("zh_")
    })
}

/// 语言是中文（通常由出口国家推断）时，确保字体白名单里有中文 Windows 字体。
/// `fonts` 为空或 mode=system 表示不限制字体，这时什么都不用做。
fn ensure_chinese_fonts(config: &mut FingerprintConfig) {
    // 这些是 Windows 的字体名；macOS / Linux 身份有自己的字体列表。
    if matches!(config.platform.as_deref(), Some("macOS") | Some("Linux")) {
        return;
    }
    let language = config
        .language
        .as_deref()
        .or(config.interface_language.as_deref());
    if !is_chinese_language(language) {
        return;
    }
    let Some(Value::Object(font_list)) = config.font_list.as_mut() else {
        return;
    };
    if font_list.get("mode").and_then(Value::as_str) == Some("system") {
        return;
    }
    let Some(Value::Array(fonts)) = font_list.get_mut("fonts") else {
        return;
    };
    // 空数组 = 不限制字体，不能把它变成只含中文字体的白名单。
    if fonts.is_empty() {
        return;
    }
    let mut known: HashSet<String> = fonts
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_lowercase)
        .collect();
    for font in CHINESE_WINDOWS_FONTS {
        if known.insert(font.to_lowercase()) {
            fonts.push(Value::String((*font).to_string()));
        }
    }
    font_list.insert("includeChinese".into(), Value::Bool(true));
}

/// 提前做好的出口检测结果（启动时和内核校验同时做）
pub(crate) type ExitProbe = Result<IpInfo, String>;

/// 语言、时区、定位里有没有“基于 IP”的项
fn needs_network_info(config: &FingerprintConfig) -> bool {
    automatic(&config.language)
        || config
            .interface_language
            .as_deref()
            .is_some_and(|value| value.trim().is_empty() || value.trim().eq_ignore_ascii_case("ip"))
        || automatic(&config.timezone)
        || automatic_geolocation(config)
}

/// 这次启动要不要出口检测：有“基于 IP”的项，或 WebRTC 选了“替换”（Firefox 要把出口 IP 写进候选）
pub(crate) fn needs_exit_probe(config: &FingerprintConfig) -> bool {
    needs_network_info(config) || config.webrtc.as_deref() == Some("replace")
}

/// 启动时提前做出口检测，和内核校验/下载同时进行；结果交给 [`resolve_network_fingerprint`]
pub(crate) async fn prefetch_exit(proxy: Option<&ProxyConfig>) -> ExitProbe {
    detect_exit(proxy).await
}

async fn exit_info(proxy: Option<&ProxyConfig>, prefetched: &mut Option<ExitProbe>) -> ExitProbe {
    match prefetched.take() {
        Some(result) => result,
        None => detect_exit(proxy).await,
    }
}

/// 按需解析语言、时区和定位；做了出口检测时返回检测到的出口 IP。
/// `prefetched` 是提前做好的检测结果（有就直接用，用过即清空），没有才现在检测。
pub(super) async fn resolve_network_fingerprint(
    config: &mut FingerprintConfig,
    proxy: Option<&ProxyConfig>,
    prefetched: &mut Option<ExitProbe>,
) -> Result<Option<String>, String> {
    if !needs_network_info(config) {
        if config.interface_language.is_none() {
            config.interface_language = config.language.clone();
        }
        ensure_chinese_fonts(config);
        return Ok(None);
    }

    let info = exit_info(proxy, prefetched).await?;
    apply_network_info(config, &info)?;
    // 语言可能是刚从出口国家推断出来的；中文身份补回中文字体白名单。
    ensure_chinese_fonts(config);
    Ok(Some(info.ip.trim().to_string()).filter(|ip| !ip.is_empty()))
}

/// 出口 IP（WebRTC 选“替换”时要写进候选地址）。
pub(super) async fn detect_exit_ip(
    proxy: Option<&ProxyConfig>,
    prefetched: &mut Option<ExitProbe>,
) -> Result<String, String> {
    let info = exit_info(proxy, prefetched).await?;
    Some(info.ip.trim().to_string())
        .filter(|ip| !ip.is_empty())
        .ok_or_else(|| "出口检测缺少 IP，已阻止启动".to_string())
}

async fn detect_exit(proxy: Option<&ProxyConfig>) -> Result<IpInfo, String> {
    // One GeoIP response supplies all automatic fields. A configured proxy is
    // mandatory for this request; no fallback to another network exit is allowed.
    let detected = if let Some(proxy) = proxy {
        let client = build_proxy_client(
            &proxy.to_infrastructure_proxy_config(),
            Some(TIMEZONE_DETECTION_TIMEOUT_SECS),
        )
        .map_err(|_| "代理检测客户端初始化失败，已阻止启动；未回退直连".to_string())?;
        detector::detect_ip_with_timeout(client, TIMEZONE_DETECTION_TIMEOUT_SECS).await
    } else {
        detector::detect_with_system_proxy(TIMEZONE_DETECTION_TIMEOUT_SECS).await
    };
    if !detected.success {
        return Err(
            "出口地区检测失败，已阻止启动；请检查代理或明确设置语言、时区和定位".to_string(),
        );
    }
    detected.ip_info.ok_or_else(|| "出口地区检测缺少结果，已阻止启动".to_string())
}

fn apply_network_info(config: &mut FingerprintConfig, info: &IpInfo) -> Result<(), String> {
    // Commit only after every requested field has been resolved successfully.
    let mut resolved = config.clone();
    if automatic(&resolved.language) {
        resolved.language = Some(
            infer_language_from_country_code(&info.country_code)
                .ok_or("无法从出口国家推断语言，请明确选择语言；已阻止启动")?,
        );
    }
    if resolved.interface_language.is_none() {
        resolved.interface_language = resolved.language.clone();
    } else if automatic(&resolved.interface_language) {
        resolved.interface_language = Some(
            infer_language_from_country_code(&info.country_code)
                .ok_or("无法从出口国家推断界面语言，请明确选择语言；已阻止启动")?,
        );
    }
    if automatic(&resolved.timezone) {
        let timezone = info.timezone.trim();
        if timezone.is_empty() || timezone.eq_ignore_ascii_case("ip") {
            return Err("出口检测缺少时区，请明确设置时区；已阻止启动".to_string());
        }
        resolved.timezone = Some(timezone.to_string());
    }
    if automatic_geolocation(&resolved) {
        let latitude: f64 =
            info.latitude.trim().parse().map_err(|_| "出口检测缺少有效纬度，已阻止启动")?;
        let longitude: f64 =
            info.longitude.trim().parse().map_err(|_| "出口检测缺少有效经度，已阻止启动")?;
        if !latitude.is_finite()
            || !longitude.is_finite()
            || !(-90.0..=90.0).contains(&latitude)
            || !(-180.0..=180.0).contains(&longitude)
        {
            return Err("出口定位坐标越界，已阻止启动".to_string());
        }
        resolved.geolocation = Some(format!("{latitude},{longitude}"));
    }
    *config = resolved;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> FingerprintConfig {
        serde_json::from_value(serde_json::json!({
            "language": "ip", "interface_language": "ip", "timezone": "ip", "geolocation": "ip"
        }))
        .unwrap()
    }

    fn info(country: &str, timezone: &str) -> IpInfo {
        serde_json::from_value(serde_json::json!({
            "ip": "203.0.113.1", "country_code": country, "timezone": timezone,
            "latitude": "0", "longitude": "0"
        }))
        .unwrap()
    }

    #[test]
    fn automatic_fields_use_the_same_exit_and_accept_zero_coordinates() {
        for (country, timezone, language) in [
            ("US", "America/New_York", "en-US"),
            ("GB", "Europe/London", "en-GB"),
            ("JP", "Asia/Tokyo", "ja-JP"),
            ("FR", "Europe/Paris", "fr-FR"),
        ] {
            let mut config = config();
            apply_network_info(&mut config, &info(country, timezone)).unwrap();
            assert_eq!(config.language.as_deref(), Some(language));
            assert_eq!(config.interface_language.as_deref(), Some(language));
            assert_eq!(config.timezone.as_deref(), Some(timezone));
            assert_eq!(config.geolocation.as_deref(), Some("0,0"));
        }
    }

    #[test]
    fn incomplete_results_do_not_partially_mutate_configuration() {
        let mut config = config();
        assert!(apply_network_info(&mut config, &info("US", "")).is_err());
        assert_eq!(config.language.as_deref(), Some("ip"));
        assert!(apply_network_info(&mut config, &info("unknown", "UTC")).is_err());
        let mut invalid = info("US", "UTC");
        invalid.latitude = "NaN".into();
        assert!(apply_network_info(&mut config, &invalid).is_err());
        invalid.latitude = "91".into();
        assert!(apply_network_info(&mut config, &invalid).is_err());
    }

    #[tokio::test]
    async fn explicit_configuration_does_not_require_a_network_probe() {
        let mut config = config();
        config.language = Some("fr-FR".into());
        config.interface_language = Some("en-GB".into());
        config.timezone = Some("Europe/Paris".into());
        config.geolocation = None;
        resolve_network_fingerprint(&mut config, None, &mut None).await.unwrap();
        assert_eq!(config.interface_language.as_deref(), Some("en-GB"));
    }

    #[tokio::test]
    async fn missing_interface_language_inherits_an_explicit_language_without_network_access() {
        let mut config = config();
        config.language = Some("fr-FR".into());
        config.interface_language = None;
        config.timezone = Some("Europe/Paris".into());
        config.geolocation = None;
        resolve_network_fingerprint(&mut config, None, &mut None).await.unwrap();
        assert_eq!(config.interface_language.as_deref(), Some("fr-FR"));
    }

    #[tokio::test]
    async fn a_prefetched_exit_result_is_used_without_a_new_probe() {
        // 代理指向一个不存在的端口：如果还去检测就会失败
        let proxy = ProxyConfig {
            host: "127.0.0.1".into(),
            port: 9,
            proxy_type: "socks5".into(),
            username: None,
            password: None,
        };
        let mut config = config();
        config.language = Some("ip".into());
        config.timezone = Some("ip".into());
        let mut prefetched = Some(Ok(info("DE", "Europe/Berlin")));
        let ip = resolve_network_fingerprint(&mut config, Some(&proxy), &mut prefetched).await.unwrap();
        assert!(prefetched.is_none(), "the prefetched result is consumed");
        assert_eq!(config.timezone.as_deref(), Some("Europe/Berlin"));
        assert!(ip.is_some());
    }

    #[tokio::test]
    async fn a_failed_prefetch_blocks_the_launch_only_when_network_info_is_needed() {
        let mut needed = config();
        needed.timezone = Some("ip".into());
        let mut failed = Some(Err("代理不可用".to_string()));
        assert!(resolve_network_fingerprint(&mut needed, None, &mut failed).await.is_err());

        let mut explicit = config();
        explicit.language = Some("fr-FR".into());
        explicit.interface_language = Some("fr-FR".into());
        explicit.timezone = Some("Europe/Paris".into());
        explicit.geolocation = None;
        let mut failed = Some(Err("代理不可用".to_string()));
        assert!(resolve_network_fingerprint(&mut explicit, None, &mut failed).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_taiwan_exit_resolves_chinese_language_and_adds_chinese_fonts() {
        // 代理指向一个不存在的端口：使用预取结果，不再发起检测
        let proxy = ProxyConfig {
            host: "127.0.0.1".into(),
            port: 9,
            proxy_type: "socks5".into(),
            username: None,
            password: None,
        };
        let mut config = config();
        config.font_list = Some(serde_json::json!({
            "mode": "random",
            "fonts": ["Arial"],
            "includeChinese": false
        }));
        let mut prefetched = Some(Ok(info("TW", "Asia/Taipei")));
        resolve_network_fingerprint(&mut config, Some(&proxy), &mut prefetched)
            .await
            .unwrap();
        assert_eq!(config.language.as_deref(), Some("zh-TW"));
        let fonts = config.font_list.unwrap()["fonts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        assert!(fonts.iter().any(|font| font == "Microsoft JhengHei"));
    }

    #[test]
    fn chinese_language_adds_chinese_fonts_to_the_whitelist() {
        let mut config: FingerprintConfig = serde_json::from_value(serde_json::json!({
            "language": "zh-TW",
            "font_list": {
                "mode": "random",
                "fonts": ["Arial", "Segoe UI"],
                "includeChinese": false
            }
        }))
        .unwrap();
        ensure_chinese_fonts(&mut config);
        let font_list = config.font_list.unwrap();
        assert_eq!(font_list["includeChinese"], serde_json::json!(true));
        let fonts = font_list["fonts"].as_array().unwrap();
        assert!(fonts
            .iter()
            .any(|font| font.as_str() == Some("Microsoft JhengHei")));
        assert!(fonts
            .iter()
            .any(|font| font.as_str() == Some("Microsoft YaHei")));
        assert_eq!(
            fonts
                .iter()
                .filter(|font| font.as_str() == Some("Arial"))
                .count(),
            1,
            "existing fonts must not be duplicated"
        );
    }

    #[test]
    fn non_chinese_language_keeps_the_font_list_unchanged() {
        let original = serde_json::json!({
            "language": "en-US",
            "font_list": {"mode": "random", "fonts": ["Arial"], "includeChinese": false}
        });
        let mut config: FingerprintConfig = serde_json::from_value(original.clone()).unwrap();
        ensure_chinese_fonts(&mut config);
        assert_eq!(config.font_list.unwrap(), original["font_list"]);
    }

    #[test]
    fn macos_identity_is_not_given_windows_chinese_fonts() {
        let original = serde_json::json!({
            "language": "zh-TW",
            "platform": "macOS",
            "font_list": {"mode": "random", "fonts": ["Arial"], "includeChinese": false}
        });
        let mut config: FingerprintConfig = serde_json::from_value(original.clone()).unwrap();
        ensure_chinese_fonts(&mut config);
        assert_eq!(config.font_list.unwrap(), original["font_list"]);
    }

    #[test]
    fn an_empty_font_list_is_not_turned_into_a_chinese_only_whitelist() {
        let mut config: FingerprintConfig = serde_json::from_value(serde_json::json!({
            "language": "zh-CN",
            "font_list": {"mode": "random", "fonts": [], "includeChinese": false}
        }))
        .unwrap();
        ensure_chinese_fonts(&mut config);
        let font_list = config.font_list.unwrap();
        assert_eq!(font_list["fonts"], serde_json::json!([]));
        assert_eq!(font_list["includeChinese"], serde_json::json!(false));
    }
}
