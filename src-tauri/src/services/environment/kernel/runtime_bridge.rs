use std::collections::HashMap;
use std::path::PathBuf;
use std::{fs, io::Write};

use futures::future::try_join_all;
use tauri::AppHandle;

use crate::app::context::AppContext;
use crate::core::error::Result;
use crate::domain::environment::{EnvironmentStatus, KernelEngine};
use crate::infrastructure::runtime::{
    AccountConfig, CookieGroup, EnvironmentCommandRequest, EnvironmentCommandResponse,
    EnvironmentStartRequest, FingerprintConfig, WindowBoundsRequest,
};

use super::extension;
use super::network_fingerprint::{detect_exit_ip, resolve_network_fingerprint, ExitProbe};
use super::types::{
    AccountInfo, BatchLaunchRequest, BatchLaunchResult, CdpEndpointResponse, KernelStatusEmitter,
    ProxyConfig, RpaTabCloseResult, RpaTabSelection, RpaTabsSnapshot,
};
use super::utils::emit_status;

pub async fn launch_environment(
    app: AppHandle,
    exe_path: String,
    engine: KernelEngine,
    env_uuid: String,
    cache_path: String,
    cookies: Option<Vec<super::types::CookieGroup>>,
    urls: Option<Vec<String>>,
    proxy: Option<ProxyConfig>,
    fingerprint_config: Option<FingerprintConfig>,
    accounts: Option<Vec<AccountInfo>>,
    extensions: Option<Vec<super::types::ExtensionInfo>>,
    exit_probe: Option<ExitProbe>,
    status_emitter: Option<KernelStatusEmitter>,
) -> Result<()> {
    let env_id = env_uuid.trim().to_string();
    let request = match prepare_start_request(
        app,
        exe_path,
        engine,
        env_uuid,
        cache_path,
        cookies,
        urls,
        proxy,
        fingerprint_config,
        accounts,
        extensions,
        exit_probe,
        status_emitter.clone(),
    )
    .await
    {
        Ok(request) => request,
        Err(error) => {
            mark_launch_error(&env_id, status_emitter.as_ref(), &error.to_string()).await;
            return Err(error);
        }
    };

    let response = match AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::StartEnvironment { request })
        .await
    {
        Ok(response) => response,
        Err(error) => {
            mark_launch_error(&env_id, status_emitter.as_ref(), &error.to_string()).await;
            return Err(error);
        }
    };

    match response {
        EnvironmentCommandResponse::Ack | EnvironmentCommandResponse::Started { .. } => Ok(()),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn batch_launch_environments(
    app: AppHandle,
    launch_requests: Vec<BatchLaunchRequest>,
    status_emitter: Option<KernelStatusEmitter>,
) -> Result<Vec<BatchLaunchResult>> {
    let requests = try_join_all(launch_requests.into_iter().map(|request| {
        let app = app.clone();
        let status_emitter = status_emitter.clone();
        async move {
            let env_id = request.env_uuid.trim().to_string();
            match prepare_start_request(
                app,
                request.exe_path,
                request.engine,
                request.env_uuid,
                request.cache_path,
                request.cookies,
                request.urls,
                request.proxy,
                request.fingerprint_config,
                request.accounts,
                request.extensions,
                request.exit_probe,
                status_emitter.clone(),
            )
            .await
            {
                Ok(request) => Ok(request),
                Err(error) => {
                    mark_launch_error(&env_id, status_emitter.as_ref(), &error.to_string()).await;
                    Err(error)
                }
            }
        }
    }))
    .await?;

    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::BatchStartEnvironments { requests })
        .await?;

    match response {
        EnvironmentCommandResponse::BatchLaunchResults { results } => {
            for result in &results {
                if !result.success {
                    mark_launch_error(
                        &result.env_uuid,
                        status_emitter.as_ref(),
                        result.error.as_deref().unwrap_or("浏览器启动失败"),
                    )
                    .await;
                }
            }
            Ok(results.into_iter().map(map_batch_launch_result).collect())
        }
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

async fn mark_launch_error(
    env_uuid: &str,
    status_emitter: Option<&KernelStatusEmitter>,
    message: &str,
) {
    if let Some(ctx) = AppContext::try_get() {
        ctx.env_status_manager.set_status(env_uuid, EnvironmentStatus::Error).await;
        ctx.env_position_manager.release_position(env_uuid).await;
    }

    emit_status(
        status_emitter,
        &Some(env_uuid.to_string()),
        "",
        EnvironmentStatus::Error,
        Some(message),
        None,
        None,
        None,
    );
}

pub async fn stop_environment(env_uuid: String) -> Result<()> {
    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::StopEnvironment { env_uuid })
        .await?;

    match response {
        EnvironmentCommandResponse::Ack => Ok(()),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn batch_stop_environments(env_uuids: Vec<String>) -> Result<Vec<BatchLaunchResult>> {
    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::BatchStopEnvironments { env_uuids })
        .await?;

    match response {
        EnvironmentCommandResponse::BatchLaunchResults { results } => {
            Ok(results.into_iter().map(map_batch_launch_result).collect())
        }
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn refresh_proxy(env_uuid: String, proxy: Option<ProxyConfig>) -> Result<()> {
    let proxy = match proxy {
        Some(proxy) => Some(proxy.decrypt_password()?.to_browser_proxy_config()),
        None => None,
    };

    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::RefreshProxy { env_uuid, proxy })
        .await?;

    match response {
        EnvironmentCommandResponse::Ack => Ok(()),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn get_connected_environments() -> Result<Vec<String>> {
    if !crate::app::local_session::is_ready() {
        return Ok(vec![]);
    }

    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::GetConnectedEnvironments)
        .await?;

    match response {
        EnvironmentCommandResponse::ConnectedEnvironments { env_ids } => Ok(env_ids),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn get_cdp_endpoint(env_uuid: String) -> Result<Option<CdpEndpointResponse>> {
    if !crate::app::local_session::is_ready() {
        return Ok(None);
    }

    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::GetCdpEndpoint { env_uuid })
        .await?;

    match response {
        EnvironmentCommandResponse::CdpEndpoint { endpoint } => {
            Ok(endpoint.map(|endpoint| CdpEndpointResponse {
                env_uuid: endpoint.env_uuid,
                host: endpoint.host,
                port: endpoint.port,
                version_url: endpoint.version_url,
                list_url: endpoint.list_url,
                browser_ws_url: endpoint.browser_ws_url,
            }))
        }
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn list_rpa_tabs(env_uuid: String) -> Result<RpaTabsSnapshot> {
    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::ListRpaTabs { env_uuid })
        .await?;

    match response {
        EnvironmentCommandResponse::RpaTabsSnapshot { snapshot } => Ok(RpaTabsSnapshot {
            tabs: snapshot
                .tabs
                .into_iter()
                .map(|tab| super::types::RpaTabInfo {
                    position: tab.position,
                    title: tab.title,
                    url: tab.url,
                    active: tab.active,
                    target_id: tab.target_id,
                })
                .collect(),
            active_position: snapshot.active_position,
            total: snapshot.total,
        }),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn select_rpa_tab(env_uuid: String, position: u32) -> Result<RpaTabSelection> {
    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::SelectRpaTab { env_uuid, position })
        .await?;

    match response {
        EnvironmentCommandResponse::RpaTabSelected { selection } => Ok(RpaTabSelection {
            position: selection.position,
            target_id: selection.target_id,
        }),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn close_rpa_tab(env_uuid: String, position: u32) -> Result<RpaTabCloseResult> {
    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::CloseRpaTab { env_uuid, position })
        .await?;

    match response {
        EnvironmentCommandResponse::RpaTabClosed { result } => Ok(RpaTabCloseResult {
            closed_position: result.closed_position,
            active_position: result.active_position,
            target_id: result.target_id,
        }),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn get_environment_status(env_uuid: String) -> Result<Option<EnvironmentStatus>> {
    if !crate::app::local_session::is_ready() {
        return Ok(None);
    }

    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::GetEnvironmentStatus { env_uuid })
        .await?;

    match response {
        EnvironmentCommandResponse::Status { status } => Ok(status),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn get_all_environment_statuses() -> Result<HashMap<String, EnvironmentStatus>> {
    if !crate::app::local_session::is_ready() {
        return Ok(HashMap::new());
    }

    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::GetAllEnvironmentStatuses)
        .await?;

    match response {
        EnvironmentCommandResponse::AllStatuses { statuses } => Ok(statuses),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

pub async fn set_window_bounds(
    env_uuid: String,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) -> Result<()> {
    let response = AppContext::get()
        .mz_runtime_manager
        .send_environment_command(EnvironmentCommandRequest::SetWindowBounds {
            request: WindowBoundsRequest {
                env_uuid,
                x,
                y,
                width,
                height,
            },
        })
        .await?;

    match response {
        EnvironmentCommandResponse::Ack => Ok(()),
        other => Err(format!("mz-runtime 返回了非预期响应: {:?}", other).into()),
    }
}

async fn prepare_start_request(
    app: AppHandle,
    exe_path: String,
    engine: KernelEngine,
    env_uuid: String,
    cache_path: String,
    cookies: Option<Vec<super::types::CookieGroup>>,
    urls: Option<Vec<String>>,
    proxy: Option<ProxyConfig>,
    mut fingerprint_config: Option<FingerprintConfig>,
    accounts: Option<Vec<AccountInfo>>,
    extensions: Option<Vec<super::types::ExtensionInfo>>,
    mut exit_probe: Option<ExitProbe>,
    status_emitter: Option<KernelStatusEmitter>,
) -> Result<EnvironmentStartRequest> {
    let env_id = env_uuid.trim().to_string();
    if !PathBuf::from(&exe_path).exists() {
        return Err("可执行文件不存在".into());
    }

    let user_data_dir =
        PathBuf::from(cache_path.trim()).join("browser").join("cache").join(&env_id);
    ensure_browser_user_data_dir(&user_data_dir)?;

    if let Some(ctx) = AppContext::try_get() {
        ctx.env_status_manager
            .set_status(&env_id, EnvironmentStatus::Initializing)
            .await;
    }

    emit_status(
        status_emitter.as_ref(),
        &Some(env_id.clone()),
        "",
        EnvironmentStatus::Initializing,
        Some("初始化中…"),
        None,
        None,
        None,
    );

    let mut exit_ip = None;
    if let Some(ref mut config) = fingerprint_config {
        exit_ip = resolve_network_fingerprint(config, proxy.as_ref(), &mut exit_probe).await?;
        // Firefox 的 WebRTC“替换”要把候选地址写成出口 IP（Chromium 内核自己处理）
        if engine == KernelEngine::Gecko
            && config.webrtc.as_deref() == Some("replace")
            && exit_ip.is_none()
        {
            exit_ip = Some(detect_exit_ip(proxy.as_ref(), &mut exit_probe).await?);
        }
    }

    // Chromium 的 WebRTC“替换”+ SOCKS5 代理：让内核把 WebRTC 的 UDP 全部经代理的 UDP 转发发出
    // （STUN 看到的就是代理出口 IP）。启动前不检测代理是否支持 UDP：内核转发建不起来就关掉 UDP，
    // 绝不直连，所以不支持 UDP 的代理也不会泄露真实 IP，只是没有 UDP 候选
    let webrtc_udp_relay = webrtc_udp_relay_enabled(engine, fingerprint_config.as_ref(), proxy.as_ref());

    if let Some(ctx) = AppContext::try_get() {
        ctx.env_status_manager.set_status(&env_id, EnvironmentStatus::Starting).await;
    }

    emit_status(
        status_emitter.as_ref(),
        &Some(env_id.clone()),
        "",
        EnvironmentStatus::Starting,
        Some("启动中…"),
        None,
        None,
        None,
    );

    let display_id = fingerprint_config.as_ref().and_then(|config| config.env_id.clone());
    // MZ: 窗口是 Win32 实窗口，尺寸/位置只有通过 --window-size/--window-position 传进去才生效
    // （内核 WindowSizer 里的收敛逻辑发生在指纹配置导入之前，且随后会被命令行参数覆盖）。
    // 这里按指纹屏幕把尺寸夹到 availWidth/availHeight 以内：outerWidth/outerHeight 大于
    // screen.height 是普通用户用鼠标拖不出来的状态，页面能据此看出分辨率是伪造的。
    let screen = configured_screen_size(fingerprint_config.as_ref());
    let window_size = fingerprint_config
        .as_ref()
        .and_then(|config| {
            if let (Some(width), Some(height)) = (config.window_width, config.window_height) {
                Some((width, height))
            } else {
                parse_pair(config.window_size.as_deref())
            }
        })
        .map(|(width, height)| clamp_window_size(width, height, screen))
        .map(|(width, height)| format!("{},{}", width, height));

    let window_position = if let Some(ctx) = AppContext::try_get() {
        let (x, y) = ctx.env_position_manager.allocate_position(&env_id).await;
        let (x, y) = clamp_window_position(x, y, window_size.as_deref(), screen);
        Some(format!("{},{}", x, y))
    } else {
        None
    };

    let accounts = match accounts {
        Some(accounts) => Some(decrypt_accounts(accounts)?),
        None => None,
    };

    let proxy = match proxy {
        Some(proxy) => Some(proxy.decrypt_password()?.to_browser_proxy_config()),
        None => None,
    };

    let extensions = match engine {
        KernelEngine::Chromium => merge_local_extensions(&app, extensions)?,
        KernelEngine::Gecko => {
            // 现在的插件都是 Chrome 的 .crx，Firefox 装不了；先不带插件启动
            if extensions.as_ref().is_some_and(|items| !items.is_empty()) {
                crate::log_warn!(
                    crate::core::logger::modules::KERNEL,
                    "Firefox 内核暂不支持 Chrome 插件，环境 {} 不加载插件启动",
                    env_id
                );
            }
            None
        }
    };

    let extension_dirs = match extensions {
        Some(extensions) if !extensions.is_empty() => {
            let dirs = extension::install_extensions(
                &app,
                &env_id,
                &cache_path,
                &user_data_dir,
                extensions,
            )
            .await?;

            if dirs.is_empty() { None } else { Some(dirs) }
        }
        _ => None,
    };

    let gecko = match (engine, fingerprint_config.as_ref()) {
        (KernelEngine::Gecko, Some(config)) => {
            let window = parse_pair(window_position.as_deref())
                .zip(parse_pair(window_size.as_deref()))
                .map(|((x, y), (width, height))| (x, y, width, height));
            Some(super::gecko_profile::build_gecko_launch(config, window, exit_ip.as_deref()))
        }
        (KernelEngine::Gecko, None) => return Err("Firefox 内核启动缺少指纹配置".into()),
        (KernelEngine::Chromium, _) => None,
    };

    Ok(EnvironmentStartRequest {
        exe_path,
        env_uuid: env_id,
        user_data_dir: user_data_dir.to_string_lossy().to_string(),
        cookies: cookies.map(|items| {
            items
                .into_iter()
                .map(|item| CookieGroup {
                    site: item.site,
                    cookie_text: item.cookie_text,
                })
                .collect()
        }),
        urls,
        proxy,
        fingerprint_config,
        accounts,
        display_id,
        window_position,
        window_size,
        extension_dirs,
        engine,
        gecko,
        webrtc_udp_relay,
    })
}

/// WebRTC 选“替换”且代理是 SOCKS5 时，内核把 WebRTC 的 UDP 经代理转发（--mz-webrtc-udp-relay）
fn webrtc_udp_relay_enabled(
    engine: KernelEngine,
    config: Option<&FingerprintConfig>,
    proxy: Option<&ProxyConfig>,
) -> bool {
    engine == KernelEngine::Chromium
        && config.is_some_and(|config| config.webrtc.as_deref() == Some("replace"))
        && proxy.is_some_and(|proxy| proxy.proxy_type.eq_ignore_ascii_case("socks5"))
}

/// "1280,720" -> (1280, 720)
fn parse_pair(value: Option<&str>) -> Option<(i32, i32)> {
    let (a, b) = value?.split_once(',')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

/// 指纹配置里的屏幕分辨率（CSS 像素，与 `screen.width/height` 同单位）。
fn configured_screen_size(config: Option<&FingerprintConfig>) -> Option<(i32, i32)> {
    let value = config?.resolution.as_ref()?;
    let width = value.get("width")?.as_i64()?;
    let height = value.get("height")?.as_i64()?;
    let (width, height) = (i32::try_from(width).ok()?, i32::try_from(height).ok()?);
    (width > 0 && height > 0).then_some((width, height))
}

/// Windows 任务栏高度（CSS 像素），与内核 `Screen::availHeight()` 里的减法一致。
const MZ_TASKBAR_HEIGHT: i32 = 40;

fn clamp_window_size(width: i32, height: i32, screen: Option<(i32, i32)>) -> (i32, i32) {
    let Some((screen_width, screen_height)) = screen else {
        return (width, height);
    };
    let max_height = if screen_height > MZ_TASKBAR_HEIGHT * 2 {
        screen_height - MZ_TASKBAR_HEIGHT
    } else {
        screen_height
    };
    (
        width.clamp(1, screen_width),
        height.clamp(1, max_height),
    )
}

fn clamp_window_position(
    x: i32,
    y: i32,
    window_size: Option<&str>,
    screen: Option<(i32, i32)>,
) -> (i32, i32) {
    let Some((screen_width, screen_height)) = screen else {
        return (x, y);
    };
    // 没有 --window-size 时 Chrome 用默认约 800x600；解析失败也按这个算，
    // 不能退回 (0,0)，否则位置上限会变成整块屏幕，窗口可能被放到屏外。
    let (width, height) = parse_pair(window_size).unwrap_or((800, 600));
    let max_x = (screen_width - width).max(0);
    let max_y = (screen_height - height).max(0);
    (x.clamp(0, max_x), y.clamp(0, max_y))
}

fn ensure_browser_user_data_dir(path: &std::path::Path) -> Result<()> {
    fs::create_dir_all(path)
        .map_err(|error| format!("无法创建浏览器用户数据目录 {}: {error}", path.display()))?;

    let probe_path = path.join(".mz-write-probe");
    let probe_result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&probe_path)?;
        file.write_all(b"mz")?;
        file.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(&probe_path);
    probe_result.map_err(|error| {
        format!(
            "浏览器用户数据目录不可写 {}: {error}。请检查目录权限或更换缓存路径",
            path.display()
        )
        .into()
    })
}

#[cfg(test)]
mod tests {
    use super::ensure_browser_user_data_dir;

    #[test]
    fn creates_and_validates_browser_user_data_dir() {
        let path =
            std::env::temp_dir().join(format!("mz-user-data-{}", uuid::Uuid::new_v4()));
        ensure_browser_user_data_dir(&path).unwrap();
        assert!(path.is_dir());
        assert!(!path.join(".mz-write-probe").exists());
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn webrtc_udp_relay_only_for_chromium_replace_over_socks5() {
        use super::{webrtc_udp_relay_enabled, FingerprintConfig, KernelEngine, ProxyConfig};
        let config = |webrtc: &str| -> FingerprintConfig {
            serde_json::from_value(serde_json::json!({ "webrtc": webrtc })).unwrap()
        };
        let proxy = |kind: &str| ProxyConfig {
            host: "127.0.0.1".into(),
            port: 1080,
            proxy_type: kind.into(),
            username: None,
            password: None,
        };
        let replace = config("replace");
        let socks5 = proxy("SOCKS5");
        assert!(webrtc_udp_relay_enabled(KernelEngine::Chromium, Some(&replace), Some(&socks5)));
        assert!(!webrtc_udp_relay_enabled(KernelEngine::Chromium, Some(&replace), Some(&proxy("http"))));
        assert!(!webrtc_udp_relay_enabled(KernelEngine::Chromium, Some(&replace), None));
        assert!(!webrtc_udp_relay_enabled(KernelEngine::Chromium, Some(&config("disable")), Some(&socks5)));
        assert!(!webrtc_udp_relay_enabled(KernelEngine::Chromium, Some(&config("real")), Some(&socks5)));
        assert!(!webrtc_udp_relay_enabled(KernelEngine::Chromium, None, Some(&socks5)));
        assert!(!webrtc_udp_relay_enabled(KernelEngine::Gecko, Some(&replace), Some(&socks5)));
    }

    #[test]
    fn window_size_is_clamped_to_the_spoofed_screen() {
        use super::{clamp_window_position, clamp_window_size, configured_screen_size, FingerprintConfig};

        let config: FingerprintConfig = serde_json::from_value(serde_json::json!({
            "resolution": { "width": 1600, "height": 900 }
        }))
        .unwrap();
        let screen = configured_screen_size(Some(&config));
        assert_eq!(screen, Some((1600, 900)));

        // 1000x1000 的窗口放到 1600x900 的屏幕：高度要扣掉 40px 任务栏。
        assert_eq!(clamp_window_size(1000, 1000, screen), (1000, 860));
        // 宽度也不许超过屏幕宽度。
        assert_eq!(clamp_window_size(2560, 1440, screen), (1600, 860));
        // 没有配置分辨率时原样返回。
        assert_eq!(clamp_window_size(1000, 1000, None), (1000, 1000));

        // 位置收敛到屏幕范围内（窗口右下角不越界）。
        assert_eq!(
            clamp_window_position(900, 700, Some("1000,860"), screen),
            (600, 40)
        );
        assert_eq!(
            clamp_window_position(10, 10, Some("1000,860"), screen),
            (10, 10)
        );
        assert_eq!(clamp_window_position(10, 10, Some("1000,860"), None), (10, 10));

        // resolution 不是对象（旧环境可能是字符串）时当作没有配置。
        let legacy: FingerprintConfig =
            serde_json::from_value(serde_json::json!({ "resolution": "1600x900" })).unwrap();
        assert_eq!(configured_screen_size(Some(&legacy)), None);
    }
}

fn merge_local_extensions(
    app: &AppHandle,
    extensions: Option<Vec<super::types::ExtensionInfo>>,
) -> Result<Option<Vec<super::types::ExtensionInfo>>> {
    let mut merged = extensions.unwrap_or_default();
    let local_extensions =
        crate::services::local_extensions::LocalExtensionService::list_active_extension_infos(app)?;

    for local in local_extensions {
        let duplicate = merged.iter().any(|existing| {
            existing.hash.eq_ignore_ascii_case(&local.hash)
                || existing.extension_id == local.extension_id
        });
        if !duplicate {
            merged.push(local);
        }
    }

    if merged.is_empty() {
        Ok(None)
    } else {
        Ok(Some(merged))
    }
}

fn decrypt_accounts(accounts: Vec<AccountInfo>) -> Result<Vec<AccountConfig>> {
    let mut decrypted = Vec::with_capacity(accounts.len());
    for account in accounts {
        decrypted.push(AccountConfig {
            url: account.platform_url,
            username: account.account,
            password: account.password,
        });
    }

    Ok(decrypted)
}

fn map_batch_launch_result(
    result: crate::infrastructure::runtime::BatchLaunchResult,
) -> BatchLaunchResult {
    BatchLaunchResult {
        env_uuid: result.env_uuid,
        success: result.success,
        error: result.error,
    }
}
