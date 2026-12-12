use crate::config::{AuthSource, EnabledAuthSources};
use crate::plugin_engine::executor::{ExecutorFailure, PluginExecutor};
use crate::plugin_engine::manifest::{LoadedPlugin, ManifestLine, PluginLink};
use crate::plugin_engine::runtime::{self, MetricLine};
use crate::restart_watcher::ProviderWatchCommand;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock, mpsc, oneshot, watch};

pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestLineDto {
    #[serde(rename = "type")]
    pub line_type: String,
    pub label: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginLinkDto {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginMeta {
    pub id: String,
    pub name: String,
    pub icon_url: String,
    pub brand_color: Option<String>,
    pub lines: Vec<ManifestLineDto>,
    pub links: Vec<PluginLinkDto>,
    pub primary_candidates: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedPluginSnapshot {
    pub provider_id: String,
    pub display_name: String,
    pub plan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub lines: Vec<MetricLine>,
    pub fetched_at: String,
    pub account: crate::plugin_engine::runtime::AccountRef,
}

impl CachedPluginSnapshot {
    fn from_output(output: runtime::PluginOutput) -> Self {
        Self {
            provider_id: output.provider_id,
            display_name: output.display_name,
            plan: output.plan,
            warning: output.warning,
            lines: output.lines,
            fetched_at: now_iso(),
            account: output.account,
        }
    }
}

struct RefreshLifecycle {
    state: StdMutex<RefreshLifecycleState>,
    stop_tx: watch::Sender<bool>,
    active_tx: watch::Sender<usize>,
}

struct RefreshLifecycleState {
    accepting: bool,
    active_requests: usize,
}

impl RefreshLifecycle {
    fn new() -> Self {
        let (stop_tx, _) = watch::channel(false);
        let (active_tx, _) = watch::channel(0);
        Self {
            state: StdMutex::new(RefreshLifecycleState {
                accepting: true,
                active_requests: 0,
            }),
            stop_tx,
            active_tx,
        }
    }

    fn begin_request(self: &Arc<Self>) -> anyhow::Result<RefreshActivityGuard> {
        let mut state = self.state.lock().expect("refresh lifecycle mutex");
        if !state.accepting {
            anyhow::bail!("daemon is stopping");
        }
        state.active_requests += 1;
        self.active_tx.send_replace(state.active_requests);
        Ok(RefreshActivityGuard {
            lifecycle: Arc::clone(self),
        })
    }

    fn stop(&self) {
        let mut state = self.state.lock().expect("refresh lifecycle mutex");
        state.accepting = false;
        self.active_tx.send_replace(state.active_requests);
        drop(state);
        self.stop_tx.send_replace(true);
    }

    fn stop_receiver(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }

    async fn wait_until_idle(&self) {
        let mut active = self.active_tx.subscribe();
        loop {
            let (accepting, active_requests) = {
                let state = self.state.lock().expect("refresh lifecycle mutex");
                (state.accepting, state.active_requests)
            };
            if !accepting && active_requests == 0 {
                return;
            }
            if active.changed().await.is_err() {
                return;
            }
        }
    }

    fn finish_request(&self) {
        let mut state = self.state.lock().expect("refresh lifecycle mutex");
        state.active_requests -= 1;
        self.active_tx.send_replace(state.active_requests);
    }
}

struct RefreshActivityGuard {
    lifecycle: Arc<RefreshLifecycle>,
}

impl Drop for RefreshActivityGuard {
    fn drop(&mut self) {
        self.lifecycle.finish_request();
    }
}

pub struct DaemonState {
    plugins: Vec<LoadedPlugin>,
    executor: PluginExecutor,
    enabled_auth_sources: EnabledAuthSources,
    cache: Arc<RwLock<HashMap<String, Vec<CachedPluginSnapshot>>>>,
    refresh_lock: Arc<Mutex<()>>,
    refresh_lifecycle: Arc<RefreshLifecycle>,
    /// Optional command sender for the provider file-monitor actor.
    /// When set, ClearProvider/ReplaceProvider are sent around each probe.
    monitor_cmd_tx: Option<mpsc::UnboundedSender<ProviderWatchCommand>>,
}

impl DaemonState {
    pub fn new(
        plugins: Vec<LoadedPlugin>,
        executor: PluginExecutor,
        monitor_cmd_tx: Option<mpsc::UnboundedSender<ProviderWatchCommand>>,
    ) -> Self {
        log::debug!("initializing daemon state: plugins={}", plugins.len());
        Self {
            plugins,
            executor,
            enabled_auth_sources: EnabledAuthSources::default(),
            cache: Arc::new(RwLock::new(HashMap::new())),
            refresh_lock: Arc::new(Mutex::new(())),
            refresh_lifecycle: Arc::new(RefreshLifecycle::new()),
            monitor_cmd_tx,
        }
    }

    pub fn with_enabled_auth_sources(mut self, enabled_auth_sources: EnabledAuthSources) -> Self {
        self.enabled_auth_sources = enabled_auth_sources;
        self
    }

    pub fn executor_failure_receiver(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<ExecutorFailure>> {
        self.executor.failure_receiver()
    }

    pub fn stop_refreshes(&self) {
        self.refresh_lifecycle.stop();
    }

    /// Final process teardown only: stop outstanding helper jobs and prevent new launches.
    /// Do not call at admission close; accepted refreshes still have their normal drain.
    pub fn terminate_plugin_helpers(&self) {
        self.executor.terminate_helpers();
    }

    pub async fn wait_for_refreshes(&self) {
        self.refresh_lifecycle.wait_until_idle().await;
    }

    pub async fn drain_refreshes(&self) -> bool {
        tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, self.wait_for_refreshes())
            .await
            .is_ok()
    }

    pub fn plugins_meta(&self) -> Vec<PluginMeta> {
        self.plugins
            .iter()
            .map(|plugin| PluginMeta {
                id: plugin.manifest.id.clone(),
                name: plugin.manifest.name.clone(),
                icon_url: plugin.icon_data_url.clone(),
                brand_color: plugin.manifest.brand_color.clone(),
                lines: plugin
                    .manifest
                    .lines
                    .iter()
                    .map(map_line)
                    .collect::<Vec<ManifestLineDto>>(),
                links: plugin
                    .manifest
                    .links
                    .iter()
                    .map(map_link)
                    .collect::<Vec<PluginLinkDto>>(),
                primary_candidates: primary_candidates(&plugin.manifest.lines),
            })
            .collect()
    }

    pub fn has_plugin(&self, plugin_id: &str) -> bool {
        self.plugins.iter().any(|p| p.manifest.id == plugin_id)
    }

    pub fn plugin_count(&self) -> usize {
        self.plugins.len()
    }

    pub async fn cached(&self, plugin_ids: Option<&[String]>) -> Vec<CachedPluginSnapshot> {
        let cache = self.cache.read().await;
        let selected_ids = self.resolve_plugin_ids(plugin_ids);
        let mut results = Vec::new();
        for id in &selected_ids {
            if let Some(snapshots) = cache.get(id) {
                results.extend(snapshots.iter().cloned());
            }
        }
        results
    }

    pub async fn cached_one(&self, plugin_id: &str) -> Option<CachedPluginSnapshot> {
        let cache = self.cache.read().await;
        let snapshots = cache.get(plugin_id)?;

        // Prefer the default account when present.
        if let Some(snapshot) = snapshots.iter().find(|s| s.account.id == "default") {
            return Some(snapshot.clone());
        }

        // No default account: return the sole snapshot if exactly one exists.
        // Multiple non-default accounts means selection is deferred.
        if snapshots.len() == 1 {
            return Some(snapshots[0].clone());
        }

        None
    }

    pub async fn refresh(
        &self,
        plugin_ids: Option<Vec<String>>,
    ) -> anyhow::Result<Vec<CachedPluginSnapshot>> {
        log::debug!("refresh requested for plugin_ids={:?}", plugin_ids);
        let activity = self.refresh_lifecycle.begin_request()?;
        let mut stopping = self.refresh_lifecycle.stop_receiver();
        if *stopping.borrow_and_update() {
            anyhow::bail!("daemon is stopping");
        }

        // A canceled caller waiting for serialization has not accepted work.
        // Once acquired, the owned guard moves with the full provider round.
        let refresh_guard = tokio::select! {
            biased;
            _ = stopping.changed() => anyhow::bail!("daemon is stopping"),
            guard = Arc::clone(&self.refresh_lock).lock_owned() => guard,
        };
        let selected = self.resolve_plugins(plugin_ids.as_deref());
        let executor = self.executor.clone();
        let enabled_auth_sources = self.enabled_auth_sources.clone();
        let cache = Arc::clone(&self.cache);
        let monitor_cmd_tx = self.monitor_cmd_tx.clone();
        let mut refresh_task = tokio::spawn(async move {
            let _activity = activity;
            refresh_selected(
                selected,
                executor,
                enabled_auth_sources,
                cache,
                monitor_cmd_tx,
                refresh_guard,
            )
            .await
        });

        tokio::select! {
            biased;
            result = &mut refresh_task => result
                .map_err(|error| anyhow::anyhow!("daemon refresh task failed: {error}"))?,
            _ = stopping.changed() => anyhow::bail!("daemon is stopping"),
        }
    }

    pub async fn has_cached_for(&self, plugin_ids: Option<&[String]>) -> bool {
        let cache = self.cache.read().await;
        let selected_ids = self.resolve_plugin_ids(plugin_ids);
        selected_ids
            .iter()
            .all(|id| cache.contains_key(id) && !cache[id].is_empty())
    }

    /// Calculates the duration until the next limit reset across all cached snapshots.
    /// Returns None if no resets are scheduled or if all resets are in the past.
    /// The `margin_secs` parameter adds a buffer after the reset time to ensure
    /// the provider has actually updated their data.
    pub async fn time_until_next_reset(&self, margin_secs: u64) -> Option<Duration> {
        self.next_reset_with_delay(margin_secs)
            .await
            .map(|(_, delay)| delay)
    }

    /// Returns the earliest future reset marker and its effective delay.
    ///
    /// The first tuple item is the original `resetsAt` value from provider data.
    /// The second item is the duration until `resetsAt + margin_secs`.
    pub async fn next_reset_with_delay(&self, margin_secs: u64) -> Option<(String, Duration)> {
        let cache = self.cache.read().await;
        let now = time::OffsetDateTime::now_utc();
        let mut next_reset: Option<(time::OffsetDateTime, String)> = None;

        for snapshots in cache.values() {
            for snapshot in snapshots {
                for line in &snapshot.lines {
                    if let MetricLine::Progress {
                        resets_at: Some(resets_at_str),
                        ..
                    } = line
                        && let Ok(reset_time) = time::OffsetDateTime::parse(
                            resets_at_str,
                            &time::format_description::well_known::Rfc3339,
                        )
                    {
                        // Add margin to the reset time
                        let effective_reset =
                            reset_time + time::Duration::seconds(margin_secs as i64);
                        if effective_reset > now {
                            let should_update = match &next_reset {
                                None => true,
                                Some((earliest, _)) => effective_reset < *earliest,
                            };
                            if should_update {
                                next_reset = Some((effective_reset, resets_at_str.clone()));
                            }
                        }
                    }
                }
            }
        }

        next_reset.map(|(reset_time, resets_at)| {
            let duration_ms = (reset_time - now).whole_milliseconds().max(0) as u64;
            (resets_at, Duration::from_millis(duration_ms))
        })
    }

    /// Checks if there are any reset times that are in the past (plus margin).
    /// This indicates that a limit was supposed to reset but the provider data
    /// hasn't been updated yet. Returns true if at least one past reset is found.
    pub async fn has_past_resets(&self, margin_secs: u64) -> bool {
        !self
            .provider_ids_with_past_resets(margin_secs)
            .await
            .is_empty()
    }

    /// Returns provider ids that still have at least one reset time in the past
    /// (after applying margin). Output is sorted for stable logging and tests.
    pub async fn provider_ids_with_past_resets(&self, margin_secs: u64) -> Vec<String> {
        let cache = self.cache.read().await;
        let now = time::OffsetDateTime::now_utc();
        let mut provider_ids = Vec::new();

        for (provider_id, snapshots) in cache.iter() {
            let has_past_reset = snapshots.iter().any(|snapshot| {
                snapshot.lines.iter().any(|line| {
                    if let MetricLine::Progress {
                        resets_at: Some(resets_at_str),
                        ..
                    } = line
                        && let Ok(reset_time) = time::OffsetDateTime::parse(
                            resets_at_str,
                            &time::format_description::well_known::Rfc3339,
                        )
                    {
                        let effective_reset =
                            reset_time + time::Duration::seconds(margin_secs as i64);
                        effective_reset <= now
                    } else {
                        false
                    }
                })
            });

            if has_past_reset {
                provider_ids.push(provider_id.clone());
            }
        }

        provider_ids.sort_unstable();
        provider_ids
    }

    fn resolve_plugins(&self, plugin_ids: Option<&[String]>) -> Vec<LoadedPlugin> {
        let Some(plugin_ids) = plugin_ids else {
            return self.plugins.clone();
        };

        let set: HashSet<&str> = plugin_ids.iter().map(String::as_str).collect();
        self.plugins
            .iter()
            .filter(|p| set.contains(p.manifest.id.as_str()))
            .cloned()
            .collect()
    }

    fn resolve_plugin_ids(&self, plugin_ids: Option<&[String]>) -> Vec<String> {
        let Some(plugin_ids) = plugin_ids else {
            return self.plugins.iter().map(|p| p.manifest.id.clone()).collect();
        };

        let mut seen = HashSet::new();
        plugin_ids
            .iter()
            .filter_map(|id| {
                if !self.has_plugin(id) {
                    return None;
                }
                if seen.insert(id.clone()) {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect()
    }
}

async fn refresh_selected(
    selected: Vec<LoadedPlugin>,
    executor: PluginExecutor,
    enabled_auth_sources: EnabledAuthSources,
    cache: Arc<RwLock<HashMap<String, Vec<CachedPluginSnapshot>>>>,
    monitor_cmd_tx: Option<mpsc::UnboundedSender<ProviderWatchCommand>>,
    _refresh_guard: OwnedMutexGuard<()>,
) -> anyhow::Result<Vec<CachedPluginSnapshot>> {
    let selected_ids: Vec<&str> = selected.iter().map(|p| p.manifest.id.as_str()).collect();
    log::debug!(
        "refresh started: selected_plugins={} {:?}",
        selected.len(),
        selected_ids
    );

    let mut snapshots = Vec::new();
    for plugin in selected {
        let plugin_id = plugin.manifest.id.clone();
        let auth_sources: Vec<AuthSource> = enabled_auth_sources.for_plugin(&plugin_id).to_vec();

        if let Some(cmd_tx) = &monitor_cmd_tx {
            let (ack, rx) = oneshot::channel();
            if cmd_tx
                .send(ProviderWatchCommand::ClearProvider {
                    provider_id: plugin_id.clone(),
                    ack,
                })
                .is_err()
            {
                log::warn!(
                    "[daemon] monitor channel closed before clear for {}",
                    plugin_id
                );
            } else if rx.await.is_err() {
                log::warn!(
                    "[daemon] {} acknowledgement canceled for {}",
                    "clear",
                    plugin_id
                );
            }
        }

        log::debug!("running probe for plugin {}", plugin_id);
        let probe_result = executor.refresh(plugin, auth_sources).await?;
        let n_outputs = probe_result.outputs.len();
        log::debug!(
            "probe finished for plugin {}: outputs={}, subscriptions={}",
            probe_result
                .outputs
                .first()
                .map(|o| o.provider_id.as_str())
                .unwrap_or(&plugin_id),
            n_outputs,
            probe_result.subscriptions.len(),
        );

        let provider_id = probe_result
            .outputs
            .first()
            .map(|o| o.provider_id.clone())
            .unwrap_or_else(|| plugin_id.clone());

        if let Some(cmd_tx) = &monitor_cmd_tx {
            let (ack, rx) = oneshot::channel();
            if cmd_tx
                .send(ProviderWatchCommand::ReplaceProvider {
                    provider_id: provider_id.clone(),
                    files: probe_result.subscriptions.clone(),
                    ack,
                })
                .is_err()
            {
                log::warn!(
                    "[daemon] monitor channel closed before replace for {}",
                    provider_id
                );
            } else if rx.await.is_err() {
                log::warn!(
                    "[daemon] {} acknowledgement canceled for {}",
                    "replace",
                    provider_id
                );
            }
        }

        let provider_snapshots: Vec<CachedPluginSnapshot> = probe_result
            .outputs
            .into_iter()
            .map(CachedPluginSnapshot::from_output)
            .collect();
        cache
            .write()
            .await
            .insert(provider_id, provider_snapshots.clone());
        snapshots.extend(provider_snapshots);
    }

    log::debug!(
        "refresh finished: updated_snapshots={}, cache_size={}",
        snapshots.len(),
        cache.read().await.len()
    );

    Ok(snapshots)
}

fn map_line(line: &ManifestLine) -> ManifestLineDto {
    ManifestLineDto {
        line_type: line.line_type.clone(),
        label: line.label.clone(),
        scope: line.scope.clone(),
    }
}

fn map_link(link: &PluginLink) -> PluginLinkDto {
    PluginLinkDto {
        label: link.label.clone(),
        url: link.url.clone(),
    }
}

fn primary_candidates(lines: &[ManifestLine]) -> Vec<String> {
    let mut candidates: Vec<&ManifestLine> = lines
        .iter()
        .filter(|line| line.line_type == "progress" && line.primary_order.is_some())
        .collect();
    candidates.sort_by_key(|line| line.primary_order.unwrap_or(u32::MAX));
    candidates
        .into_iter()
        .map(|line| line.label.clone())
        .collect()
}

fn now_iso() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin_engine::executor::PluginExecutorConfig;
    use crate::plugin_engine::manifest::{LoadedPlugin, PluginManifest};
    use crate::plugin_engine::runtime::AccountRef;
    use crate::plugin_engine::runtime::ProgressFormat;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn test_daemon(
        plugins: Vec<LoadedPlugin>,
        app_data_dir: PathBuf,
        app_version: String,
        plugin_overrides_dir: Option<PathBuf>,
        monitor_cmd_tx: Option<mpsc::UnboundedSender<ProviderWatchCommand>>,
    ) -> DaemonState {
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(app_data_dir, app_version)
                .with_plugin_overrides_dir(plugin_overrides_dir),
        )
        .expect("test plugin executor");
        DaemonState::new(plugins, executor, monitor_cmd_tx)
    }

    fn test_plugin(entry_script: &str) -> LoadedPlugin {
        LoadedPlugin {
            manifest: PluginManifest {
                schema_version: 1,
                id: "test".to_string(),
                name: "Test".to_string(),
                version: "0.0.0".to_string(),
                entry: "plugin.js".to_string(),
                icon: "icon.svg".to_string(),
                brand_color: None,
                lines: vec![],
                links: vec![],
            },
            plugin_dir: PathBuf::from("."),
            entry_script: entry_script.to_string(),
            icon_data_url: "data:image/svg+xml;base64,".to_string(),
        }
    }

    fn iso_from_now(offset_secs: i64) -> String {
        (time::OffsetDateTime::now_utc() + time::Duration::seconds(offset_secs))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339 timestamp")
    }

    fn progress_line(resets_at: Option<String>) -> MetricLine {
        MetricLine::Progress {
            label: "Limit".to_string(),
            used: 10.0,
            limit: 100.0,
            format: ProgressFormat::Percent,
            resets_at,
            period_duration_ms: None,
            color: None,
            session_start_signal: None,
        }
    }

    fn text_line() -> MetricLine {
        MetricLine::Text {
            label: "Info".to_string(),
            value: "ok".to_string(),
            color: None,
            subtitle: None,
            model_breakdown: None,
            status_dot: None,
            expiry_tooltip: None,
            reset_credit_expiries: None,
            reset_credit_items: None,
        }
    }

    fn snapshot(provider_id: &str, lines: Vec<MetricLine>) -> CachedPluginSnapshot {
        CachedPluginSnapshot {
            provider_id: provider_id.to_string(),
            display_name: provider_id.to_string(),
            plan: None,
            warning: None,
            lines,
            fetched_at: now_iso(),
            account: crate::plugin_engine::runtime::AccountRef::default_account(),
        }
    }

    async fn state_with_cache(snapshots: Vec<CachedPluginSnapshot>) -> DaemonState {
        let state = test_daemon(
            Vec::new(),
            PathBuf::from("."),
            "0.0.0-test".to_string(),
            None,
            None,
        );
        let mut cache = state.cache.write().await;
        for item in snapshots {
            cache
                .entry(item.provider_id.clone())
                .or_default()
                .push(item);
        }
        drop(cache);
        state
    }

    async fn state_with_plugins_and_cache(
        plugin_ids: Vec<&str>,
        snapshots: Vec<CachedPluginSnapshot>,
    ) -> DaemonState {
        let plugins: Vec<LoadedPlugin> = plugin_ids
            .into_iter()
            .map(|id| LoadedPlugin {
                manifest: PluginManifest {
                    schema_version: 1,
                    id: id.to_string(),
                    name: id.to_string(),
                    version: "0.0.0".to_string(),
                    entry: "plugin.js".to_string(),
                    icon: "icon.svg".to_string(),
                    brand_color: None,
                    lines: vec![],
                    links: vec![],
                },
                plugin_dir: PathBuf::from("."),
                entry_script: String::new(),
                icon_data_url: "data:image/svg+xml;base64,".to_string(),
            })
            .collect();
        let state = test_daemon(
            plugins,
            PathBuf::from("."),
            "0.0.0-test".to_string(),
            None,
            None,
        );
        let mut cache = state.cache.write().await;
        for item in snapshots {
            cache
                .entry(item.provider_id.clone())
                .or_default()
                .push(item);
        }
        drop(cache);
        state
    }

    #[tokio::test]
    async fn reset_helpers_return_none_for_empty_cache() {
        let state = state_with_cache(Vec::new()).await;

        assert_eq!(state.time_until_next_reset(5).await, None);
        assert!(!state.has_past_resets(5).await);
    }

    #[tokio::test]
    async fn time_until_next_reset_picks_earliest_future_with_margin() {
        let state = state_with_cache(vec![
            snapshot("later", vec![progress_line(Some(iso_from_now(120)))]),
            snapshot(
                "earlier",
                vec![
                    progress_line(Some(iso_from_now(25))),
                    progress_line(Some("not-a-date".to_string())),
                ],
            ),
        ])
        .await;

        let delay = state
            .time_until_next_reset(5)
            .await
            .expect("next reset should exist");

        assert!(
            delay >= Duration::from_secs(27) && delay <= Duration::from_secs(31),
            "unexpected delay: {:?}",
            delay
        );
    }

    #[tokio::test]
    async fn next_reset_with_delay_returns_earliest_raw_resets_at() {
        let earliest = iso_from_now(25);
        let state = state_with_cache(vec![
            snapshot("later", vec![progress_line(Some(iso_from_now(120)))]),
            snapshot("earlier", vec![progress_line(Some(earliest.clone()))]),
        ])
        .await;

        let (resets_at, delay) = state
            .next_reset_with_delay(5)
            .await
            .expect("next reset should exist");

        assert_eq!(resets_at, earliest);
        assert!(
            delay >= Duration::from_secs(27) && delay <= Duration::from_secs(31),
            "unexpected delay: {:?}",
            delay
        );
    }

    #[tokio::test]
    async fn has_past_resets_true_when_any_effective_reset_is_past() {
        let state = state_with_cache(vec![
            snapshot("past", vec![progress_line(Some(iso_from_now(-20)))]),
            snapshot("future", vec![progress_line(Some(iso_from_now(50)))]),
        ])
        .await;

        assert!(state.has_past_resets(5).await);
    }

    #[tokio::test]
    async fn provider_ids_with_past_resets_returns_only_stale_ids_sorted() {
        let state = state_with_cache(vec![
            snapshot("future", vec![progress_line(Some(iso_from_now(120)))]),
            snapshot("past-b", vec![progress_line(Some(iso_from_now(-20)))]),
            snapshot("past-a", vec![progress_line(Some(iso_from_now(-40)))]),
            snapshot(
                "invalid",
                vec![
                    text_line(),
                    progress_line(None),
                    progress_line(Some("bad-timestamp".to_string())),
                ],
            ),
        ])
        .await;

        assert_eq!(
            state.provider_ids_with_past_resets(5).await,
            vec!["past-a".to_string(), "past-b".to_string()]
        );
    }

    #[tokio::test]
    async fn margin_can_prevent_recent_reset_from_being_considered_past() {
        let state = state_with_cache(vec![snapshot(
            "recently-past",
            vec![progress_line(Some(iso_from_now(-2)))],
        )])
        .await;

        let delay = state
            .time_until_next_reset(5)
            .await
            .expect("effective reset should still be in the future");

        assert!(
            delay <= Duration::from_secs(4),
            "unexpected delay: {:?}",
            delay
        );
        assert!(!state.has_past_resets(5).await);
    }

    #[tokio::test]
    async fn reset_helpers_ignore_non_progress_and_invalid_lines() {
        let state = state_with_cache(vec![snapshot(
            "mixed",
            vec![
                text_line(),
                progress_line(None),
                progress_line(Some("bad-timestamp".to_string())),
            ],
        )])
        .await;

        assert_eq!(state.time_until_next_reset(5).await, None);
        assert!(!state.has_past_resets(5).await);
    }

    #[tokio::test]
    async fn time_until_next_reset_ignores_only_past_resets() {
        let state = state_with_cache(vec![
            snapshot("past-a", vec![progress_line(Some(iso_from_now(-120)))]),
            snapshot("past-b", vec![progress_line(Some(iso_from_now(-15)))]),
        ])
        .await;

        assert_eq!(state.time_until_next_reset(5).await, None);
        assert!(state.has_past_resets(5).await);
    }

    #[tokio::test]
    async fn refresh_sends_clear_before_probe_and_replace_after() {
        // A minimal plugin whose probe calls subscribeFile on a known path.
        let plugin = test_plugin(
            r#"
            globalThis.__openusage_plugin = {
                probe(ctx) {
                    ctx.host.fs.subscribeFile("/tmp/test-dep.json");
                    return {
                        lines: [ctx.line.text({ label: "Status", value: "ok" })]
                    };
                }
            };
            "#,
        );

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let app_data = std::env::temp_dir().join("daemon-ctrl-test");
        std::fs::create_dir_all(&app_data).ok();

        let state = Arc::new(test_daemon(
            vec![plugin],
            app_data,
            "0.0.0-test".to_string(),
            None,
            Some(cmd_tx),
        ));

        // Spawn refresh in background; it will block on ClearProvider ack.
        let state_clone = Arc::clone(&state);
        let refresh_handle = tokio::spawn(async move { state_clone.refresh(None).await });

        // 1) Assert ClearProvider is sent before probe proceeds.
        let clear_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ClearProvider")
            .expect("channel closed before ClearProvider");

        match &clear_cmd {
            ProviderWatchCommand::ClearProvider {
                provider_id,
                ack: _,
            } => {
                assert_eq!(
                    provider_id, "test",
                    "ClearProvider should target test plugin"
                );
            }
            other => panic!("expected ClearProvider, got {:?}", other),
        }

        // At this point refresh is blocked waiting for the ack. No ReplaceProvider yet.
        let replace_check = tokio::time::timeout(Duration::from_millis(100), cmd_rx.recv()).await;
        assert!(
            replace_check.is_err(),
            "ReplaceProvider should not arrive before ClearProvider ack"
        );

        // 2) Acknowledge ClearProvider so probe can run.
        if let ProviderWatchCommand::ClearProvider { ack, .. } = clear_cmd {
            let _ = ack.send(());
        }

        // 3) Assert ReplaceProvider arrives with the subscribed file.
        let replace_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ReplaceProvider")
            .expect("channel closed before ReplaceProvider");

        match &replace_cmd {
            ProviderWatchCommand::ReplaceProvider {
                provider_id,
                files,
                ack: _,
            } => {
                assert_eq!(
                    provider_id, "test",
                    "ReplaceProvider should target test plugin"
                );
                assert_eq!(files.len(), 1, "expected 1 subscribed file");
                assert!(
                    files[0].path.to_string_lossy().ends_with("test-dep.json"),
                    "expected test-dep.json, got {:?}",
                    files[0]
                );
            }
            other => panic!("expected ReplaceProvider, got {:?}", other),
        }

        // 4) Acknowledge ReplaceProvider so refresh completes.
        if let ProviderWatchCommand::ReplaceProvider { ack, .. } = replace_cmd {
            let _ = ack.send(());
        }

        // 5) Assert refresh completed successfully and cached the snapshot.
        let snapshots = refresh_handle
            .await
            .expect("refresh task panicked")
            .expect("refresh failed");

        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].provider_id, "test");
        assert_eq!(snapshots[0].lines.len(), 1);

        // Verify cache was written.
        let cached = state.cached_one("test").await;
        assert!(cached.is_some(), "snapshot should be cached");
    }

    #[tokio::test]
    async fn refresh_sends_replace_with_empty_files_when_no_subscriptions() {
        let plugin = test_plugin(
            r#"
            globalThis.__openusage_plugin = {
                probe(ctx) {
                    return {
                        lines: [ctx.line.text({ label: "Status", value: "ok" })]
                    };
                }
            };
            "#,
        );

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let app_data = std::env::temp_dir().join("daemon-ctrl-empty-test");
        std::fs::create_dir_all(&app_data).ok();

        let state = Arc::new(test_daemon(
            vec![plugin],
            app_data,
            "0.0.0-test".to_string(),
            None,
            Some(cmd_tx),
        ));

        let state_clone = Arc::clone(&state);
        let refresh_handle = tokio::spawn(async move { state_clone.refresh(None).await });

        // ClearProvider
        let clear_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ClearProvider")
            .expect("channel closed");
        if let ProviderWatchCommand::ClearProvider { ack, .. } = clear_cmd {
            let _ = ack.send(());
        }

        // ReplaceProvider with empty files
        let replace_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ReplaceProvider")
            .expect("channel closed");

        match &replace_cmd {
            ProviderWatchCommand::ReplaceProvider {
                provider_id,
                files,
                ack: _,
            } => {
                assert_eq!(provider_id, "test");
                assert!(
                    files.is_empty(),
                    "expected empty files when probe calls no subscribeFile"
                );
            }
            other => panic!("expected ReplaceProvider, got {:?}", other),
        }

        if let ProviderWatchCommand::ReplaceProvider { ack, .. } = replace_cmd {
            let _ = ack.send(());
        }

        let snapshots = refresh_handle
            .await
            .expect("refresh task panicked")
            .expect("refresh failed");
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].provider_id, "test");
    }

    #[tokio::test]
    async fn refresh_replace_provider_carries_existence_metadata() {
        // Use a temp directory with one explicitly created file and one
        // missing sibling.  Assert both true and false metadata values
        // in the ReplaceProvider command.
        let tmp = tempfile::tempdir().expect("temp dir");
        let existing_path = tmp.path().join("present.json");
        std::fs::write(&existing_path, "data").expect("write");
        let missing_path = tmp.path().join("absent.json");

        let plugin = test_plugin(&format!(
            r#"
            globalThis.__openusage_plugin = {{
                probe(ctx) {{
                    ctx.host.fs.subscribeFile("{}");
                    ctx.host.fs.subscribeFile("{}");
                    return {{
                        lines: [ctx.line.text({{ label: "Status", value: "ok" }})]
                    }};
                }}
            }};
            "#,
            existing_path.to_string_lossy().replace("\\", "\\\\"),
            missing_path.to_string_lossy().replace("\\", "\\\\"),
        ));

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let app_data = std::env::temp_dir().join("daemon-existence-test");
        std::fs::create_dir_all(&app_data).ok();

        let state = Arc::new(test_daemon(
            vec![plugin],
            app_data,
            "0.0.0-test".to_string(),
            None,
            Some(cmd_tx),
        ));

        let state_clone = Arc::clone(&state);
        let refresh_handle = tokio::spawn(async move { state_clone.refresh(None).await });

        // ClearProvider
        let clear_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ClearProvider")
            .expect("channel closed");
        if let ProviderWatchCommand::ClearProvider { ack, .. } = clear_cmd {
            let _ = ack.send(());
        }

        // ReplaceProvider
        let replace_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ReplaceProvider")
            .expect("channel closed");

        match &replace_cmd {
            ProviderWatchCommand::ReplaceProvider {
                provider_id,
                files,
                ack: _,
            } => {
                assert_eq!(provider_id, "test");
                assert_eq!(files.len(), 2, "expected 2 subscribed files");

                let existing_sub = files
                    .iter()
                    .find(|f| f.path == existing_path)
                    .expect("expected present.json subscription");
                assert!(
                    existing_sub.existed_at_declaration,
                    "present.json should have existed_at_declaration=true"
                );

                let missing_sub = files
                    .iter()
                    .find(|f| f.path == missing_path)
                    .expect("expected absent.json subscription");
                assert!(
                    !missing_sub.existed_at_declaration,
                    "absent.json should have existed_at_declaration=false"
                );
            }
            other => panic!("expected ReplaceProvider, got {:?}", other),
        }

        if let ProviderWatchCommand::ReplaceProvider { ack, .. } = replace_cmd {
            let _ = ack.send(());
        }

        let _ = refresh_handle
            .await
            .expect("refresh task panicked")
            .expect("refresh failed");
    }

    #[tokio::test]
    async fn refresh_uses_default_account_in_single_account_mode() {
        // Single-account mode (no discoverAccounts): probe result.account is ignored.
        // The output always carries the default account.
        let plugin = test_plugin(
            r#"
            globalThis.__openusage_plugin = {
                probe(ctx) {
                    return {
                        account: { id: "custom-id" },
                        lines: [ctx.line.text({ label: "Status", value: "ok" })]
                    };
                }
            };
            "#,
        );

        let app_data = std::env::temp_dir().join("daemon-custom-account-test");
        std::fs::create_dir_all(&app_data).ok();

        let state = Arc::new(test_daemon(
            vec![plugin],
            app_data,
            "0.0.0-test".to_string(),
            None,
            None,
        ));

        let snapshots = state.refresh(None).await.expect("refresh should succeed");
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].provider_id, "test");
        assert_eq!(
            snapshots[0].account,
            AccountRef::default_account(),
            "single-account mode must use default account (probe result.account ignored)"
        );

        // Verify the cached snapshot also has the default account.
        let cached = state.cached(Some(&["test".to_string()])).await;
        assert_eq!(cached.len(), 1, "snapshot should be cached");
        assert_eq!(
            cached[0].account,
            AccountRef::default_account(),
            "cached snapshot must use default account in single-account mode"
        );
    }

    #[tokio::test]
    async fn cache_replacement_removes_stale_account() {
        let plugin = test_plugin(
            r#"
            var discoveries = 0;
            globalThis.__openusage_plugin = {
                discoverAccounts() {
                    return ++discoveries === 1 ? [{id:'default'},{id:'secondary'}] : [{id:'default'}];
                },
                probe(ctx) { return {lines:[ctx.line.text({label:'Account',value:ctx.account.id})]}; }
            };
        "#,
        );
        let app_data = tempfile::tempdir().unwrap();
        let state = test_daemon(
            vec![plugin],
            app_data.path().to_path_buf(),
            "test".into(),
            None,
            None,
        );
        state.refresh(None).await.unwrap();
        assert_eq!(
            state
                .cached(None)
                .await
                .iter()
                .map(|snapshot| snapshot.account.id.as_str())
                .collect::<Vec<_>>(),
            vec!["default", "secondary"]
        );
        state.refresh(None).await.unwrap();
        assert_eq!(
            state
                .cached(None)
                .await
                .iter()
                .map(|snapshot| snapshot.account.id.as_str())
                .collect::<Vec<_>>(),
            vec!["default"]
        );
    }

    #[tokio::test]
    async fn cached_flattened_collection_respects_plugin_order_then_stored_account_order() {
        // Provider order contract: cached() returns items in the order of
        // selected/resolved plugin IDs (loaded order when no filter is given),
        // then in the order stored in each provider's account vector.
        let state = state_with_plugins_and_cache(
            vec!["alpha", "beta"],
            vec![
                CachedPluginSnapshot {
                    provider_id: "alpha".to_string(),
                    display_name: "Alpha".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef::default_account(),
                },
                CachedPluginSnapshot {
                    provider_id: "alpha".to_string(),
                    display_name: "Alpha".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef {
                        id: "secondary".to_string(),
                        origin: "native".to_string(),
                        is_active: true,
                        name: None,
                    },
                },
                CachedPluginSnapshot {
                    provider_id: "beta".to_string(),
                    display_name: "Beta".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef::default_account(),
                },
            ],
        )
        .await;

        // Use the production cached() method with no filter.
        let cached = state.cached(None).await;

        assert_eq!(cached.len(), 3, "should have 3 total snapshots");
        // Provider order: alpha (loaded first), then beta (loaded second).
        assert_eq!(cached[0].provider_id, "alpha");
        assert_eq!(cached[1].provider_id, "alpha");
        assert_eq!(cached[2].provider_id, "beta");
        // Account order within alpha: stored order = default, then secondary.
        assert_eq!(cached[0].account.id, "default");
        assert_eq!(cached[1].account.id, "secondary");
    }

    #[tokio::test]
    async fn cached_with_provider_filter_returns_only_that_providers_accounts() {
        // Provider-scoped filtering: cached(Some(["alpha"])) must return only
        // alpha's account snapshots in stored order, without beta.
        let state = state_with_plugins_and_cache(
            vec!["alpha", "beta"],
            vec![
                CachedPluginSnapshot {
                    provider_id: "alpha".to_string(),
                    display_name: "Alpha".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef::default_account(),
                },
                CachedPluginSnapshot {
                    provider_id: "alpha".to_string(),
                    display_name: "Alpha".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef {
                        id: "secondary".to_string(),
                        origin: "native".to_string(),
                        is_active: true,
                        name: None,
                    },
                },
                CachedPluginSnapshot {
                    provider_id: "beta".to_string(),
                    display_name: "Beta".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef::default_account(),
                },
            ],
        )
        .await;

        let alpha_only = state.cached(Some(&["alpha".to_string()])).await;

        assert_eq!(
            alpha_only.len(),
            2,
            "should return both alpha accounts, not beta"
        );
        assert_eq!(alpha_only[0].provider_id, "alpha");
        assert_eq!(alpha_only[1].provider_id, "alpha");
        // Stored account order: default, then secondary.
        assert_eq!(alpha_only[0].account.id, "default");
        assert_eq!(alpha_only[1].account.id, "secondary");
    }

    #[tokio::test]
    async fn cached_one_selects_default_irrespective_of_vector_order() {
        let state = test_daemon(
            Vec::new(),
            PathBuf::from("."),
            "0.0.0-test".to_string(),
            None,
            None,
        );

        // Insert with non-default account first, default second.
        {
            let mut cache = state.cache.write().await;
            cache.insert(
                "test-provider".to_string(),
                vec![
                    CachedPluginSnapshot {
                        provider_id: "test-provider".to_string(),
                        display_name: "Test".to_string(),
                        plan: None,
                        warning: None,
                        lines: vec![text_line()],
                        fetched_at: now_iso(),
                        account: AccountRef {
                            id: "secondary".to_string(),
                            origin: "native".to_string(),
                            is_active: true,
                            name: None,
                        },
                    },
                    CachedPluginSnapshot {
                        provider_id: "test-provider".to_string(),
                        display_name: "Test".to_string(),
                        plan: None,
                        warning: None,
                        lines: vec![text_line()],
                        fetched_at: now_iso(),
                        account: AccountRef::default_account(),
                    },
                ],
            );
        }

        let result = state.cached_one("test-provider").await;
        assert!(result.is_some(), "cached_one should find a snapshot");
        assert_eq!(
            result.unwrap().account.id,
            "default",
            "should select default account regardless of vector position"
        );
    }

    #[tokio::test]
    async fn cached_one_returns_sole_non_default_account() {
        let state = test_daemon(
            Vec::new(),
            PathBuf::from("."),
            "0.0.0-test".to_string(),
            None,
            None,
        );

        // Single non-default account snapshot.
        {
            let mut cache = state.cache.write().await;
            cache.insert(
                "custom-provider".to_string(),
                vec![CachedPluginSnapshot {
                    provider_id: "custom-provider".to_string(),
                    display_name: "Custom".to_string(),
                    plan: None,
                    warning: None,
                    lines: vec![text_line()],
                    fetched_at: now_iso(),
                    account: AccountRef {
                        id: "custom-account".to_string(),
                        origin: "native".to_string(),
                        is_active: true,
                        name: None,
                    },
                }],
            );
        }

        let result = state.cached_one("custom-provider").await;
        assert!(
            result.is_some(),
            "cached_one should return the sole non-default snapshot"
        );
        assert_eq!(result.unwrap().account.id, "custom-account");
    }

    #[tokio::test]
    async fn cached_one_returns_none_for_multiple_non_default_accounts() {
        let state = test_daemon(
            Vec::new(),
            PathBuf::from("."),
            "0.0.0-test".to_string(),
            None,
            None,
        );

        // Two non-default account snapshots.
        {
            let mut cache = state.cache.write().await;
            cache.insert(
                "multi-provider".to_string(),
                vec![
                    CachedPluginSnapshot {
                        provider_id: "multi-provider".to_string(),
                        display_name: "Multi".to_string(),
                        plan: None,
                        warning: None,
                        lines: vec![text_line()],
                        fetched_at: now_iso(),
                        account: AccountRef {
                            id: "account-a".to_string(),
                            origin: "native".to_string(),
                            is_active: true,
                            name: None,
                        },
                    },
                    CachedPluginSnapshot {
                        provider_id: "multi-provider".to_string(),
                        display_name: "Multi".to_string(),
                        plan: None,
                        warning: None,
                        lines: vec![text_line()],
                        fetched_at: now_iso(),
                        account: AccountRef {
                            id: "account-b".to_string(),
                            origin: "native".to_string(),
                            is_active: true,
                            name: None,
                        },
                    },
                ],
            );
        }

        let result = state.cached_one("multi-provider").await;
        assert!(
            result.is_none(),
            "cached_one should return None for multiple non-default accounts"
        );
    }

    #[tokio::test]
    async fn cached_one_default_preferred_over_sole_non_default() {
        // When both default and non-default exist, default is preferred.
        let state = state_with_cache(vec![
            CachedPluginSnapshot {
                provider_id: "mixed".to_string(),
                display_name: "Mixed".to_string(),
                plan: None,
                warning: None,
                lines: vec![text_line()],
                fetched_at: now_iso(),
                account: AccountRef {
                    id: "other".to_string(),
                    origin: "native".to_string(),
                    is_active: true,
                    name: None,
                },
            },
            CachedPluginSnapshot {
                provider_id: "mixed".to_string(),
                display_name: "Mixed".to_string(),
                plan: None,
                warning: None,
                lines: vec![text_line()],
                fetched_at: now_iso(),
                account: AccountRef::default_account(),
            },
        ])
        .await;

        let result = state.cached_one("mixed").await;
        assert!(result.is_some(), "cached_one should find default");
        assert_eq!(result.unwrap().account.id, "default");
    }

    #[tokio::test]
    async fn reset_sees_all_accounts_and_deduplicates_provider() {
        let state = state_with_cache(vec![
            CachedPluginSnapshot {
                provider_id: "stale-provider".to_string(),
                display_name: "Stale".to_string(),
                plan: None,
                warning: None,
                lines: vec![progress_line(Some(iso_from_now(-20)))],
                fetched_at: now_iso(),
                account: AccountRef::default_account(),
            },
            CachedPluginSnapshot {
                provider_id: "stale-provider".to_string(),
                display_name: "Stale".to_string(),
                plan: None,
                warning: None,
                lines: vec![progress_line(Some(iso_from_now(-10)))],
                fetched_at: now_iso(),
                account: AccountRef {
                    id: "secondary".to_string(),
                    origin: "native".to_string(),
                    is_active: true,
                    name: None,
                },
            },
            CachedPluginSnapshot {
                provider_id: "fresh-provider".to_string(),
                display_name: "Fresh".to_string(),
                plan: None,
                warning: None,
                lines: vec![progress_line(Some(iso_from_now(120)))],
                fetched_at: now_iso(),
                account: AccountRef::default_account(),
            },
        ])
        .await;

        let stale_ids = state.provider_ids_with_past_resets(5).await;
        assert_eq!(
            stale_ids,
            vec!["stale-provider".to_string()],
            "should return each stale provider once, not per-account"
        );
    }

    #[tokio::test]
    async fn refresh_with_discovery_stores_two_accounts_then_empty_discovery_clears() {
        let plugin = test_plugin(
            r#"
        var discoveryCalls = 0;
        globalThis.__openusage_plugin = {
            probe(ctx) {
                return { lines: [ctx.line.text({ label: "Account", value: ctx.account.id })] };
            },
            discoverAccounts() {
                if (++discoveryCalls > 1) return [];
                return [{ id: "work" }, { id: "personal" }];
            }
        };
        "#,
        );
        let app_data = tempfile::tempdir().expect("app data");
        let state = test_daemon(
            vec![plugin],
            app_data.path().to_path_buf(),
            "0.0.0-test".to_string(),
            None,
            None,
        );
        let first = state.refresh(None).await.expect("first refresh");
        assert_eq!(
            first
                .iter()
                .map(|snapshot| snapshot.account.id.as_str())
                .collect::<Vec<_>>(),
            vec!["work", "personal"]
        );
        assert_eq!(state.cached(None).await.len(), 2);

        // A later empty authoritative discovery replaces the same provider's account vector.
        let empty = state.refresh(None).await.expect("empty refresh");
        assert!(empty.is_empty());
        assert!(state.cached(None).await.is_empty());
    }

    #[tokio::test]
    async fn refresh_monitor_lifecycle_unions_discovery_and_account_subscriptions() {
        // Monitor lifecycle: one ClearProvider/ReplaceProvider pair per provider,
        // with subscriptions from both discovery and account probes unioned.
        let plugin = test_plugin(
            r#"
            globalThis.__openusage_plugin = {
                probe(ctx) {
                    ctx.host.fs.subscribeFile("/tmp/probe-" + ctx.account.id + ".json");
                    return { lines: [ctx.line.text({ label: "Status", value: "ok" })] };
                },
                discoverAccounts(ctx) {
                    ctx.host.fs.subscribeFile("/tmp/discovery-dep.json");
                    return [
                        { id: "a" },
                        { id: "b" }
                    ];
                }
            };
            "#,
        );

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let app_data = std::env::temp_dir().join("daemon-monitor-discovery-test");
        std::fs::create_dir_all(&app_data).ok();

        let state = Arc::new(test_daemon(
            vec![plugin],
            app_data,
            "0.0.0-test".to_string(),
            None,
            Some(cmd_tx),
        ));

        let state_clone = Arc::clone(&state);
        let refresh_handle = tokio::spawn(async move { state_clone.refresh(None).await });

        // 1) ClearProvider
        let clear_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ClearProvider")
            .expect("channel closed");
        match &clear_cmd {
            ProviderWatchCommand::ClearProvider {
                provider_id,
                ack: _,
            } => {
                assert_eq!(provider_id, "test");
            }
            other => panic!("expected ClearProvider, got {:?}", other),
        }
        if let ProviderWatchCommand::ClearProvider { ack, .. } = clear_cmd {
            let _ = ack.send(());
        }

        // 2) ReplaceProvider with unioned subscriptions
        // (discovery-dep.json + probe-a.json + probe-b.json)
        let replace_cmd = tokio::time::timeout(Duration::from_secs(5), cmd_rx.recv())
            .await
            .expect("timeout waiting for ReplaceProvider")
            .expect("channel closed");

        match &replace_cmd {
            ProviderWatchCommand::ReplaceProvider {
                provider_id,
                files,
                ack: _,
            } => {
                assert_eq!(provider_id, "test");
                assert_eq!(files.len(), 3, "expected 3 unioned subscriptions");
                let paths: Vec<String> = files
                    .iter()
                    .map(|f| f.path.to_string_lossy().to_string())
                    .collect();
                assert!(paths.iter().any(|p| p.ends_with("discovery-dep.json")));
                assert!(paths.iter().any(|p| p.ends_with("probe-a.json")));
                assert!(paths.iter().any(|p| p.ends_with("probe-b.json")));
            }
            other => panic!("expected ReplaceProvider, got {:?}", other),
        }
        if let ProviderWatchCommand::ReplaceProvider { ack, .. } = replace_cmd {
            let _ = ack.send(());
        }

        let snapshots = refresh_handle
            .await
            .expect("refresh task panicked")
            .expect("refresh failed");
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].account.id, "a");
        assert_eq!(snapshots[1].account.id, "b");
    }

    #[tokio::test]
    async fn auth_sources_refresh_filters_probes_and_clears_cache_without_losing_discovery_watches()
    {
        let plugin = test_plugin(
            r#"
            globalThis.__openusage_plugin = {
                discoverAccounts(ctx) {
                    ctx.host.fs.subscribeFile(ctx.app.appDataDir + "/discovery.json");
                    return [{id: "local"}, {id: "remote", origin: "opencode"}];
                },
                probe(ctx) {
                    ctx.host.fs.subscribeFile(ctx.app.appDataDir + "/probe-" + ctx.account.id + ".json");
                    return {lines: [ctx.line.text({label: "Status", value: "ok"})]};
                }
            };
        "#,
        );
        let tmp = tempfile::tempdir().expect("temporary app data");
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let sources = serde_yaml::from_str("default: [native]").expect("parse sources");
        let mut state = test_daemon(
            vec![plugin],
            tmp.path().to_path_buf(),
            "0.0.0-test".to_string(),
            None,
            Some(cmd_tx),
        )
        .with_enabled_auth_sources(sources);

        let monitor = tokio::spawn(async move {
            for expected in [
                vec!["discovery.json", "probe-local.json"],
                vec!["discovery.json"],
            ] {
                let clear = cmd_rx.recv().await.expect("clear command");
                let ProviderWatchCommand::ClearProvider { provider_id, ack } = clear else {
                    panic!("expected clear before discovery");
                };
                assert_eq!(provider_id, "test");
                ack.send(()).expect("acknowledge clear");
                let replace = cmd_rx.recv().await.expect("replace command");
                let ProviderWatchCommand::ReplaceProvider {
                    provider_id,
                    files,
                    ack,
                } = replace
                else {
                    panic!("expected replace after probing");
                };
                assert_eq!(provider_id, "test");
                let names: Vec<&str> = files
                    .iter()
                    .map(|file| {
                        file.path
                            .file_name()
                            .expect("filename")
                            .to_str()
                            .expect("UTF-8 filename")
                    })
                    .collect();
                assert_eq!(
                    names, expected,
                    "excluded probes must not register dependencies"
                );
                ack.send(()).expect("acknowledge replace");
            }
        });

        let first = tokio::time::timeout(Duration::from_secs(5), state.refresh(None))
            .await
            .expect("first refresh timeout")
            .expect("first refresh");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].account.id, "local");
        assert_eq!(state.cached(None).await.len(), 1);

        state.enabled_auth_sources = serde_yaml::from_str("default: []").expect("disable sources");
        let empty = tokio::time::timeout(Duration::from_secs(5), state.refresh(None))
            .await
            .expect("empty refresh timeout")
            .expect("empty refresh");
        assert!(empty.is_empty());
        assert!(state.cached(None).await.is_empty());
        assert!(state.cached_one("test").await.is_none());
        assert!(
            state.has_plugin("test"),
            "source selection must not disable the plugin"
        );
        monitor.await.expect("monitor assertions");
    }

    #[tokio::test]
    async fn refresh_with_discovery_exception_replaces_two_accounts_with_provider_error() {
        let plugin = test_plugin(
            r#"
        var discoveryCalls = 0;
        globalThis.__openusage_plugin = {
            probe(ctx) {
                return { lines: [ctx.line.text({ label: "Account", value: ctx.account.id })] };
            },
            discoverAccounts() {
                if (++discoveryCalls > 1) throw "discovery-exception";
                return [{ id: "work" }, { id: "personal" }];
            }
        };
        "#,
        );
        let app_data = tempfile::tempdir().expect("app data");
        let state = test_daemon(
            vec![plugin],
            app_data.path().to_path_buf(),
            "0.0.0-test".to_string(),
            None,
            None,
        );
        let first = state.refresh(None).await.expect("first refresh");
        assert_eq!(
            first
                .iter()
                .map(|snapshot| snapshot.account.id.as_str())
                .collect::<Vec<_>>(),
            vec!["work", "personal"]
        );
        assert_eq!(state.cached(None).await.len(), 2);

        let failed = state.refresh(None).await.expect("discovery error output");
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].account, AccountRef::default_account());
        assert!(
            failed[0].lines[0]
                .to_string()
                .contains("discovery-exception")
        );
        let cached = state.cached(None).await;
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].account, AccountRef::default_account());
        assert!(
            cached[0].lines[0]
                .to_string()
                .contains("discovery-exception")
        );
    }
    #[tokio::test]
    async fn canceled_caller_keeps_the_actual_serialization_lock_until_owned_completion() {
        use crate::plugin_engine::executor::SandboxExecutorOptions;
        use std::sync::Condvar;
        let app_data = tempfile::tempdir().unwrap();
        let (entered_tx, entered_rx) = oneshot::channel();
        let entered = Arc::new(StdMutex::new(Some(entered_tx)));
        let release = Arc::new((StdMutex::new(false), Condvar::new()));
        struct ReleaseOnDrop(Arc<(StdMutex<bool>, Condvar)>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                *self.0.0.lock().unwrap() = true;
                self.0.1.notify_all();
            }
        }
        let release_guard = ReleaseOnDrop(Arc::clone(&release));
        let native_release = Arc::clone(&release);
        let executor = PluginExecutor::spawn(
            PluginExecutorConfig::new(app_data.path(), "test").with_sandbox(
                SandboxExecutorOptions::new(app_data.path()).with_before_plugin(Arc::new(
                    move |ctx| {
                        let entered = Arc::clone(&entered);
                        let release = Arc::clone(&native_release);
                        let block = rquickjs::Function::new(ctx.clone(), move || {
                            if let Some(entered) = entered.lock().unwrap().take() {
                                let _ = entered.send(());
                            }
                            let (lock, condition) = &*release;
                            let mut released = lock.lock().unwrap();
                            while !*released {
                                released = condition.wait(released).unwrap();
                            }
                        })
                        .map_err(|error| error.to_string())?;
                        ctx.globals()
                            .set("__block_probe", block)
                            .map_err(|error| error.to_string())
                    },
                )),
            ),
        )
        .unwrap();
        let plugin = test_plugin(
            r#"
            globalThis.__openusage_plugin = {
                probe(ctx) { __block_probe(); return {lines:[ctx.line.text({label:'Ready',value:'yes'})]}; }
            };
        "#,
        );
        let state = Arc::new(DaemonState::new(vec![plugin], executor.clone(), None));
        let caller = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.refresh(None).await })
        };
        entered_rx.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(
            state.refresh_lock.try_lock().is_err(),
            "owned work must hold the actual serialization lock after caller cancellation"
        );
        drop(release_guard);
        executor.stats().await.unwrap();
        let acquired = tokio::time::timeout(Duration::from_secs(3), state.refresh_lock.lock())
            .await
            .unwrap();
        assert_eq!(
            state.cached(None).await.len(),
            1,
            "publication precedes releasing serialization"
        );
        drop(acquired);
        executor.close().await.unwrap();
    }

    #[tokio::test]
    async fn stopping_rejects_new_refresh_without_accepting_owner_work() {
        let app_data = tempfile::tempdir().unwrap();
        let state = test_daemon(
            vec![test_plugin(
                "globalThis.__openusage_plugin = {probe(){throw 'must not run';}};",
            )],
            app_data.path().to_path_buf(),
            "test".into(),
            None,
            None,
        );
        state.stop_refreshes();
        let error = state.refresh(None).await.unwrap_err();
        assert!(error.to_string().contains("daemon is stopping"));
        assert!(state.executor.stats().await.unwrap().providers.is_empty());
        assert!(state.drain_refreshes().await);
    }
}
