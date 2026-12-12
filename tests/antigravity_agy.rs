#[path = "support/hermetic.rs"]
mod hermetic;

use openusage_cli::plugin_engine::{manifest, runtime};
use serde_json::{Value, json};
use std::path::Path;

fn vendor_plugins() -> Vec<manifest::LoadedPlugin> {
    manifest::load_plugins_from_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("vendor/crossusage/plugins"),
    )
}

fn plugin_with_observation() -> manifest::LoadedPlugin {
    let mut plugin = vendor_plugins()
        .into_iter()
        .find(|plugin| plugin.manifest.id == "antigravity")
        .expect("load the merged Antigravity plugin");
    let usage_response = serde_json::to_string(&json!({
        "status": "ok",
        "data": {
            "status": "SUCCESS",
            "command": {
                "name": "usage",
                "data": {"groups": [{"buckets": [{
                    "id": "gemini-5h",
                    "window": "5h",
                    "remaining_fraction": 0.75,
                    "reset_time": "2027-01-16T09:00:00Z"
                }]}]}
            }
        }
    }))
    .unwrap();
    let harness = r#"
        ;(function() {
            var originalProbe = globalThis.__openusage_plugin.probe;
            globalThis.__openusage_plugin.probe = function(ctx) {
                var observed = {
                    bridgeMissing: !ctx.host.agy || typeof ctx.host.agy.usage !== "function",
                    discoveries: [], agyCalls: 0, credentialReads: 0,
                    keychainReads: 0, keychainWrites: [], httpRequests: 0
                };
                ctx.host.ls.discover = function(options) {
                    observed.discoveries.push(options.processName);
                    return null;
                };
                ctx.util.readProviderCredential = function() {
                    observed.credentialReads++;
                    return null;
                };
                ctx.host.agy = ctx.host.agy || {};
                ctx.host.agy.usage = function() {
                    observed.agyCalls++;
                    return __USAGE_RESPONSE__;
                };
                ctx.host.keychain = {
                    readGenericPassword: function() { observed.keychainReads++; return null; },
                    writeGenericPassword: function() { observed.keychainWrites.push("generic"); },
                    writeGenericPasswordForAccount: function() { observed.keychainWrites.push("account"); },
                    writeGenericPasswordForCurrentUser: function() { observed.keychainWrites.push("current-user"); }
                };
                ctx.host.http.request = function() {
                    observed.httpRequests++;
                    throw new Error("unexpected provider request");
                };
                ctx.host.antigravityLogs = ctx.host.antigravityLogs || {};
                ctx.host.antigravityLogs.queryDaily = function() {
                    return {status:"no_data", data:{daily:[]}};
                };
                var result = originalProbe(ctx);
                result.lines.push(ctx.line.text({label:"Observation", value:JSON.stringify(observed)}));
                return result;
            };
        })();
        "#
        .replace("__USAGE_RESPONSE__", &usage_response);
    plugin.entry_script.push_str(&harness);
    plugin
}

#[test]
fn retired_antigravity_plugin_ids_are_not_discovered() {
    let plugins = vendor_plugins();
    let ids: Vec<&str> = plugins
        .iter()
        .map(|plugin| plugin.manifest.id.as_str())
        .collect();
    assert!(ids.contains(&"antigravity"));
    assert!(!ids.contains(&"antigravity-cli"));
    assert!(!ids.contains(&"antigravity-ide"));
}

#[test]
fn merged_antigravity_uses_agy_after_ls_misses_without_keychain_writes() {
    let Some(paths) =
        hermetic::enter("merged_antigravity_uses_agy_after_ls_misses_without_keychain_writes")
    else {
        return;
    };
    let plugin = plugin_with_observation();
    let result = runtime::run_probe_in_sandbox(
        &plugin,
        &paths.app_data,
        "test",
        Some(&paths.overrides),
        &paths.root,
    );
    assert_eq!(result.outputs.len(), 1, "{:?}", result.outputs);
    let output = serde_json::to_value(&result.outputs[0]).unwrap();
    assert_eq!(output["providerId"], "antigravity");
    assert_eq!(output["lines"][0]["label"], "Session", "{output}");
    assert_eq!(output["lines"][0]["used"], 25.0, "{output}");
    assert_eq!(output["lines"][0]["limit"], 100.0, "{output}");
    assert_eq!(
        output["lines"][0]["periodDurationMs"], 18_000_000,
        "{output}"
    );

    let observation = output["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["label"] == "Observation")
        .expect("probe observation line");
    let observed: Value = serde_json::from_str(observation["value"].as_str().unwrap()).unwrap();
    assert_eq!(observed["bridgeMissing"], false);
    assert_eq!(observed["discoveries"], json!(["language_server", "agy"]));
    assert_eq!(observed["agyCalls"], 1);
    assert_eq!(observed["credentialReads"], 1);
    assert_eq!(observed["keychainReads"], 0);
    assert_eq!(observed["keychainWrites"], json!([]));
    assert_eq!(observed["httpRequests"], 0);
}

#[test]
fn unavailable_agy_falls_back_without_unapproved_side_effects() {
    let Some(paths) = hermetic::enter("unavailable_agy_falls_back_without_unapproved_side_effects")
    else {
        return;
    };
    let observation_path = paths.root.join("agy-fallback-observation.json");
    let mut plugin = vendor_plugins()
        .into_iter()
        .find(|plugin| plugin.manifest.id == "antigravity")
        .expect("load the merged Antigravity plugin");
    let harness = r#"
        ;(function() {
            var ctx = globalThis.__openusage_ctx;
            var originalProbe = globalThis.__openusage_plugin.probe;
            var write = ctx.host.fs.writeText;
            var observed = {agyCalls:0, credentialReads:0, keychainReads:[], keychainWrites:0, httpRequests:0};
            var observationPath = __PATH__;
            function persist() { write(observationPath, JSON.stringify(observed)); }
            ctx.host.ls.discover = function() { return null; };
            ctx.util.readProviderCredential = function() {
                observed.credentialReads++;
                return null;
            };
            ctx.host.agy.usage = function() {
                observed.agyCalls++;
                return {status:"not_found"};
            };
            ctx.host.keychain = {
                readGenericPassword: function(service, account) {
                    observed.keychainReads.push([service, account === undefined ? null : account]);
                    return null;
                },
                writeGenericPassword: function() { observed.keychainWrites++; },
                writeGenericPasswordForAccount: function() { observed.keychainWrites++; },
                writeGenericPasswordForCurrentUser: function() { observed.keychainWrites++; }
            };
            ctx.host.http.request = function() {
                observed.httpRequests++;
                throw new Error("unexpected provider request");
            };
            ctx.host.antigravityLogs = ctx.host.antigravityLogs || {};
            ctx.host.antigravityLogs.queryDaily = function() {
                return {status:"no_data", data:{daily:[]}};
            };
            globalThis.__openusage_plugin.probe = function(ctx) {
                try {
                    return originalProbe(ctx);
                } catch (error) {
                    persist();
                    throw error;
                }
            };
        })();
        "#
    .replace(
        "__PATH__",
        &serde_json::to_string(&observation_path.to_string_lossy()).unwrap(),
    );
    plugin.entry_script.push_str(&harness);

    let result = runtime::run_probe_in_sandbox(
        &plugin,
        &paths.app_data,
        "test",
        Some(&paths.overrides),
        &paths.root,
    );
    assert_eq!(result.outputs.len(), 1, "{:?}", result.outputs);
    let output = serde_json::to_value(&result.outputs[0]).unwrap();
    assert_eq!(output["providerId"], "antigravity");
    assert_eq!(output["lines"][0]["label"], "Error");
    assert_eq!(
        output["lines"][0]["text"],
        "Start Antigravity or run `agy` and try again."
    );

    let observed: Value =
        serde_json::from_slice(&std::fs::read(observation_path).unwrap()).unwrap();
    assert_eq!(observed["agyCalls"], 1);
    assert_eq!(observed["credentialReads"], 2);
    assert_eq!(
        observed["keychainReads"],
        json!([["gemini", "antigravity"], ["gemini", null]])
    );
    assert_eq!(observed["keychainWrites"], 0);
    assert_eq!(observed["httpRequests"], 0);
}
