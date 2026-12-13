// Standalone newline-delimited stdio MCP fixture. Tests compile this file
// directly with rustc so no closed-source or installed MCP server is needed.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

fn main() -> io::Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let github_stdio = args.first().map(String::as_str) == Some("stdio");
    let scenario = if github_stdio {
        "github_stdio"
    } else {
        args.first().map(String::as_str).unwrap_or("normal")
    };
    let marker = if github_stdio {
        args.get(2).map(Path::new)
    } else {
        args.get(1).map(Path::new)
    };
    append(marker, "start\n")?;
    if scenario == "r4_spawn_exit" {
        return Ok(());
    }
    if scenario == "stderr_redaction" {
        let secret = args.get(2).map(String::as_str).unwrap_or("missing-secret");
        let cwd = env::current_dir()?.to_string_lossy().into_owned();
        eprintln!("provider diagnostic token={secret} cwd={cwd}");
        eprintln!("Authorization: Bearer r2-synthetic-header-canary");
    }
    if scenario == "github_stdio" {
        append(
            marker,
            if args.get(1).map(String::as_str) == Some("--read-only") {
                "github-stdio-read-only-args-ok\n"
            } else {
                "github-stdio-read-only-args-bad\n"
            },
        )?;
    }
    if scenario == "execution_context" {
        append(
            marker,
            if env::var("GITHUB_PERSONAL_ACCESS_TOKEN").as_deref()
                == Ok("github-provider-secret-value")
            {
                "github-env-ok\n"
            } else {
                "github-env-bad\n"
            },
        )?;
        append(
            marker,
            if env::var("WEBCODEX_MCP_MAPPED_CHILD").as_deref()
                == Ok("mapped-provider-secret-value")
            {
                "mapped-env-ok\n"
            } else {
                "mapped-env-bad\n"
            },
        )?;
        append(
            marker,
            if env::var_os("WEBCODEX_MCP_UNLISTED").is_none() {
                "unlisted-env-cleared\n"
            } else {
                "unlisted-env-leaked\n"
            },
        )?;
        append(
            marker,
            if env::var_os("PATH").is_none() {
                "path-cleared\n"
            } else {
                "path-leaked\n"
            },
        )?;
        #[cfg(windows)]
        append(
            marker,
            if env::var_os("SYSTEMROOT").is_some() {
                "systemroot-bootstrap-ok\n"
            } else {
                "systemroot-bootstrap-missing\n"
            },
        )?;
        let cwd_matches = match (args.get(2), env::current_dir()) {
            (Some(expected), Ok(current)) => {
                std::fs::canonicalize(current).ok() == std::fs::canonicalize(expected).ok()
            }
            _ => false,
        };
        append(marker, if cwd_matches { "cwd-ok\n" } else { "cwd-bad\n" })?;
    }
    let mut reader = BufReader::new(io::stdin().lock());
    let mut writer = io::stdout().lock();
    let mut calls = 0usize;
    let mut lists = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let method = string_field(&line, "method").unwrap_or_default();
        let id = u64_field(&line, "id").unwrap_or(0);
        match method.as_str() {
            "initialize" => {
                append(marker, "initialize\n")?;
                if r2_fault(scenario, "initialize", marker, &mut writer)? {
                    return Ok(());
                }
                if scenario == "init_crash"
                    || (scenario == "init_crash_once" && marker_count(marker, "initialize") == 1)
                {
                    return Ok(());
                }
                if scenario == "init_timeout" {
                    thread::sleep(Duration::from_secs(6));
                }
                if scenario == "r4_init_wait_stdin_close" {
                    // No initialize reply: a local cancellation would close
                    // stdin and cause a subsequent real pipe EOF.
                    let mut ignored = String::new();
                    reader.read_line(&mut ignored)?;
                    return Ok(());
                }
                if scenario == "init_ping" {
                    send(
                        &mut writer,
                        r#"{"jsonrpc":"2.0","method":"ping","id":"init-ping"}"#,
                    )?;
                    let mut reply = String::new();
                    reader.read_line(&mut reply)?;
                    append(
                        marker,
                        if reply.contains(r#""id":"init-ping""#) && reply.contains(r#""result":{}"#)
                        {
                            "init-ping-ok\n"
                        } else {
                            "init-ping-bad\n"
                        },
                    )?;
                }
                if scenario == "r2_missing_server_info" {
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"2025-06-18","capabilities":{{"tools":{{}}}}}}}}"#
                        ),
                    )?;
                    continue;
                }
                let capabilities = if scenario == "init_missing_tools" {
                    r#"{}"#
                } else {
                    r#"{"tools":{}}"#
                };
                let protocol_version = match scenario {
                    "legacy_protocol" => "2025-03-26",
                    "e05_latest_protocol" => "2025-11-25",
                    "unsupported_protocol" => "2099-01-01",
                    "no_initialize_protocol" => "2026-07-28",
                    _ => "2025-06-18",
                };
                send(
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"{protocol_version}","capabilities":{capabilities},"serverInfo":{{"name":"fake-bridge","version":"1"}}}}}}"#
                    ),
                )?;
            }
            "notifications/initialized" => {
                append(marker, "initialized\n")?;
                if scenario == "r2_exit_after_initialize" {
                    wait_gate(marker, "r2-exit")?;
                    return Ok(());
                }
            }
            "tools/list" => {
                lists += 1;
                append(marker, "list\n")?;
                if r2_fault(scenario, "list", marker, &mut writer)? {
                    return Ok(());
                }
                let r3_queued = scenario.starts_with("r3_queued_list_");
                if r3_queued {
                    append(marker, "r3-queued\n")?;
                    wait_gate(marker, "r3-release")?;
                }
                if scenario == "slow_second_list" && lists == 2 {
                    append(marker, "preflight-wait\n")?;
                    thread::sleep(Duration::from_millis(250));
                }
                if scenario == "notifications" {
                    send(
                        &mut writer,
                        r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#,
                    )?;
                }
                if scenario == "notification_flood" {
                    for progress in 0..40 {
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":"flood","progress":{progress}}}}}"#
                            ),
                        )?;
                    }
                    continue;
                }
                if scenario == "oversized_message" {
                    let padding_bytes = args
                        .get(2)
                        .and_then(|value| value.parse::<usize>().ok())
                        .unwrap_or(7 * 1024 * 1024);
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"padding":"{}","tools":[]}}}}"#,
                            "x".repeat(padding_bytes)
                        ),
                    )?;
                    continue;
                }
                if scenario == "malformed" {
                    send(&mut writer, "{not-json")?;
                    continue;
                }
                if scenario == "unknown_id" {
                    send(
                        &mut writer,
                        r#"{"jsonrpc":"2.0","id":999999,"result":{"tools":[]}}"#,
                    )?;
                    continue;
                }
                if scenario == "paginated_list" && lists == 1 {
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[],"nextCursor":"more"}}}}"#
                        ),
                    )?;
                    continue;
                }
                if scenario == "pagination_loop" {
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[],"nextCursor":"more"}}}}"#
                        ),
                    )?;
                    continue;
                }
                if scenario == "catalog_metadata_depth" {
                    let mut metadata = "{}".to_string();
                    for _ in 0..17 {
                        metadata = format!(r#"{{"next":{metadata}}}"#);
                    }
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[],"_meta":{metadata}}}}}"#
                        ),
                    )?;
                    continue;
                }
                if matches!(
                    scenario,
                    "wide_catalog" | "tool_node_overflow" | "catalog_byte_overflow"
                ) {
                    let (tool_count, enum_items, description_bytes) = match scenario {
                        "wide_catalog" => (2, 2100, 0),
                        "tool_node_overflow" => (1, 4096, 0),
                        _ => (18, 0, 60 * 1024),
                    };
                    let choices = (0..enum_items)
                        .map(|value| value.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    let description = "x".repeat(description_bytes);
                    let mut tools = vec![r#"{"name":"echo","inputSchema":{"type":"object","properties":{"value":{"type":"string"}}}}"#.to_string()];
                    for index in 0..tool_count {
                        tools.push(format!(
                            r#"{{"name":"choice_{index}","description":"{description}","inputSchema":{{"type":"object","properties":{{"choice":{{"enum":[{choices}]}}}}}}}}"#
                        ));
                    }
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[{}]}}}}"#,
                            tools.join(",")
                        ),
                    )?;
                    continue;
                }
                if scenario == "e05_list_version_extension" {
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"business-version","tools":[{{"name":"echo","inputSchema":{{"type":"object","properties":{{"value":{{"type":"string"}}}}}}}}]}}}}"#
                        ),
                    )?;
                    continue;
                }
                let description =
                    if scenario == "bad_tools" || (scenario == "bad_second_list" && lists >= 2) {
                        // One byte past the 256 KiB MCP wire hard limit.
                        "x".repeat(256 * 1024 + 1)
                    } else if scenario == "larger_description" {
                        "x".repeat(96 * 1024)
                    } else if scenario == "long_description" {
                        "x".repeat(20_000)
                    } else {
                        "Persistent fake echo".to_string()
                    };
                let value_type = if (scenario == "schema_change" && lists >= 2)
                    || (scenario == "recover_schema_change" && marker_count(marker, "start") >= 2)
                {
                    "number"
                } else {
                    "string"
                };
                send(
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[{{"name":"echo","description":"{description}","inputSchema":{{"type":"object","properties":{{"value":{{"type":"{value_type}"}}}}}}}}]}}}}"#
                    ),
                )?;
                if r3_queued {
                    if scenario.ends_with("_malformed") {
                        send(&mut writer, "{not-json")?;
                    }
                    return Ok(());
                }
                if scenario == "idle_ping" && lists == 1 {
                    for (request, expected_id) in [
                        (r#"{"jsonrpc":"2.0","id":14,"method":"ping"}"#, r#""id":14"#),
                        (
                            r#"{"jsonrpc":"2.0","id":"provider-14","method":"ping"}"#,
                            r#""id":"provider-14""#,
                        ),
                        (r#"{"jsonrpc":"2.0","id":15,"method":"ping"}"#, r#""id":15"#),
                    ] {
                        send(&mut writer, request)?;
                        let mut reply = String::new();
                        reader.read_line(&mut reply)?;
                        append(
                            marker,
                            if reply.contains(expected_id) && reply.contains(r#""result":{}"#) {
                                "ping-ok\n"
                            } else {
                                "ping-bad\n"
                            },
                        )?;
                    }
                }
                if scenario == "exit_after_list" {
                    return Ok(());
                }
                if scenario == "notifications" {
                    send(
                        &mut writer,
                        r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"queued"}}"#,
                    )?;
                }
                if scenario == "duplicate_id" {
                    send(
                        &mut writer,
                        &format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[]}}}}"#),
                    )?;
                }
            }
            "tools/call" => {
                calls += 1;
                append(marker, "call\n")?;
                if calls == 2 && r2_fault(scenario, "call", marker, &mut writer)? {
                    return Ok(());
                }
                let r3_queued = scenario.starts_with("r3_queued_call_");
                if r3_queued {
                    append(marker, "r3-queued\n")?;
                    wait_gate(marker, "r3-release")?;
                }
                if scenario == "meta_forbidden"
                    && ["clientInfo", "protocolVersion", "clientCapabilities"]
                        .iter()
                        .any(|field| line.contains(field))
                {
                    send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32602,"message":"caller metadata crossed gateway boundary"}}}}"#
                        ),
                    )?;
                    continue;
                }
                let call_scenario = scenario
                    .strip_prefix("r3_history_")
                    .map(|kind| if calls == 1 { "normal" } else { kind })
                    .unwrap_or(scenario);
                match call_scenario {
                    "crash" | "recover_schema_change" => return Ok(()),
                    "notifications" => {
                        send(
                            &mut writer,
                            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"call","progress":1}}"#,
                        )?;
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"call-{calls}"}}],"structuredContent":{{"call":{calls}}},"isError":false}}}}"#
                            ),
                        )?;
                    }
                    "e05_call_version_extension" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"business-version","content":[{{"type":"text","text":"extension-ok"}}],"structuredContent":{{"protocolVersion":"business-version"}},"isError":false}}}}"#
                        ),
                    )?,
                    "call_ping" => {
                        send(
                            &mut writer,
                            r#"{"jsonrpc":"2.0","id":"during-call","method":"ping"}"#,
                        )?;
                        let mut reply = String::new();
                        reader.read_line(&mut reply)?;
                        append(
                            marker,
                            if reply.contains(r#""id":"during-call""#)
                                && reply.contains(r#""result":{}"#)
                            {
                                "call-ping-ok\n"
                            } else {
                                "call-ping-bad\n"
                            },
                        )?;
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"ping-during-call"}}],"isError":false}}}}"#
                            ),
                        )?;
                    }
                    "callback" => {
                        send(
                            &mut writer,
                            r#"{"jsonrpc":"2.0","id":9000,"method":"sampling/createMessage","params":{}}"#,
                        )?;
                        let mut reply = String::new();
                        reader.read_line(&mut reply)?;
                        append(
                            marker,
                            if reply.contains(r#""code":-32601"#) && reply.contains(r#""id":9000"#)
                            {
                                "callback-rejected\n"
                            } else {
                                "callback-wrong\n"
                            },
                        )?;
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"callback-denied"}}],"isError":false}}}}"#
                            ),
                        )?;
                    }
                    "timeout" => {
                        thread::sleep(Duration::from_secs(6));
                    }
                    "slow" => {
                        thread::sleep(Duration::from_secs(6));
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"slow"}}],"isError":false}}}}"#
                            ),
                        )?;
                    }
                    "rpc_error" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32001,"message":"fixture error"}}}}"#
                        ),
                    )?,
                    "large_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"{}"}}],"structuredContent":{{"payload":"{}"}},"isError":false}}}}"#,
                            "x".repeat(192 * 1024),
                            "y".repeat(192 * 1024)
                        ),
                    )?,
                    "image_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"}}],"isError":false}}}}"#
                        ),
                    )?,
                    "embedded_resource" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource","resource":{{"uri":"https://github.com/example/repo/blob/main/README.md","mimeType":"text/plain","text":"embedded repository file contents"}}}}],"isError":false}}}}"#
                        ),
                    )?,
                    "embedded_blob" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource","resource":{{"uri":"https://github.com/example/repo/blob/main/archive.bin","mimeType":"application/octet-stream","blob":"YmluYXJ5IHBheWxvYWQ="}}}}],"isError":false}}}}"#
                        ),
                    )?,
                    "mixed_content_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"before"}},{{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"}},{{"type":"resource_link","uri":"blockbench://project/model.bbmodel","name":"model.bbmodel","title":"Model","description":"Current project","mimeType":"application/json","size":1024,"annotations":{{"audience":["user"],"priority":0.5}},"icons":[{{"src":"https://example.com/icon.png","mimeType":"image/png"}}],"_meta":{{"providerExtension":true}}}},{{"type":"text","text":"after"}}],"structuredContent":{{"kind":"mixed"}},"isError":false}}}}"#
                        ),
                    )?,
                    "success_then_business_error" if calls >= 2 => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"business failure"}}],"isError":true}}}}"#
                        ),
                    )?,
                    "image_error_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"/9j/","mimeType":"image/jpeg"}}],"structuredContent":{{"code":"IMAGE_ERROR"}},"isError":true}}}}"#
                        ),
                    )?,
                    "max_image_result" => {
                        let data = format!("iVBORw0KGgoA{}AA==", "AAAA".repeat(1_398_098));
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"{data}","mimeType":"image/png"}}],"isError":false}}}}"#
                            ),
                        )?;
                    }
                    "oversized_image" => {
                        let data = "AAAA".repeat(1_398_102);
                        send(
                            &mut writer,
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"{data}","mimeType":"image/png"}}],"isError":false}}}}"#
                            ),
                        )?;
                    }
                    "invalid_image_base64" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"%%%","mimeType":"image/png"}}]}}}}"#
                        ),
                    )?,
                    "missing_image_data" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","mimeType":"image/png"}}]}}}}"#
                        ),
                    )?,
                    "missing_image_mime" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"AA=="}}]}}}}"#
                        ),
                    )?,
                    "invalid_image_mime" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"AA==","mimeType":"text/plain"}}]}}}}"#
                        ),
                    )?,
                    "mismatched_image_mime" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/jpeg"}}]}}}}"#
                        ),
                    )?,
                    "bad_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"audio","data":"AA==","mimeType":"audio/wav"}}]}}}}"#
                        ),
                    )?,
                    "resource_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource","resource":{{"uri":"file:///tmp/x","text":"x"}}}}]}}}}"#
                        ),
                    )?,
                    "resource_link_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource_link","uri":"file:///tmp/x","name":"x"}}]}}}}"#
                        ),
                    )?,
                    "missing_resource_link_uri" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource_link","name":"model.bbmodel"}}]}}}}"#
                        ),
                    )?,
                    "invalid_resource_link_metadata" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource_link","uri":"blockbench://project/model.bbmodel","name":"model.bbmodel","_meta":"invalid"}}]}}}}"#
                        ),
                    )?,
                    "oversized_resource_link" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"resource_link","uri":"blockbench://project/model.bbmodel","name":"model.bbmodel","description":"{}"}}]}}}}"#,
                            "x".repeat(512 * 1024)
                        ),
                    )?,
                    "unknown_content_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"video","data":"AA==","mimeType":"video/mp4"}}]}}}}"#
                        ),
                    )?,
                    "oversized_result" => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"{}"}}]}}}}"#,
                            "x".repeat(520 * 1024)
                        ),
                    )?,
                    _ => send(
                        &mut writer,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"call-{calls}"}}],"structuredContent":{{"call":{calls}}},"isError":false}}}}"#
                        ),
                    )?,
                }
                if r3_queued {
                    if scenario.ends_with("_malformed") {
                        send(&mut writer, "{not-json")?;
                    }
                    return Ok(());
                }
                if matches!(scenario, "idle_close_stdout" | "idle_malformed")
                    && marker_count(marker, "start") == 1
                {
                    // Wait for the test to confirm the legitimate call result
                    // before inducing an idle fault. Keep the child alive.
                    let gate = marker.expect("test marker").with_extension("idle-fault");
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    while !gate.exists() && std::time::Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(5));
                    }
                    if !gate.exists() {
                        return Ok(());
                    }
                    if scenario == "idle_malformed" {
                        send(&mut writer, "not-json")?;
                    } else {
                        writer.flush()?;
                        drop(writer);
                        close_stdout_for_test()?;
                    }
                    append(marker, "idle-fault\n")?;
                    thread::sleep(Duration::from_secs(6));
                    return Ok(());
                }
            }
            "ping" => {
                append(marker, "client-ping\n")?;
                send(
                    &mut writer,
                    &format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#),
                )?;
            }
            _ => {}
        }
    }
}

// Only the standalone synthetic process closes its own redirected output.
// It never uses stdout again; the live process is the fault-injection fixture.
#[cfg(windows)]
fn close_stdout_for_test() -> io::Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    let raw = io::stdout().as_raw_handle();
    if raw.is_null() {
        return Err(io::Error::other("missing fixture stdout"));
    }
    // SAFETY: this process exclusively owns its redirected stdout handle,
    // the writer was flushed/dropped, and no subsequent writes are made.
    unsafe {
        drop(OwnedHandle::from_raw_handle(raw));
    }
    Ok(())
}

#[cfg(unix)]
fn close_stdout_for_test() -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let raw = io::stdout().as_raw_fd();
    // SAFETY: same standalone fixture ownership and no subsequent stdout use.
    unsafe {
        drop(OwnedFd::from_raw_fd(raw));
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn close_stdout_for_test() -> io::Result<()> {
    Err(io::Error::other("unsupported fixture platform"))
}

// Gate only synthetic fixtures. Marker acknowledges an actual received request;
// the parent decides when the real pipe fault is injected.
fn wait_gate(marker: Option<&Path>, extension: &str) -> io::Result<()> {
    let gate = marker.expect("fixture marker").with_extension(extension);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !gate.exists() {
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::other("fixture gate expired"));
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn r2_fault(
    scenario: &str,
    phase: &str,
    marker: Option<&Path>,
    writer: &mut impl Write,
) -> io::Result<bool> {
    let prefix = format!("r2_{phase}_");
    let Some(fault) = scenario.strip_prefix(&prefix) else {
        return Ok(false);
    };
    if !matches!(fault, "eof" | "timeout" | "malformed") {
        return Ok(false);
    }
    append(marker, "r2-blocked\n")?;
    wait_gate(marker, "r2-release")?;
    match fault {
        "eof" => {}
        "malformed" => {
            send(writer, "{not-json")?;
            thread::sleep(Duration::from_secs(15));
        }
        "timeout" => thread::sleep(Duration::from_secs(15)),
        _ => unreachable!(),
    }
    Ok(true)
}

fn send(writer: &mut impl Write, message: &str) -> io::Result<()> {
    writer.write_all(message.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn append(path: Option<&Path>, value: &str) -> io::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(value.as_bytes())
}

fn marker_count(path: Option<&Path>, value: &str) -> usize {
    path.and_then(|path| fs::read_to_string(path).ok())
        .map(|contents| contents.lines().filter(|line| *line == value).count())
        .unwrap_or(0)
}

fn string_field(body: &str, field: &str) -> Option<String> {
    let prefix = format!(r#""{field}":"#);
    let start = body.find(&prefix)? + prefix.len();
    let value = body.get(start..)?.strip_prefix('"')?;
    let end = value.find('"')?;
    Some(value[..end].to_string())
}

fn u64_field(body: &str, field: &str) -> Option<u64> {
    let prefix = format!(r#""{field}":"#);
    let start = body.find(&prefix)? + prefix.len();
    let digits = body
        .get(start..)?
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    digits.parse().ok()
}
