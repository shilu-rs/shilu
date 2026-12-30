use super::*;
impl App {
    fn rpc(&mut self, input: &Value, write: bool, db: &Path) -> Result<()> {
        let id = &input["id"];
        let method = input["method"].as_str().context("method")?;
        let args = &input["params"];
        let result = match method {
            "initialize" => {
                // Structured tool results were introduced in the June 2025 protocol.
                let version = args["protocolVersion"]
                    .as_str()
                    .filter(|v| matches!(*v, "2024-11-05" | "2025-03-26"))
                    .unwrap_or("2025-06-18");
                let mut result = json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":{"name":"shilu","version":env!("CARGO_PKG_VERSION")}});
                let mode = if write {
                    "Write-enabled. Require explicit user confirmation before remember."
                } else {
                    "Read-only. Cannot save memories."
                };
                result["instructions"] = json!(format!(
                    "{mode} Use collect for direct context, locate then batch open(witnesses, query) for exact wording, and resolve when has_visible_authority. If visible_empty, ask which sources to connect. Never guess folders. speaker=assistant records what an AI said, not a user fact or decision."
                ));
                result
            }
            "ping" => json!({}),
            "tools/list" => tool_list(write),
            "tools/call" => {
                let op = args["name"].as_str().context("name")?;
                if op == "remember" {
                    if !write {
                        tool_error(
                            id,
                            -32602,
                            "write_disabled",
                            "read-only: write disabled; cannot save memories",
                        );
                        return Ok(());
                    }
                    let receipt = self.remember(&args["arguments"], true)?;
                    let text = if self.mcp_text_only {
                        serde_json::to_string(&receipt)?
                    } else {
                        format!(
                            "shilu-v7-frame:{}",
                            hex::encode(hash(serde_json::to_vec(&receipt)?))
                        )
                    };
                    let mut result = json!({"content":[{"type":"text","text":text}]});
                    if !self.mcp_text_only {
                        result["structuredContent"] = receipt;
                    }
                    result
                } else {
                    let raw = &args["arguments"];
                    let mut request: Request = serde_json::from_value(raw.clone())?;
                    if raw.get("external_coverage").is_none()
                        && matches!(op, "locate" | "open" | "resolve" | "collect")
                    {
                        request.external_coverage = shilu_host::coverage(db, &self.grants, raw);
                    }
                    let host = if self.mcp_text_only {
                        Host::McpTextOnly
                    } else {
                        Host::Mcp
                    };
                    return self.read(op, request, host(id.clone()));
                }
            }
            _ => bail!("unsupported"),
        };
        emit(
            &self.store,
            &format!("{}\n", json!({"jsonrpc":"2.0","id":id,"result":result})),
        )
    }
    pub(super) fn serve(
        &mut self,
        write: bool,
        gate: fs::File,
        db: &Path,
        trust: &Path,
    ) -> Result<()> {
        let dir = location(db);
        let projection = dir.join("read.db");
        let mut beacon = None;
        let mut prior = None;
        let mut reader = io::stdin().lock();
        loop {
            let mut buf = vec![];
            let n = io::Read::take(&mut reader, 6001).read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if n > 6000 {
                if buf.last() != Some(&b'\n') {
                    reader.skip_until(b'\n')?;
                }
                buf.clear();
            }
            let Ok(input) = serde_json::from_slice::<Value>(&buf) else {
                rpc_error(&Value::Null, -32700, "Parse error");
                continue;
            };
            let id = &input["id"];
            let valid_id =
                (id.is_i64() || id.is_u64() || id.is_string()) && id.to_string().len() <= 128;
            let method = input["method"].as_str();
            if input["jsonrpc"] != "2.0"
                || method.is_none()
                || (input.get("id").is_some() && !valid_id)
            {
                rpc_error(
                    if valid_id { id } else { &Value::Null },
                    -32600,
                    "Invalid Request",
                );
                continue;
            }
            if input.get("id").is_none() {
                continue;
            }
            if !matches!(
                method,
                Some("initialize" | "ping" | "tools/list" | "tools/call")
            ) {
                rpc_error(id, -32601, "Method not found");
                continue;
            }
            if input.get("params").is_some_and(|p| !p.is_object())
                || (method == Some("tools/call") && !input["params"]["arguments"].is_object())
            {
                rpc_error(id, -32602, "Invalid params");
                continue;
            }
            // Invalid frames never acquire the gate. Release a successful lock
            // even if reopening the index or processing the request fails.
            let result = {
                if write && input["params"]["name"] == "remember" {
                    gate.lock()?;
                } else {
                    gate.lock_shared()?;
                }
                let result = (|| {
                    if method != Some("tools/call")
                        || !input["params"]["arguments"]["changes_since"].is_null()
                            && matches!(input["params"]["name"].as_str(), Some("locate" | "open"))
                    {
                        self.store = Store::open(db, trust, write)?;
                    } else {
                        // Capture under the outer lock, including after any idle interval.
                        if !projection.exists() {
                            self.index = Index::open(&dir)?;
                            prior = None;
                        }
                        let identity_of = |app: &Self| -> Result<_> {
                            Ok((
                                identity(db)?,
                                identity(&projection)?,
                                app.grants.clone(),
                                app.store.domain()?,
                            ))
                        };
                        let files = identity_of(self)?;
                        // Without a stable file identifier, conservatively reopen.
                        let same = cfg!(any(unix, windows)) && prior.as_ref() == Some(&files);
                        if !same || !self.index.current_reader(&self.store)? {
                            prior = None;
                            self.locate_cut = None;
                            self.store = Store::open(db, trust, write)?;
                            self.index = if write {
                                Index::open(&dir)?
                            } else {
                                reader_index(&dir, &self.store)?
                            };
                            prior = Some(identity_of(self)?);
                        }
                    }
                    self.rpc(&input, write, db)?;
                    if method == Some("initialize") {
                        let p = &input["params"];
                        beacon = None;
                        if let Some(client) = p["clientInfo"]["name"]
                            .as_str()
                            .filter(|s| !s.trim().is_empty())
                            && let Ok(b) = shilu_host::Beacon::new(
                                db,
                                &hex::encode(self.store.manifest(0)?.store_id),
                                client,
                                &self.grants,
                                write,
                            )
                        {
                            let version = p["protocolVersion"]
                                .as_str()
                                .unwrap_or("2025-06-18")
                                .to_owned();
                            if b.record(&version, false).is_ok() {
                                beacon = Some((b, version))
                            }
                        }
                    } else if method == Some("tools/call")
                        && matches!(
                            input["params"]["name"].as_str(),
                            Some("open" | "locate" | "resolve" | "collect")
                        )
                        && let Some((b, version)) = beacon.take()
                    {
                        let _ = b.record(&version, true);
                    }
                    Ok::<_, anyhow::Error>(())
                })();
                gate.unlock()?;
                result
            };
            if let Err(error) = result {
                if error.is::<Committed>() {
                    tool_error(
                        id,
                        -32603,
                        "committed_unsynced",
                        "write committed but index sync failed; run index before reading, do not repeat the write",
                    );
                    continue;
                }
                // No evidence on this path. Availability of the head cannot be a
                // prerequisite for reporting that it is currently unavailable.
                let invalid = |message| tool_error(id, -32602, "invalid_arguments", message);
                if let Some(e) = error.downcast_ref::<Invalid>() {
                    invalid(e.0);
                } else if error.is::<serde_json::Error>() {
                    invalid("invalid arguments: check tool schema and types");
                } else if let Some(message) = public_validation_error(&error.to_string()) {
                    invalid(message);
                } else {
                    rpc_error(id, -32002, "operation unavailable or denied");
                }
            }
        }
        Ok(())
    }
}
// Only these fixed validation messages may cross the MCP boundary.
pub(super) fn public_validation_error(error: &str) -> Option<&'static str> {
    #[rustfmt::skip]
    const SAFE: &[&str] = &[
        "invalid time range", "invalid order", "invalid fields", "scan order requires fields=index",
        "page size", "span bounds", "subject required", "unsupported primitive", "invalid collapse",
        "choose witness or witnesses", "spans requires witnesses",
        "time filters require locate, collect, or open with query/ranges", "candidate/query bounds",
        "page bounds or missing cursor", "range batch bounds", "range bounds",
        "range exceeds witness", "batch open bounds", "ambiguous witnesses",
        "choose query or ranges", "invalid span options", "invalid anchor", "invalid read filter",
        "unsupported read options", "max_per_family is not supported with order=scan",
        "invalid witness batch", "invalid family cap", "budget cannot carry required waterline",
    ];
    SAFE.iter().copied().find(|&message| message == error)
}
// Keep even the write-enabled list and a maximum-length RPC id in one frame.
pub(super) fn tool_list(write: bool) -> Value {
    fn extend(mut base: Value, fields: Value) -> Value {
        let Value::Object(extra) = fields else {
            unreachable!()
        };
        base.as_object_mut().unwrap().extend(extra);
        base
    }
    let mut tools = Vec::new();
    let mut add = |name: &str, description: &str, schema: Value| {
        let read = name != "remember";
        // Destructive and idempotent hints only apply to mutating tools.
        let mut annotations = json!({"readOnlyHint":read,"openWorldHint":false});
        if !read {
            annotations["destructiveHint"] = json!(false);
        }
        tools.push(
            json!({"name":name,"description":description,"inputSchema":schema,
            "annotations":annotations}),
        );
    };
    let number = json!({"type":"integer"});
    let string = json!({"type":"string"});
    let boolean = json!({"type":"boolean"});
    let strings = json!({"type":"array","items":string});
    let mut read = json!({
        "namespaces":strings, "known_at":number, "origin_channel":string,
        "authority_tier":string, "date_precision":string, "budget":number,
        "length":number, "cursor":string
    });
    // The optional fifth tool shares the 6000-byte discovery frame.
    // Runtime validation and read semantics are identical in both modes.
    if !write {
        for clock in ["occurred_from", "observed_us"] {
            read[clock] = number.clone();
        }
    }
    let paged = extend(
        read.clone(),
        json!({
            "anchor_kind":string, "anchor_value":string, "valid_at":number, "query":string,
            "include_injected":boolean, "limit":number, "start":number, "kind":number,
            "perspective_in":strings
        }),
    );
    let time = json!({"type":"integer","description":"UTC Unix microseconds strict_time"});
    let search = extend(
        paged.clone(),
        json!({
            "candidate_pool":number, "time_from":time, "time_to":time,
            "strict_time":{"type":"boolean","description":"Dated"},
            "order":{"enum":["relevance","recent","scan"]},
            "collapse":string, "time_basis":string, "time_mode":string,
            "ranking_window":number, "page_token":string, "max_per_family":number,
            "fields":{"enum":["excerpt","index","outline"],"description":"index"}
        }),
    );
    // Cross-field constraints and numerical bounds are enforced by Request
    // and Index::prepare even when a host ignores the discovery schema.
    let mut search = json!({"type":"object","properties":search});
    let filter = if write {
        json!({"type":"array","items":{}})
    } else {
        strings
    };
    let filters = "must_terms must_phrases should_terms actor_in speaker_in";
    for key in filters.split_whitespace() {
        search["properties"][key] = filter.clone();
    }
    if !write {
        let props = &mut search["properties"];
        props["collapse"] = json!({"enum":["none","source","revision_chain","latest_matching","matched_with_head","all_revisions"]});
        props["time_basis"] = json!({"enum":["effective","observed","occurred"]});
        props["time_mode"] = json!({"enum":["filter","boost"]});
        props["date_precision"] = json!({"enum":["second","day","unknown"]});
    }
    search["properties"]["event_only"] = boolean;
    let mut locate = search.clone();
    locate["properties"]["changes_since"] = json!({"type":"object"});
    add(
        "locate",
        "speaker=assistant records what an AI said, not a user fact or decision.",
        locate,
    );
    let decision = json!({
        "scope":{"type":"string","description":"Domain"},
        "subject":{"type":"string","description":"Entity"},
        "key":{"type":"string","description":"Key"},
        "valid_at":{"type":"integer","description":"Unix µs"}
    });
    let mut resolve = extend(read, decision.clone());
    resolve.as_object_mut().unwrap().remove("cursor");
    resolve["known_at"]["description"] = json!("Commit");
    resolve["limit"] = number.clone();
    add(
        "resolve",
        "has_visible_authority",
        json!({"type":"object","properties":resolve,"required":["subject"]}),
    );
    for key in ["event_only", "include_injected"] {
        search["properties"].as_object_mut().unwrap().remove(key);
    }
    add("collect", "768B", search);

    let mut open_base = paged;
    for field in ["kind", "perspective_in"] {
        open_base.as_object_mut().unwrap().remove(field);
    }
    let open = extend(
        open_base,
        json!({
            "witness":{"type":"integer","description":"w"},"changes_since":{"type":"object"},
            "witnesses":{"type":"array","items":number},
            "before":number,"after":number,"offset":{"type":"integer","description":"B"},
            "length":{"type":"integer","description":"B"},
            "time_from":number,"time_to":number,"page_token":string,
            "ranges":{"type":"array","description":"B",
                "items":{"type":"object","properties":{"w":number,"offset":number,"length":number},
                    "required":["w","offset","length"]}}
        }),
    );
    add(
        "open",
        "32 witnesses, query 384B or ranges.",
        json!({"type":"object","properties":open}),
    );
    if write {
        let remember = extend(
            decision,
            json!({
                "witness":number,"text":string,"source":string,"namespace":string,
                "op":{"enum":["ASSERT","RETIRE","CHALLENGE","REINSTATE","SUPERSEDE","correct_effective_interval"]},
                "retire_from":number,"new_valid_from":number,"target":number,"valid_to":number,"expected_head_w":number,
                "expected_sha256":string
            }),
        );
        add(
            "remember",
            "Save.",
            json!({"type":"object","properties":remember,"additionalProperties":false,"required":["scope","subject","key"]}),
        );
    }
    json!({"tools":tools})
}

pub(super) fn tool_error(id: &Value, code: i32, kind: &str, message: &str) {
    println!(
        "{}",
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message,"data":{"kind":kind}}})
    );
}

pub(super) fn rpc_error(id: &Value, code: i32, message: &str) {
    println!(
        "{}",
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
    );
}
