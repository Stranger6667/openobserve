// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Every entity a SIEM firing brings to a security case reaches one run of each AutoResolve the
//! detection triggers: a new run on its case, a replan of the waiting run, or a follow-up.

use std::collections::{HashMap, HashSet, hash_map::Entry};

use config::{
    meta::{
        alerts::{alert::Alert, incidents::IncidentCorrelationOutcome},
        autoresolve::{ApprovalChannel, RunState, TriggerKind},
    },
    utils::time::now_micros,
};
use infra::table::{
    autoresolve as table,
    autoresolve_case_entities::{self as entities, ClaimScope, CloseOut, SeenEntity},
    autoresolve_runs,
    entity::{
        autoresolve::Model as AutoResolveRow, autoresolve_case_entities::Model as EntityRow,
        autoresolve_runs::Model as RunRow,
    },
};
use o2_enterprise::enterprise::security::{cases::MAX_ENTITY_PARTITIONS, detection};
use sea_orm::{DatabaseConnection, TransactionTrait};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    AutoResolveError, LiveConnections, LiveTurns, TurnLauncher,
    approve::{
        ApproveError, LiveApproverFacts, Seams, locked_unchanged, relaunch_planning, replan_patch,
        waiting_in_time,
    },
    autoresolve_on, fail_unstarted, json_or_text, launch_row, saved_connections,
    triggers::{SYSTEM_REQUESTER, alert_context, sys_rca_identity},
};
use crate::alerts::incidents::CaseOutcome;

/// Entities one run takes: as many as one firing partitions.
const RUN_ENTITIES: u64 = MAX_ENTITY_PARTITIONS as u64;
/// A burst must be quiet this long before it replans the waiting run, so it replans once.
const FOLD_QUIET_US: i64 = 30_000_000;
/// Replans a waiting run takes; later entities wait for its end, so approval is not reset forever.
const MAX_FOLDS: i64 = 3;
/// Runs started or replanned, and ended runs settled, per sweep tick, so a backlog drains over
/// ticks.
const BATCH: usize = 200;
/// The longest entity value the table stores.
const MAX_VALUE_CHARS: usize = 512;

/// What a scoped run reads outside the database; tests pass a fixture.
#[async_trait::async_trait]
pub(crate) trait LaunchInputs: Send + Sync {
    /// The detection and the identity the flow's runs act as;
    /// [AutoResolveError::NoConnections] when none of the flow's MCPs exists.
    async fn load(
        &self,
        org: &str,
        flow: &AutoResolveRow,
        alert_id: &str,
    ) -> Result<(Alert, String), AutoResolveError>;
}

/// The production [LaunchInputs].
struct LiveInputs;

#[async_trait::async_trait]
impl LaunchInputs for LiveInputs {
    async fn load(
        &self,
        org: &str,
        flow: &AutoResolveRow,
        alert_id: &str,
    ) -> Result<(Alert, String), AutoResolveError> {
        let ids: Vec<String> = saved_connections(flow)?.into_iter().map(|c| c.id).collect();
        super::turn::load_tools(org, &ids).await?;
        let id = alert_id
            .parse::<svix_ksuid::Ksuid>()
            .map_err(|e| AutoResolveError::Db(anyhow::anyhow!("alert id {alert_id}: {e}")))?;
        let alert = crate::alerts::alert::get_by_id_db(org, id)
            .await
            .map_err(|e| AutoResolveError::Db(anyhow::anyhow!("alert {alert_id}: {e}")))?;
        Ok((alert, sys_rca_identity(org).await?))
    }
}

/// The database, services and region follow-ups work with.
pub(crate) struct Followup<'a> {
    pub db: &'a DatabaseConnection,
    pub turns: &'a dyn TurnLauncher,
    pub inputs: &'a dyn LaunchInputs,
    pub region: &'a str,
    /// Re-read before each dispatch: a start here bypasses [super::start_run_for]'s gate.
    pub gate: fn() -> bool,
}

impl<'a> Followup<'a> {
    fn live(db: &'a DatabaseConnection, region: &'a str) -> Self {
        Self {
            db,
            turns: &LiveTurns,
            inputs: &LiveInputs,
            region,
            gate: enabled,
        }
    }
}

/// Records a SIEM firing's cases and dispatches in the background; false leaves the firing to
/// [super::triggers::on_alert_fired], as for every firing while the switch is off.
pub fn on_siem_fired(alert: &Alert, fired_at_us: i64, cases: &[CaseOutcome]) -> bool {
    if cases.is_empty() || !enabled() || !detection::is_siem(alert.context_attributes.as_ref()) {
        return false;
    }
    let Some(alert_id) = alert.id.as_ref().map(|id| id.to_string()) else {
        return false;
    };
    let (org, cases) = (alert.org_id.clone(), cases.to_vec());
    tokio::spawn(async move {
        let region = crate::downtimes::notify::this_region();
        let followup = Followup::live(infra::db::get_orm_client_rw().await, &region);
        record_and_dispatch(
            &followup,
            &org,
            &alert_id,
            fired_at_us,
            &cases,
            now_micros(),
        )
        .await;
    });
    true
}

/// Settles the rows an ended run was given and, unless it failed, dispatches its AutoResolve's
/// next run; after a failure only the sweep does, so an AI outage cannot chain failed runs.
pub fn on_run_ended(org: &str, run_id: &str, to: RunState) {
    if !enabled() {
        return;
    }
    let (org, run_id) = (org.to_string(), run_id.to_string());
    tokio::spawn(async move {
        let region = crate::downtimes::notify::this_region();
        let followup = Followup::live(infra::db::get_orm_client_rw().await, &region);
        ended_with(&followup, &org, &run_id, to, now_micros()).await;
    });
}

/// The fallback for missed hooks, debounced folds and retries after a failed run; returns how
/// many runs it started or replanned.
pub async fn sweep(now_us: i64) -> u64 {
    if !enabled() {
        return 0;
    }
    let region = crate::downtimes::notify::this_region();
    let followup = Followup::live(infra::db::get_orm_client_rw().await, &region);
    sweep_with(&followup, now_us).await
}

/// Queues each case's entity for every AutoResolve the detection triggers in this region, then
/// dispatches once each AutoResolve that took a row.
pub(crate) async fn record_and_dispatch(
    f: &Followup<'_>,
    org: &str,
    alert_id: &str,
    fired_at_us: i64,
    cases: &[CaseOutcome],
    now_us: i64,
) {
    let flows =
        match table::list_triggered_with(f.db, org, f.region, TriggerKind::Alert, alert_id).await {
            Ok(flows) => flows,
            Err(e) => {
                log::warn!("[autoresolve] {org}: could not read the triggered AutoResolves: {e}");
                return;
            }
        };
    for flow in &flows {
        let mut wrote = false;
        for seen in cases.iter().filter_map(|c| seen_entity(flow, alert_id, c)) {
            match entities::record_with(f.db, &seen, fired_at_us).await {
                Ok(written) => wrote |= written,
                Err(e) => log::warn!(
                    "[autoresolve] {org}/{}: SIEM entity not queued: {e}",
                    flow.id
                ),
            }
        }
        // Nothing written: the trigger moved off this alert after the listing, or nothing is new.
        if wrote {
            dispatch(f, org, &flow.id, now_us).await;
        }
    }
}

/// [on_run_ended]'s work.
pub(crate) async fn ended_with(
    f: &Followup<'_>,
    org: &str,
    run_id: &str,
    to: RunState,
    now_us: i64,
) {
    let run = match settle(f, org, run_id).await {
        Ok(Some(run)) => run,
        Ok(None) => return,
        Err(e) => {
            log::warn!("[autoresolve] {org}: SIEM entities of run {run_id} not settled: {e:#}");
            return;
        }
    };
    if to == RunState::Failed {
        return;
    }
    if let Some(flow_id) = &run.autoresolve_id {
        dispatch(f, org, flow_id, now_us).await;
    }
}

/// [sweep]'s work; each step is skipped for the tick when a read fails.
pub(crate) async fn sweep_with(f: &Followup<'_>, now_us: i64) -> u64 {
    if let Err(e) = settle_missed(f).await {
        log::warn!("[autoresolve] SIEM follow-up sweep could not settle ended runs: {e:#}");
    }
    if let Err(e) = close_out(f).await {
        log::warn!("[autoresolve] SIEM follow-up sweep could not close out entities: {e:#}");
    }
    let pending = match entities::pending_flows_with(f.db, f.region).await {
        Ok(pending) => pending,
        Err(e) => {
            log::warn!("[autoresolve] SIEM follow-up sweep could not list pending entities: {e}");
            return 0;
        }
    };
    let mut visited = HashSet::new();
    let mut acted = 0;
    // Only runs that moved count, so AutoResolves held by a live run never crowd out the rest.
    for flow in &pending {
        if acted == BATCH as u64 {
            break;
        }
        if visited.insert((flow.org.as_str(), flow.autoresolve_id.as_str())) {
            acted += u64::from(dispatch(f, &flow.org, &flow.autoresolve_id, now_us).await);
        }
    }
    acted
}

/// Starts the AutoResolve's next scoped run, folds its burst into the waiting system run, or
/// leaves the rows for the end of whatever else runs, whatever its state; true when a run moved.
pub(crate) async fn dispatch(f: &Followup<'_>, org: &str, flow_id: &str, now_us: i64) -> bool {
    if !(f.gate)() {
        return false;
    }
    let dispatched = match autoresolve_runs::live_for_autoresolve_with(f.db, org, flow_id).await {
        Ok(None) => start_next(f, org, flow_id, now_us).await,
        Ok(Some(run)) if foldable(&run, now_us) => {
            fold_when_due(f, org, flow_id, run, now_us).await
        }
        Ok(Some(_)) => Ok(false),
        Err(e) => Err(e.into()),
    };
    dispatched.unwrap_or_else(|e| {
        log::warn!("[autoresolve] {org}/{flow_id}: SIEM follow-up not dispatched: {e:#}");
        false
    })
}

/// The kill switch, on top of the AutoResolve gate.
fn enabled() -> bool {
    autoresolve_on() && config::get_config().limit.autoresolve_siem_followup_enabled
}

/// The row a case outcome queues: its entity, else the case itself when the firing opened it.
fn seen_entity(flow: &AutoResolveRow, alert_id: &str, case: &CaseOutcome) -> Option<SeenEntity> {
    let case_id = case.outcome.incident_id();
    let (kind, value) = match (&case.entity, &case.outcome) {
        (Some(e), _) => (e.kind.clone(), e.value.clone()),
        (None, IncidentCorrelationOutcome::NewIncidentCreated { .. }) => {
            (String::new(), case_id.to_string())
        }
        (None, _) => return None,
    };
    if value.chars().count() > MAX_VALUE_CHARS {
        log::warn!(
            "[autoresolve] {}/{}: a {kind} entity of case {case_id} is too long to queue",
            flow.org,
            flow.id
        );
        return None;
    }
    Some(SeenEntity {
        org: flow.org.clone(),
        region: flow.region.clone(),
        autoresolve_id: flow.id.clone(),
        alert_id: alert_id.to_string(),
        entity_kind: kind,
        entity_value: value,
        case_id: case_id.to_string(),
        evidence_at_us: case.evidence_at_us,
    })
}

/// Claims the oldest open case's pending rows, up to [RUN_ENTITIES], into a new run on that case.
async fn start_next(
    f: &Followup<'_>,
    org: &str,
    flow_id: &str,
    now_us: i64,
) -> anyhow::Result<bool> {
    let Some(case) = entities::next_case_with(f.db, f.region, org, flow_id).await? else {
        return Ok(false);
    };
    let Some(flow) = table::get_with(f.db, org, flow_id).await? else {
        return Ok(false);
    };
    let (alert, identity) = match f.inputs.load(org, &flow, &case.alert_id).await {
        Ok(loaded) => loaded,
        Err(AutoResolveError::NoConnections) => {
            let gone = CloseOut::Untaken {
                org,
                region: f.region,
                autoresolve_id: flow_id,
                all: true,
            };
            let dropped = entities::close_out_with(f.db, gone).await?;
            log::warn!(
                "[autoresolve] {org}/{flow_id}: its MCPs are gone; {dropped} SIEM entities wait for the next firing"
            );
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    let connections = saved_connections(&flow)?;
    let scope = ClaimScope {
        org,
        autoresolve_id: flow_id,
        case_id: &case.case_id,
    };
    let build = |rows: &[EntityRow], left: u64| {
        launch_row(
            org,
            &flow.goal,
            &connections,
            SYSTEM_REQUESTER,
            &identity,
            TriggerKind::Alert,
            Some(scoped_context(&alert, &case.case_id, rows, left)),
            ApprovalChannel::Slack,
            run_key(flow_id, &case.case_id, rows),
            Some(flow.id.clone()),
            Some(case.case_id.clone()),
        )
    };
    let Some((run, rows)) =
        entities::claim_run_with(f.db, scope, RUN_ENTITIES, now_us, build).await?
    else {
        return Ok(false);
    };
    log::info!(
        "[autoresolve] {org}/{flow_id}: started run {} on case {} for {} SIEM entities",
        run.id,
        case.case_id,
        rows.len()
    );
    if let Err(e) = f.turns.planning(&run, None).await {
        fail_unstarted(&run, &e).await;
    }
    Ok(true)
}

/// A system run of an alert trigger, waiting in time, that has not used its replans.
fn foldable(run: &RunRow, now_us: i64) -> bool {
    run.requester == SYSTEM_REQUESTER
        && run.trigger_kind == TriggerKind::Alert.as_str()
        && waiting_in_time(run, now_us)
        && run_context(run)["candidate_folds"].as_i64().unwrap_or(0) < MAX_FOLDS
}

/// Folds once the waiting run's case has had no new pending row for [FOLD_QUIET_US].
async fn fold_when_due(
    f: &Followup<'_>,
    org: &str,
    flow_id: &str,
    run: RunRow,
    now_us: i64,
) -> anyhow::Result<bool> {
    let Some(case_id) = run.incident_id.clone() else {
        return Ok(false);
    };
    let scope = ClaimScope {
        org,
        autoresolve_id: flow_id,
        case_id: &case_id,
    };
    match entities::newest_pending_with(f.db, scope).await? {
        Some(newest) if now_us - newest >= FOLD_QUIET_US => {
            fold(f, flow_id, &case_id, run, now_us).await
        }
        _ => Ok(false),
    }
}

/// Gives the case's pending rows to the waiting run and replans it under its row lock; the new
/// plan needs its own approval. A run that moved on meanwhile folds nothing.
async fn fold(
    f: &Followup<'_>,
    flow_id: &str,
    case_id: &str,
    run: RunRow,
    now_us: i64,
) -> anyhow::Result<bool> {
    let txn = f.db.begin().await?;
    let current = match locked_unchanged(&txn, &run).await {
        Ok(current) if foldable(&current, now_us) => current,
        Ok(_) | Err(ApproveError::NotWaiting) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut context = run_context(&current);
    let mut candidates = context["candidate_entities"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let scope = ClaimScope {
        org: &current.org,
        autoresolve_id: flow_id,
        case_id,
    };
    let room = RUN_ENTITIES.saturating_sub(candidates.len() as u64);
    let Some(rows) = entities::claim_more_with(&txn, scope, room, &current.id, now_us).await?
    else {
        return Ok(false);
    };
    candidates.extend(candidate_entities(&rows));
    let folds = context["candidate_folds"].as_i64().unwrap_or(0) + 1;
    context["candidate_entities"] = candidates.into();
    context["candidate_folds"] = folds.into();
    let mut patch = replan_patch(RunState::WaitingApproval, now_us);
    patch.trigger_context = Some(context.to_string());
    let seams = Seams {
        db: f.db,
        turns: f.turns,
        connections: &LiveConnections,
        facts: &LiveApproverFacts,
    };
    let from = RunState::WaitingApproval;
    relaunch_planning(&seams, txn, &current, from, patch, None, None).await?;
    log::info!(
        "[autoresolve] {}/{flow_id}: run {} replans with {} more SIEM entities",
        current.org,
        current.id,
        rows.len()
    );
    Ok(true)
}

/// Moves the run's given rows by how it ended, under the run's row lock so a person's replan in
/// between cannot leave them settled by a state the run left; `None` when the run is gone.
async fn settle(f: &Followup<'_>, org: &str, run_id: &str) -> anyhow::Result<Option<RunRow>> {
    let txn = f.db.begin().await?;
    let Some(run) = autoresolve_runs::locked(&txn, org, run_id).await? else {
        return Ok(None);
    };
    let Some(end) = RunState::parse(&run.state) else {
        return Ok(None);
    };
    let ended_at_us = run.ended_at_us.unwrap_or(run.updated_at_us);
    let planned = run.plan.is_some();
    let case_id = run.incident_id.as_deref().unwrap_or_default();
    let settled =
        entities::settle_with(&txn, org, run_id, case_id, end, planned, ended_at_us).await?;
    txn.commit().await?;
    if settled.gave_up > 0 {
        log::warn!(
            "[autoresolve] {org}: run {run_id} failed before planning again; {} SIEM entities are parked",
            settled.gave_up
        );
    }
    Ok(Some(run))
}

/// Settles the given rows whose run ended while its hook was missed.
async fn settle_missed(f: &Followup<'_>) -> anyhow::Result<()> {
    for (org, run_id) in entities::ended_given_with(f.db, f.region, BATCH as u64).await? {
        settle(f, &org, &run_id).await?;
    }
    Ok(())
}

/// Drops the rows of deleted AutoResolves and the pending rows of untriggered ones, and marks done
/// the pending rows of resolved cases. Given, done and parked rows of a switched-off one stay.
async fn close_out(f: &Followup<'_>) -> anyhow::Result<()> {
    let deleted = CloseOut::Deleted { region: f.region };
    entities::close_out_with(f.db, deleted).await?;
    let pending = entities::pending_flows_with(f.db, f.region).await?;
    let mut triggered: HashMap<(&str, &str), Vec<String>> = HashMap::new();
    for flow in &pending {
        let (org, alert_id) = (flow.org.as_str(), flow.alert_id.as_str());
        let ids = match triggered.entry((org, alert_id)) {
            Entry::Occupied(ids) => ids.into_mut(),
            Entry::Vacant(slot) => {
                let flows =
                    table::list_triggered_with(f.db, org, f.region, TriggerKind::Alert, alert_id)
                        .await?;
                slot.insert(flows.into_iter().map(|flow| flow.id).collect())
            }
        };
        if !ids.contains(&flow.autoresolve_id) {
            let untaken = CloseOut::Untaken {
                org,
                region: f.region,
                autoresolve_id: &flow.autoresolve_id,
                all: false,
            };
            entities::close_out_with(f.db, untaken).await?;
        }
    }
    let resolved = CloseOut::Resolved { region: f.region };
    entities::close_out_with(f.db, resolved).await?;
    Ok(())
}

/// The run's trigger context as an object, empty when it has none.
fn run_context(run: &RunRow) -> Value {
    run.trigger_context
        .as_deref()
        .map(json_or_text)
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

/// The alert's context anchored at the oldest claimed row, since the planner reads anything
/// before the anchor as history, plus the case and its candidates.
fn scoped_context(alert: &Alert, case_id: &str, rows: &[EntityRow], left: u64) -> Value {
    let anchor = rows.iter().map(|r| r.seen_at_us).min().unwrap_or_default();
    let mut context = alert_context(alert, anchor);
    context["incident_id"] = case_id.into();
    context["candidate_entities"] = candidate_entities(rows).into();
    context["candidate_entities_pending"] = left.into();
    context
}

/// The detection's entities among the rows; a case row names none.
fn candidate_entities(rows: &[EntityRow]) -> Vec<Value> {
    rows.iter()
        .filter(|r| !r.entity_kind.is_empty())
        .map(|r| json!({ "kind": r.entity_kind, "value": r.entity_value }))
        .collect()
}

/// Every racing node derives the same key from the oldest claimed row, so one run starts; its
/// attempts let a retry after a failed run take a key of its own.
fn run_key(flow_id: &str, case_id: &str, rows: &[EntityRow]) -> String {
    let (seen, kind, value, attempts) = rows.first().map_or((0, "", "", 0), |r| {
        (
            r.seen_at_us,
            r.entity_kind.as_str(),
            r.entity_value.as_str(),
            r.attempts,
        )
    });
    let text = format!("{flow_id}\nsiem\n{case_id}\n{seen}\n{kind}:{value}\n{attempts}");
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use config::meta::alerts::incidents::JoinedEntity;
    use infra::table::{
        autoresolve::NewAutoResolve,
        autoresolve_case_entities::EntityState,
        autoresolve_runs::{NewRun, RunPatch, set_state_with},
        entity::autoresolve_case_entities as entity_rows,
    };
    use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Schema};

    use super::*;
    use crate::autoresolve::test_support::{ORG, RecordingTurns, memory_db, new_run};

    const ALERT: &str = "2zM3y3Fj4sEK3TaS8nF8OiIvLvL";
    const T0: i64 = 1_000_000_000_000;

    struct Inputs;

    #[async_trait::async_trait]
    impl LaunchInputs for Inputs {
        async fn load(
            &self,
            _org: &str,
            _flow: &AutoResolveRow,
            _alert_id: &str,
        ) -> Result<(Alert, String), AutoResolveError> {
            let mut alert = Alert::default();
            alert.id = ALERT.parse().ok();
            alert.name = "Path traversal".into();
            Ok((alert, "agent@acme".into()))
        }
    }

    async fn setup() -> DatabaseConnection {
        let db = memory_db().await;
        let backend = db.get_database_backend();
        let incidents = Schema::new(backend)
            .create_table_from_entity(infra::table::entity::alert_incidents::Entity);
        db.execute(backend.build(&incidents)).await.unwrap();
        table::insert_with(&db, new_flow("f1")).await.unwrap();
        db
    }

    fn new_flow(id: &str) -> NewAutoResolve {
        NewAutoResolve {
            id: id.into(),
            org: ORG.into(),
            region: "r1".into(),
            name: format!("Block attackers {id}"),
            goal: "Act only on the candidate_entities in the trigger context.".into(),
            connection_ids: r#"["c1"]"#.into(),
            connection_names: r#"{"c1":"code-host"}"#.into(),
            trigger_kind: TriggerKind::Alert,
            trigger_alert_id: Some(ALERT.into()),
            trigger_enabled: true,
            trigger_approved_by: None,
            trigger_approved_at_us: None,
            created_by: "rita@example.com".into(),
            from_run_id: None,
            now_us: 1,
        }
    }

    fn followup<'a>(db: &'a DatabaseConnection, turns: &'a RecordingTurns) -> Followup<'a> {
        Followup {
            db,
            turns,
            inputs: &Inputs,
            region: "r1",
            gate: || true,
        }
    }

    fn joined(case_id: &str, ip: &str) -> CaseOutcome {
        CaseOutcome {
            outcome: IncidentCorrelationOutcome::NewAlertTypeJoined {
                incident_id: case_id.into(),
                service_name: String::new(),
            },
            entity: Some(JoinedEntity {
                kind: "ip".into(),
                value: ip.into(),
            }),
            evidence_at_us: T0,
        }
    }

    async fn fire(f: &Followup<'_>, case_id: &str, ips: &[&str], at: i64, now: i64) {
        let cases: Vec<_> = ips.iter().map(|ip| joined(case_id, ip)).collect();
        record_and_dispatch(f, ORG, ALERT, at, &cases, now).await;
    }

    async fn live(db: &DatabaseConnection) -> Option<RunRow> {
        autoresolve_runs::live_for_autoresolve_with(db, ORG, "f1")
            .await
            .unwrap()
    }

    fn values(run: &RunRow) -> Vec<String> {
        run_context(run)["candidate_entities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["value"].as_str().unwrap().to_string())
            .collect()
    }

    async fn state_of(db: &DatabaseConnection, value: &str) -> String {
        entity_rows::Entity::find()
            .filter(entity_rows::Column::EntityValue.eq(value))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .state
    }

    async fn move_run(db: &DatabaseConnection, run: &RunRow, to: RunState, patch: RunPatch) {
        let current = autoresolve_runs::get_with(db, ORG, &run.id).await.unwrap();
        let from = RunState::parse(&current.unwrap().state).unwrap();
        let patch = RunPatch {
            updated_at_us: T0,
            ended_at_us: Some(to.is_terminal().then_some(T0)),
            ..patch
        };
        assert!(
            set_state_with(db, ORG, &run.id, &[from], to, patch)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_joined_case_starts_one_scoped_run_then_one_follow_up() {
        let (db, turns) = (setup().await, RecordingTurns::default());
        let f = followup(&db, &turns);
        let first = seen_entity(
            &table::get_with(&db, ORG, "f1").await.unwrap().unwrap(),
            ALERT,
            &joined("case1", "10.0.0.1"),
        );
        entities::record_with(&db, &first.unwrap(), T0 - 5)
            .await
            .unwrap();
        fire(&f, "case1", &["10.0.0.2"], T0, T0).await;
        let run = live(&db).await.expect("a run on the joined case");
        let context = run_context(&run);
        assert_eq!(values(&run), ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(
            (
                context["fired_at_us"].as_i64(),
                context["incident_id"].as_str()
            ),
            (Some(T0 - 5), Some("case1")),
            "anchored at the oldest entity"
        );
        assert_eq!(
            (run.requester.as_str(), *turns.planned.lock().unwrap()),
            ("system", 1)
        );

        move_run(&db, &run, RunState::Proceeding, RunPatch::default()).await;
        fire(&f, "case1", &["10.0.0.3"], T0 + 1, T0 + 1).await;
        assert_eq!(
            state_of(&db, "10.0.0.3").await,
            "pending",
            "waits for the live run"
        );

        move_run(&db, &run, RunState::Worked, RunPatch::default()).await;
        ended_with(&f, ORG, &run.id, RunState::Worked, T0 + 2).await;
        let follow_up = live(&db).await.expect("one follow-up");
        assert_eq!(values(&follow_up), ["10.0.0.3"]);
        assert_eq!(state_of(&db, "10.0.0.1").await, "done");

        fire(&f, "case1", &["10.0.0.4"], T0 + 3, T0 + 3).await;
        move_run(&db, &follow_up, RunState::Failed, RunPatch::default()).await;
        ended_with(&f, ORG, &follow_up.id, RunState::Failed, T0 + 4).await;
        assert!(
            live(&db).await.is_none(),
            "a failed end leaves the next run to the sweep"
        );
        assert_eq!(*turns.planned.lock().unwrap(), 2);
        assert_eq!(state_of(&db, "10.0.0.3").await, "pending");

        assert_eq!(sweep_with(&f, T0 + 5).await, 1, "the sweep retries");
        let retry = live(&db).await.expect("a retry under a key of its own");
        assert_eq!(values(&retry), ["10.0.0.3", "10.0.0.4"]);
        move_run(&db, &retry, RunState::Failed, RunPatch::default()).await;
        ended_with(&f, ORG, &retry.id, RunState::Failed, T0 + 6).await;
        assert_eq!(
            state_of(&db, "10.0.0.3").await,
            "parked",
            "two failures park it"
        );
        sweep_with(&f, T0 + 7).await;
        let mut run = live(&db).await.unwrap();
        assert_eq!(values(&run), ["10.0.0.4"]);

        // case1 -> case2 -> case1 while each run is live: every move gets a run, under a new key
        for (case_id, at) in [("case2", T0 + 10), ("case1", T0 + 11)] {
            let moved = CaseOutcome {
                evidence_at_us: at,
                ..joined(case_id, "10.0.0.4")
            };
            record_and_dispatch(&f, ORG, ALERT, at, &[moved], at).await;
            move_run(&db, &run, RunState::Worked, RunPatch::default()).await;
            ended_with(&f, ORG, &run.id, RunState::Worked, at).await;
            run = live(&db).await.expect("the moved case gets a run");
            assert_eq!(run.incident_id.as_deref(), Some(case_id));
            assert_eq!(values(&run), ["10.0.0.4"]);
        }
    }

    #[tokio::test]
    async fn a_waiting_system_run_folds_a_quiet_burst_once() {
        let (db, turns) = (setup().await, RecordingTurns::default());
        let f = followup(&db, &turns);
        fire(&f, "case1", &["10.0.0.1"], T0, T0).await;
        let run = live(&db).await.unwrap();
        let waiting = RunPatch {
            approval_deadline_us: Some(Some(T0 * 2)),
            ..Default::default()
        };
        move_run(&db, &run, RunState::WaitingApproval, waiting.clone()).await;

        fire(&f, "case1", &["10.0.0.2"], T0 + 1, T0 + 10_000_000).await;
        assert_eq!(
            state_of(&db, "10.0.0.2").await,
            "pending",
            "inside the quiet window"
        );
        dispatch(&f, ORG, "f1", T0 + 1 + FOLD_QUIET_US).await;
        let folded = live(&db).await.unwrap();
        assert_eq!(
            (
                folded.state.as_str(),
                folded.approval_deadline_us,
                values(&folded)
            ),
            (
                "investigating",
                None,
                vec!["10.0.0.1".into(), "10.0.0.2".into()]
            )
        );
        assert_eq!(run_context(&folded)["candidate_folds"], 1);
        assert_eq!(
            *turns.notes.lock().unwrap(),
            [None, None],
            "a fold adds no note"
        );

        // (requester, trigger kind, folds so far): at the cap, then a person's run of the flow
        let refused = [
            ("system", "alert", MAX_FOLDS),
            ("rita@example.com", "person", 0),
        ];
        for (i, (requester, kind, folds)) in refused.into_iter().enumerate() {
            let run = live(&db).await.unwrap();
            let mut context = run_context(&run);
            context["candidate_folds"] = folds.into();
            let mut row: infra::table::entity::autoresolve_runs::ActiveModel = run.clone().into();
            row.requester = sea_orm::Set(requester.into());
            row.trigger_kind = sea_orm::Set(kind.into());
            row.trigger_context = sea_orm::Set(Some(context.to_string()));
            sea_orm::ActiveModelTrait::update(row, &db).await.unwrap();
            let run = live(&db).await.unwrap();
            if run.state != "waiting_approval" {
                move_run(&db, &run, RunState::WaitingApproval, waiting.clone()).await;
            }
            let ip = format!("10.0.1.{i}");
            fire(&f, "case1", &[&ip], T0 + 2, T0 + 2 + FOLD_QUIET_US).await;
            assert_eq!(state_of(&db, &ip).await, "pending", "{requester} {folds}");
        }
        assert_eq!(*turns.planned.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn runs_take_the_oldest_case_first_and_cap_at_fifty() {
        let (db, turns) = (setup().await, RecordingTurns::default());
        let f = followup(&db, &turns);
        let flow = table::get_with(&db, ORG, "f1").await.unwrap().unwrap();
        let queue = |case_id: &'static str, ip: String, seen: i64| {
            let row = seen_entity(&flow, ALERT, &joined(case_id, &ip)).unwrap();
            let db = &db;
            async move { entities::record_with(db, &row, seen).await.unwrap() }
        };
        for i in 0..51 {
            queue("newer", format!("10.0.2.{i}"), T0 + i).await;
        }
        queue("older", "10.0.3.1".into(), T0 - 1).await;
        queue("blocked", "10.0.4.1".into(), T0 - 2).await;
        let person = NewRun {
            incident_id: Some("blocked".into()),
            ..new_run("person-run")
        };
        autoresolve_runs::insert_with(&db, person).await.unwrap();
        for i in 0..BATCH {
            let id = format!("held{i}");
            table::insert_with(&db, new_flow(&id)).await.unwrap();
            let held = table::get_with(&db, ORG, &id).await.unwrap().unwrap();
            let row = seen_entity(&held, ALERT, &joined("busy", &format!("10.0.5.{i}")));
            entities::record_with(&db, &row.unwrap(), T0 - 10)
                .await
                .unwrap();
            let run = NewRun {
                autoresolve_id: Some(id),
                ..new_run(&format!("held-run{i}"))
            };
            autoresolve_runs::insert_with(&db, run).await.unwrap();
        }
        assert_eq!(
            sweep_with(&f, T0 + 100).await,
            1,
            "past the held AutoResolves"
        );
        let run = live(&db).await.unwrap();
        assert_eq!(
            (run.incident_id.as_deref(), values(&run).len()),
            (Some("older"), 1)
        );

        move_run(&db, &run, RunState::Worked, RunPatch::default()).await;
        ended_with(&f, ORG, &run.id, RunState::Worked, T0 + 101).await;
        let next = live(&db).await.unwrap();
        let context = run_context(&next);
        assert_eq!(
            (next.incident_id.as_deref(), values(&next).len()),
            (Some("newer"), 50)
        );
        assert_eq!(context["candidate_entities_pending"], 1);
        assert_eq!(
            state_of(&db, "10.0.2.50").await,
            EntityState::Pending.as_str()
        );
    }
}
