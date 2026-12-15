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

//! `autoresolve_case_entities`: the entities SIEM firings brought to each saved AutoResolve and
//! the run each was given to. Every move is a conditional write, so racing nodes give a row once.

use config::meta::autoresolve::{RunState, TriggerKind};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseBackend, DatabaseTransaction, EntityTrait,
    FromQueryResult, Order, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
    sea_query::{
        Alias, Expr, Func, LockBehavior, LockType, OnConflict, Query, SelectStatement, SimpleExpr,
        SubQueryStatement,
    },
};
use svix_ksuid::KsuidLike;

use super::{
    autoresolve_runs::{self, NewRun},
    entity::{
        alert_incidents as incidents, autoresolve as flows,
        autoresolve_case_entities::{Column, Entity, Model},
        autoresolve_runs as runs,
    },
};
use crate::{
    db::get_orm_client_rw,
    errors::{DbError, Error},
};

/// Runs that failed with no plan before an entity's rows stop being retried.
const FAILED_ATTEMPTS: i32 = 2;
const TERMINAL: [RunState; 8] = [
    RunState::Worked,
    RunState::NoChange,
    RunState::Worse,
    RunState::Declined,
    RunState::Lapsed,
    RunState::StepFailed,
    RunState::OutcomeUnknown,
    RunState::Failed,
];

/// Where an entity's row stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityState {
    /// Waiting for a run of its AutoResolve.
    Pending,
    /// Given to `run_id`, which has not ended.
    Given,
    /// Acted on, until newer evidence of it arrives.
    Done,
    /// A person declined or let lapse its run, or its runs kept failing; never retried.
    Parked,
}

impl EntityState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Given => "given",
            Self::Done => "done",
            Self::Parked => "parked",
        }
    }
}

/// An entity a firing brought to one saved AutoResolve; a case row has kind `""` and the case
/// id as its value.
#[derive(Debug, Clone)]
pub struct SeenEntity {
    pub org: String,
    pub region: String,
    pub autoresolve_id: String,
    pub alert_id: String,
    pub entity_kind: String,
    pub entity_value: String,
    pub case_id: String,
    pub evidence_at_us: i64,
}

/// One saved AutoResolve's rows on one case: what a run takes.
#[derive(Debug, Clone, Copy)]
pub struct ClaimScope<'a> {
    pub org: &'a str,
    pub autoresolve_id: &'a str,
    pub case_id: &'a str,
}

/// One case's pending rows of one saved AutoResolve, brought by `alert_id`.
#[derive(Debug, Clone, PartialEq, Eq, FromQueryResult)]
pub struct PendingCase {
    pub org: String,
    pub autoresolve_id: String,
    pub alert_id: String,
    pub case_id: String,
    pub oldest_seen_us: i64,
}

/// A saved AutoResolve with pending rows that `alert_id` brought.
#[derive(Debug, Clone, PartialEq, Eq, FromQueryResult)]
pub struct PendingFlow {
    pub org: String,
    pub autoresolve_id: String,
    pub alert_id: String,
}

/// What a run's end did to the rows it was given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Settled {
    pub moved: u64,
    /// Rows parked because their runs kept failing with no plan.
    pub gave_up: u64,
}

/// Rows the sweep closes out.
#[derive(Debug, Clone, Copy)]
pub enum CloseOut<'a> {
    /// Whoever resolved a case saw its entities, so the region's pending rows of resolved cases
    /// are done at the resolve.
    Resolved { region: &'a str },
    /// Pending rows the AutoResolve no longer takes: those of any alert but its enabled trigger,
    /// or all of them when `all`.
    Untaken {
        org: &'a str,
        region: &'a str,
        autoresolve_id: &'a str,
        all: bool,
    },
    /// Every row of the region whose saved AutoResolve was deleted.
    Deleted { region: &'a str },
}

/// While this alert triggers the AutoResolve, inserts the entity or moves its row to this alert and
/// case on newer evidence or a stale tag (done pends again, parked stays); true if written.
pub async fn record_with<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    seen: &SeenEntity,
    now_us: i64,
) -> Result<bool, Error> {
    let current = Condition::all()
        .add(flows::Column::Id.eq(seen.autoresolve_id.as_str()))
        .add(flows::Column::Org.eq(seen.org.as_str()))
        .add(flows::Column::Region.eq(seen.region.as_str()))
        .add(flows::Column::TriggerKind.eq(TriggerKind::Alert.as_str()))
        .add(flows::Column::TriggerAlertId.eq(seen.alert_id.as_str()))
        .add(flows::Column::TriggerEnabled.eq(true));
    let txn = conn.begin().await?;
    let trigger = locked_trigger(&txn, &seen.org, &seen.region, &seen.autoresolve_id).await?;
    if trigger.as_deref() != Some(seen.alert_id.as_str()) {
        return Ok(false);
    }
    let row: [(Column, SimpleExpr); 12] = [
        (
            Column::Id,
            svix_ksuid::Ksuid::new(None, None).to_string().into(),
        ),
        (Column::Org, seen.org.clone().into()),
        (Column::Region, seen.region.clone().into()),
        (Column::AutoresolveId, seen.autoresolve_id.clone().into()),
        (Column::AlertId, seen.alert_id.clone().into()),
        (Column::EntityKind, seen.entity_kind.clone().into()),
        (Column::EntityValue, seen.entity_value.clone().into()),
        (Column::CaseId, seen.case_id.clone().into()),
        (Column::State, EntityState::Pending.as_str().into()),
        (Column::SeenAtUs, now_us.into()),
        (Column::EvidenceAtUs, seen.evidence_at_us.into()),
        (Column::Attempts, 0_i32.into()),
    ];
    let key = [
        Column::Org,
        Column::AutoresolveId,
        Column::EntityKind,
        Column::EntityValue,
    ];
    let old = |c: Column| Expr::col((Entity, c));
    let new = |c: Column| Expr::col((Alias::new("excluded"), c));
    let was = |s: EntityState| old(Column::State).eq(s.as_str());
    let newer = old(Column::EvidenceAtUs).lt(new(Column::EvidenceAtUs));
    let open =
        old(Column::State).is_in([EntityState::Pending, EntityState::Given].map(|s| s.as_str()));
    let repend = was(EntityState::Done).and(old(Column::DoneAtUs).lt(new(Column::EvidenceAtUs)));
    let triggering = Query::select()
        .expr(Expr::val(1))
        .from(flows::Entity)
        .cond_where(current)
        .to_owned();
    let other_alert = old(Column::AlertId).ne(new(Column::AlertId));
    let upsert = OnConflict::columns(key)
        .value(Column::AlertId, new(Column::AlertId))
        .value(
            Column::State,
            Expr::case(
                was(EntityState::Done),
                Expr::val(EntityState::Pending.as_str()),
            )
            .finally(old(Column::State)),
        )
        .value(Column::CaseId, new(Column::CaseId))
        .value(
            Column::SeenAtUs,
            Expr::case(
                was(EntityState::Done),
                later(old(Column::SeenAtUs), new(Column::SeenAtUs)),
            )
            .finally(old(Column::SeenAtUs)),
        )
        .value(
            Column::EvidenceAtUs,
            Expr::case(newer.clone(), new(Column::EvidenceAtUs)).finally(old(Column::EvidenceAtUs)),
        )
        .value(
            Column::Attempts,
            Expr::case(was(EntityState::Done), Expr::val(0)).finally(old(Column::Attempts)),
        )
        // The firing's alert is current under the lock, so a row tagged with another one is stale.
        .action_and_where(open.and(newer.or(other_alert)).or(repend))
        .to_owned();
    // One statement gated by the trigger, so the resolved close-out sees the row before or after
    // it.
    let mut insert = Query::insert();
    insert
        .into_table(Entity)
        .columns(row.iter().map(|(column, _)| *column))
        .select_from(
            Query::select()
                .exprs(row.into_iter().map(|(_, value)| value))
                .and_where(Expr::exists(triggering))
                .to_owned(),
        )
        .map_err(|e| DbError::SeaORMError(e.to_string()))?
        .on_conflict(upsert);
    let res = txn
        .execute(txn.get_database_backend().build(&insert))
        .await?;
    txn.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// Gives the scope's oldest pending rows, at most `limit`, to the run `build` makes from them and
/// the count left pending, in one transaction. `None` when another node holds the rows or the
/// run's unique keys refuse it; nothing is written then.
pub async fn claim_run_with<C, F, E>(
    conn: &C,
    scope: ClaimScope<'_>,
    limit: u64,
    now_us: i64,
    build: F,
) -> Result<Option<(runs::Model, Vec<Model>)>, E>
where
    C: ConnectionTrait + TransactionTrait,
    F: FnOnce(&[Model], u64) -> Result<NewRun, E>,
    E: From<Error>,
{
    let txn = conn.begin().await.map_err(Error::from)?;
    let rows = locked_pending(&txn, scope, limit).await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let pending = Entity::find()
        .filter(of_scope(scope))
        .filter(Column::State.eq(EntityState::Pending.as_str()))
        .count(&txn)
        .await
        .map_err(Error::from)?;
    let run = build(&rows, pending.saturating_sub(rows.len() as u64))?;
    let run = match autoresolve_runs::insert_with(&txn, run).await {
        Ok(run) => run,
        Err(Error::DbError(DbError::UniqueViolation)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !give(&txn, &rows, &run.id, now_us).await? {
        return Ok(None);
    }
    txn.commit().await.map_err(Error::from)?;
    Ok(Some((run, rows)))
}

/// Gives up to `limit` more of the scope's pending rows to `run_id` inside the caller's
/// transaction; `None` when none were free or another node took some, and the caller rolls back.
pub async fn claim_more_with(
    txn: &DatabaseTransaction,
    scope: ClaimScope<'_>,
    limit: u64,
    run_id: &str,
    now_us: i64,
) -> Result<Option<Vec<Model>>, Error> {
    if limit == 0 {
        return Ok(None);
    }
    let rows = locked_pending(txn, scope, limit).await?;
    if rows.is_empty() || !give(txn, &rows, run_id, now_us).await? {
        return Ok(None);
    }
    Ok(Some(rows))
}

/// Moves the rows given to an ended run on `case_id` by how it ended, in one statement; a row
/// whose case moved while given pends again as newly seen. A run that has not ended moves nothing.
pub async fn settle_with<C: ConnectionTrait>(
    conn: &C,
    org: &str,
    run_id: &str,
    case_id: &str,
    end: RunState,
    planned: bool,
    ended_at_us: i64,
) -> Result<Settled, Error> {
    if !end.is_terminal() {
        return Ok(Settled::default());
    }
    let given = Condition::all()
        .add(Column::Org.eq(org))
        .add(Column::RunId.eq(run_id))
        .add(Column::State.eq(EntityState::Given.as_str()));
    let col = |c: Column| SimpleExpr::from(Expr::col(c));
    let retry = end == RunState::Failed && !planned;
    let (state, attempts, done_at) = match end {
        _ if retry => (
            Expr::case(
                Column::Attempts.gte(FAILED_ATTEMPTS - 1),
                Expr::val(EntityState::Parked.as_str()),
            )
            .finally(Expr::val(EntityState::Pending.as_str()))
            .into(),
            Expr::col(Column::Attempts).add(1),
            col(Column::DoneAtUs),
        ),
        RunState::Declined | RunState::Lapsed => (
            Expr::val(EntityState::Parked.as_str()).into(),
            col(Column::Attempts),
            col(Column::DoneAtUs),
        ),
        _ => (
            Expr::val(EntityState::Done.as_str()).into(),
            col(Column::Attempts),
            Expr::val(ended_at_us).into(),
        ),
    };
    // One statement, so a record that moves a row's case lands wholly before or after it.
    let moved = Column::CaseId.ne(case_id);
    let pick = |if_moved: SimpleExpr, ended: SimpleExpr| -> SimpleExpr {
        Expr::case(moved.clone(), if_moved).finally(ended).into()
    };
    let pending = Expr::val(EntityState::Pending.as_str()).into();
    let res = Entity::update_many()
        .col_expr(Column::State, pick(pending, state))
        .col_expr(Column::Attempts, pick(col(Column::Attempts), attempts))
        .col_expr(Column::DoneAtUs, pick(col(Column::DoneAtUs), done_at))
        .col_expr(
            Column::SeenAtUs,
            pick(
                later(Expr::col(Column::SeenAtUs), Expr::val(ended_at_us)),
                col(Column::SeenAtUs),
            ),
        )
        .col_expr(
            Column::RunId,
            pick(Expr::val(Option::<String>::None).into(), col(Column::RunId)),
        )
        .col_expr(
            Column::GivenAtUs,
            pick(
                Expr::val(Option::<i64>::None).into(),
                col(Column::GivenAtUs),
            ),
        )
        .filter(given)
        .exec(conn)
        .await?;
    let gave_up = if retry {
        Entity::find()
            .filter(Column::Org.eq(org))
            .filter(Column::RunId.eq(run_id))
            .filter(Column::State.eq(EntityState::Parked.as_str()))
            .count(conn)
            .await?
    } else {
        0
    };
    Ok(Settled {
        moved: res.rows_affected,
        gave_up,
    })
}

/// The `(org, run id)` pairs of this region's given rows whose run has ended, at most `limit`.
pub async fn ended_given_with<C: ConnectionTrait>(
    conn: &C,
    region: &str,
    limit: u64,
) -> Result<Vec<(String, String)>, Error> {
    let ended = Query::select()
        .expr(Expr::val(1))
        .from(runs::Entity)
        .and_where(Expr::col((runs::Entity, runs::Column::Id)).equals((Entity, Column::RunId)))
        .and_where(Expr::col((runs::Entity, runs::Column::Org)).equals((Entity, Column::Org)))
        .and_where(
            Expr::col((runs::Entity, runs::Column::State))
                .is_in(TERMINAL.iter().map(RunState::as_str)),
        )
        .to_owned();
    Ok(Entity::find()
        .select_only()
        .column(Column::Org)
        .column(Column::RunId)
        .distinct()
        .filter(Column::Region.eq(region))
        .filter(Column::State.eq(EntityState::Given.as_str()))
        .filter(Expr::exists(ended))
        .limit(limit)
        .into_tuple::<(String, String)>()
        .all(conn)
        .await?)
}

/// The flow's oldest pending case that is not resolved and has no unended run of any
/// AutoResolve; cases skipped this way never hide the ones behind them.
pub async fn next_case_with<C: ConnectionTrait>(
    conn: &C,
    region: &str,
    org: &str,
    autoresolve_id: &str,
) -> Result<Option<PendingCase>, Error> {
    let live = Query::select()
        .expr(Expr::val(1))
        .from(runs::Entity)
        .and_where(
            Expr::col((runs::Entity, runs::Column::IncidentId)).equals((Entity, Column::CaseId)),
        )
        .and_where(Expr::col((runs::Entity, runs::Column::Org)).equals((Entity, Column::Org)))
        .and_where(
            Expr::col((runs::Entity, runs::Column::State))
                .is_not_in(TERMINAL.iter().map(RunState::as_str)),
        )
        .to_owned();
    Ok(Entity::find()
        .select_only()
        .column(Column::Org)
        .column(Column::AutoresolveId)
        .column(Column::AlertId)
        .column(Column::CaseId)
        .column_as(Expr::col(Column::SeenAtUs).min(), "oldest_seen_us")
        .filter(Column::Region.eq(region))
        .filter(Column::State.eq(EntityState::Pending.as_str()))
        .filter(Column::Org.eq(org))
        .filter(Column::AutoresolveId.eq(autoresolve_id))
        .filter(Expr::exists(live).not())
        .filter(Expr::exists(resolved_case(Expr::val(1).into())).not())
        .group_by(Column::Org)
        .group_by(Column::AutoresolveId)
        .group_by(Column::AlertId)
        .group_by(Column::CaseId)
        .order_by(Expr::col(Column::SeenAtUs).min(), Order::Asc)
        .into_model::<PendingCase>()
        .one(conn)
        .await?)
}

/// When the scope's newest pending row became pending, if it has any.
pub async fn newest_pending_with<C: ConnectionTrait>(
    conn: &C,
    scope: ClaimScope<'_>,
) -> Result<Option<i64>, Error> {
    Ok(Entity::find()
        .select_only()
        .column_as(Expr::col(Column::SeenAtUs).max(), "newest")
        .filter(of_scope(scope))
        .filter(Column::State.eq(EntityState::Pending.as_str()))
        .into_tuple::<Option<i64>>()
        .one(conn)
        .await?
        .flatten())
}

/// This region's saved AutoResolves with pending rows, by bringing alert, oldest pending row first.
pub async fn pending_flows_with<C: ConnectionTrait>(
    conn: &C,
    region: &str,
) -> Result<Vec<PendingFlow>, Error> {
    Ok(Entity::find()
        .select_only()
        .column(Column::Org)
        .column(Column::AutoresolveId)
        .column(Column::AlertId)
        .filter(Column::Region.eq(region))
        .filter(Column::State.eq(EntityState::Pending.as_str()))
        .group_by(Column::Org)
        .group_by(Column::AutoresolveId)
        .group_by(Column::AlertId)
        .order_by(Expr::col(Column::SeenAtUs).min(), Order::Asc)
        .into_model::<PendingFlow>()
        .all(conn)
        .await?)
}

/// Marks done or deletes the rows `close` names; returns how many.
pub async fn close_out_with<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    close: CloseOut<'_>,
) -> Result<u64, Error> {
    let pending = Column::State.eq(EntityState::Pending.as_str());
    let res = match close {
        CloseOut::Resolved { region } => {
            let resolved_at = Func::coalesce([
                SimpleExpr::from(Expr::col((
                    incidents::Entity,
                    incidents::Column::ResolvedAt,
                ))),
                SimpleExpr::from(Expr::col((incidents::Entity, incidents::Column::UpdatedAt))),
            ]);
            let resolved_at = resolved_case(resolved_at.into());
            Entity::update_many()
                .col_expr(Column::State, Expr::value(EntityState::Done.as_str()))
                .col_expr(Column::DoneAtUs, sub_query(resolved_at))
                .filter(Column::Region.eq(region))
                .filter(pending)
                .filter(Expr::exists(resolved_case(Expr::val(1).into())))
                .exec(conn)
                .await?
                .rows_affected
        }
        CloseOut::Untaken {
            org,
            region,
            autoresolve_id,
            all,
        } => {
            let txn = conn.begin().await?;
            let mut delete = Entity::delete_many()
                .filter(Column::Org.eq(org))
                .filter(Column::AutoresolveId.eq(autoresolve_id))
                .filter(pending);
            // A trigger edit waits for this commit, so no row its new alert records is deleted.
            let trigger = if all {
                None
            } else {
                locked_trigger(&txn, org, region, autoresolve_id).await?
            };
            if let Some(alert_id) = trigger {
                delete = delete.filter(Column::AlertId.ne(alert_id));
            }
            let deleted = delete.exec(&txn).await?.rows_affected;
            txn.commit().await?;
            deleted
        }
        CloseOut::Deleted { region } => {
            let saved = Query::select()
                .expr(Expr::val(1))
                .from(flows::Entity)
                .and_where(
                    Expr::col((flows::Entity, flows::Column::Id))
                        .equals((Entity, Column::AutoresolveId)),
                )
                .and_where(
                    Expr::col((flows::Entity, flows::Column::Org)).equals((Entity, Column::Org)),
                )
                .to_owned();
            Entity::delete_many()
                .filter(Column::Region.eq(region))
                .filter(Expr::exists(saved).not())
                .exec(conn)
                .await?
                .rows_affected
        }
    };
    Ok(res)
}

pub async fn delete_by_org(org: &str) -> Result<u64, Error> {
    let res = Entity::delete_many()
        .filter(Column::Org.eq(org))
        .exec(get_orm_client_rw().await)
        .await?;
    Ok(res.rows_affected)
}

/// `at`, or just after `seen` when `at` is not later: a re-pend never repeats a seen time, so the
/// run key its next claim derives is new.
fn later(seen: Expr, at: impl Into<SimpleExpr>) -> SimpleExpr {
    let at = at.into();
    Expr::case(seen.clone().lt(at.clone()), at)
        .finally(seen.add(1))
        .into()
}

/// `value` of the row's case when that case is resolved.
fn resolved_case(value: SimpleExpr) -> SelectStatement {
    Query::select()
        .expr(value)
        .from(incidents::Entity)
        .and_where(
            Expr::col((incidents::Entity, incidents::Column::Id)).equals((Entity, Column::CaseId)),
        )
        .and_where(
            Expr::col((incidents::Entity, incidents::Column::OrgId)).equals((Entity, Column::Org)),
        )
        .and_where(Expr::col((incidents::Entity, incidents::Column::Status)).eq("resolved"))
        .to_owned()
}

fn sub_query(select: SelectStatement) -> SimpleExpr {
    SimpleExpr::SubQuery(None, Box::new(SubQueryStatement::SelectStatement(select)))
}

/// The scope's rows whose alert still triggers the AutoResolve; a row left by a trigger edit is
/// never given, and the next firing or the close-out replaces it.
fn of_scope(scope: ClaimScope<'_>) -> Condition {
    Condition::all()
        .add(Column::Org.eq(scope.org))
        .add(Column::AutoresolveId.eq(scope.autoresolve_id))
        .add(Column::CaseId.eq(scope.case_id))
        .add(Expr::exists(still_triggered()))
}

/// The row's saved AutoResolve while the row's alert is its enabled trigger.
fn still_triggered() -> SelectStatement {
    Query::select()
        .expr(Expr::val(1))
        .from(flows::Entity)
        .and_where(
            Expr::col((flows::Entity, flows::Column::Id)).equals((Entity, Column::AutoresolveId)),
        )
        .and_where(Expr::col((flows::Entity, flows::Column::Org)).equals((Entity, Column::Org)))
        .and_where(
            Expr::col((flows::Entity, flows::Column::Region)).equals((Entity, Column::Region)),
        )
        .and_where(flows::Column::TriggerKind.eq(TriggerKind::Alert.as_str()))
        .and_where(
            Expr::col((flows::Entity, flows::Column::TriggerAlertId))
                .equals((Entity, Column::AlertId)),
        )
        .and_where(flows::Column::TriggerEnabled.eq(true))
        .to_owned()
}

/// The AutoResolve's enabled alert trigger, its row share-locked until commit so a trigger edit
/// waits (SQLite's single writer already serializes); `None` when it has none.
async fn locked_trigger(
    txn: &DatabaseTransaction,
    org: &str,
    region: &str,
    autoresolve_id: &str,
) -> Result<Option<String>, Error> {
    let mut saved = flows::Entity::find()
        .filter(flows::Column::Id.eq(autoresolve_id))
        .filter(flows::Column::Org.eq(org))
        .filter(flows::Column::Region.eq(region));
    if txn.get_database_backend() != DatabaseBackend::Sqlite {
        saved = saved.lock_shared();
    }
    Ok(saved
        .one(txn)
        .await?
        .filter(|flow| flow.trigger_enabled && flow.trigger_kind == TriggerKind::Alert.as_str())
        .and_then(|flow| flow.trigger_alert_id))
}

/// The scope's oldest pending rows; on Postgres they stay locked and rows another node locked are
/// skipped. SQLite has no row locks, so [give] re-checks the state.
async fn locked_pending(
    txn: &DatabaseTransaction,
    scope: ClaimScope<'_>,
    limit: u64,
) -> Result<Vec<Model>, Error> {
    let mut query = Entity::find()
        .filter(of_scope(scope))
        .filter(Column::State.eq(EntityState::Pending.as_str()))
        .order_by_asc(Column::SeenAtUs)
        .order_by_asc(Column::Id)
        .limit(limit);
    if txn.get_database_backend() == DatabaseBackend::Postgres {
        query = query.lock_with_behavior(LockType::Update, LockBehavior::SkipLocked);
    }
    Ok(query.all(txn).await?)
}

/// False when another node gave any of `rows` first.
async fn give(
    txn: &DatabaseTransaction,
    rows: &[Model],
    run_id: &str,
    now_us: i64,
) -> Result<bool, Error> {
    let res = Entity::update_many()
        .col_expr(Column::State, Expr::value(EntityState::Given.as_str()))
        .col_expr(Column::RunId, Expr::value(run_id))
        .col_expr(Column::GivenAtUs, Expr::value(now_us))
        .filter(Column::Id.is_in(rows.iter().map(|r| r.id.as_str())))
        .filter(Column::State.eq(EntityState::Pending.as_str()))
        .exec(txn)
        .await?;
    Ok(res.rows_affected == rows.len() as u64)
}

#[cfg(test)]
mod tests {
    use config::meta::autoresolve::TriggerKind;
    use sea_orm::{ActiveModelTrait, DatabaseConnection, Schema, Set};

    use super::*;
    use crate::table::{
        autoresolve::{self, NewAutoResolve},
        autoresolve_test_support::{backends, drop_schema},
        entity::autoresolve_case_entities::ActiveModel,
    };

    const NOW: i64 = 1_000_000;

    fn seen(value: &str, case_id: &str, evidence_at_us: i64) -> SeenEntity {
        SeenEntity {
            org: "acme".into(),
            region: "r1".into(),
            autoresolve_id: "f1".into(),
            alert_id: "a1".into(),
            entity_kind: "ip".into(),
            entity_value: value.into(),
            case_id: case_id.into(),
            evidence_at_us,
        }
    }

    /// A row of `value` from `alert` on case `c1`, seen at 10 with evidence at 100, in `state`.
    async fn put(
        db: &DatabaseConnection,
        value: &str,
        alert: &str,
        state: EntityState,
        done_at: Option<i64>,
    ) {
        let row = ActiveModel {
            id: Set(format!("id-{value}")),
            org: Set("acme".into()),
            region: Set("r1".into()),
            autoresolve_id: Set("f1".into()),
            alert_id: Set(alert.into()),
            entity_kind: Set("ip".into()),
            entity_value: Set(value.into()),
            case_id: Set("c1".into()),
            state: Set(state.as_str().into()),
            seen_at_us: Set(10),
            evidence_at_us: Set(100),
            run_id: Set(Some(format!("run-{value}"))),
            given_at_us: Set(None),
            done_at_us: Set(done_at),
            attempts: Set(0),
        };
        row.insert(db).await.unwrap();
    }

    async fn get(db: &DatabaseConnection, value: &str) -> Model {
        Entity::find()
            .filter(Column::EntityValue.eq(value))
            .one(db)
            .await
            .unwrap()
            .unwrap()
    }

    /// Moves the row of `value` to a case of its own resolved at `at`, then runs the close-out.
    async fn resolve(db: &DatabaseConnection, value: &str, at: i64) {
        let mut row: ActiveModel = get(db, value).await.into();
        row.case_id = Set(value.into());
        row.update(db).await.unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO alert_incidents (id, org_id, status, severity, group_values, key_type, \
             first_alert_at, last_alert_at, resolved_at, alert_count, created_at, updated_at) \
             VALUES ('{value}', 'acme', 'resolved', 'P3', '{{}}', 'entity', 1, 1, {at}, 1, 1, {at})"
        ))
        .await
        .unwrap();
        close_out_with(db, CloseOut::Resolved { region: "r1" })
            .await
            .unwrap();
    }

    /// The saved AutoResolve `f1`, triggered by `alert_id`.
    fn flow_on(alert_id: &str) -> NewAutoResolve {
        NewAutoResolve {
            id: "f1".into(),
            org: "acme".into(),
            region: "r1".into(),
            name: "Block attackers".into(),
            goal: "block the attackers".into(),
            connection_ids: "[]".into(),
            connection_names: "{}".into(),
            trigger_kind: TriggerKind::Alert,
            trigger_alert_id: Some(alert_id.into()),
            trigger_enabled: true,
            trigger_approved_by: None,
            trigger_approved_at_us: None,
            created_by: "rita@example.com".into(),
            from_run_id: None,
            now_us: 1,
        }
    }

    fn run_of(id: &str, key: &str) -> NewRun {
        NewRun {
            id: id.into(),
            org: "acme".into(),
            region: "r1".into(),
            autoresolve_id: Some("f1".into()),
            goal: "block the attackers".into(),
            connection_ids: "[]".into(),
            connection_names: "{}".into(),
            trigger_kind: TriggerKind::Alert,
            trigger_context: None,
            requester: "system".into(),
            turn_identity: "agent@acme".into(),
            session_id: format!("s-{id}"),
            approval_channel: "slack".into(),
            turn_deadline_us: None,
            idempotency_key: key.into(),
            incident_id: Some("c1".into()),
            now_us: NOW,
        }
    }

    #[tokio::test]
    async fn record_moves_an_entity_only_on_newer_evidence() {
        use EntityState::*;
        // (value, prior state, done_at and alert, its case resolved at, firing alert, case and
        // evidence, wrote, expected state, case, alert, seen, evidence, done_at; no state = no row)
        #[rustfmt::skip]
        let cases = [
            ("new", None, None, ("a2", "c2", 200), true, Some(Pending), "c2", "a2", NOW, 200, None),
            ("new-stale", None, None, ("a0", "c2", 200), false, None, "", "", 0, 0, None),
            ("pending", Some((Pending, None, "a1")), None, ("a2", "c2", 200), true, Some(Pending), "c2", "a2", 10, 200, None),
            ("pending-same", Some((Pending, None, "a1")), None, ("a2", "c2", 100), true, Some(Pending), "c2", "a2", 10, 100, None),
            ("pending-older", Some((Pending, None, "a1")), None, ("a2", "c2", 50), true, Some(Pending), "c2", "a2", 10, 100, None),
            ("pending-older-same", Some((Pending, None, "a2")), None, ("a2", "c2", 50), false, Some(Pending), "c1", "a2", 10, 100, None),
            ("pending-stale", Some((Pending, None, "a1")), None, ("a0", "c2", 200), false, Some(Pending), "c1", "a1", 10, 100, None),
            ("given", Some((Given, None, "a1")), None, ("a2", "c2", 200), true, Some(Given), "c2", "a2", 10, 200, None),
            ("done-older", Some((Done, Some(300), "a1")), None, ("a2", "c1", 200), false, Some(Done), "c1", "a1", 10, 100, Some(300)),
            ("done-newer", Some((Done, Some(150), "a1")), None, ("a2", "c2", 200), true, Some(Pending), "c2", "a2", NOW, 200, Some(150)),
            ("done-other-case", Some((Done, Some(300), "a2")), None, ("a2", "c2", 50), false, Some(Done), "c1", "a2", 10, 100, Some(300)),
            ("parked", Some((Parked, None, "a1")), None, ("a2", "c1", 200), false, Some(Parked), "c1", "a1", 10, 100, None),
            ("parked-other-case", Some((Parked, None, "a2")), None, ("a2", "c2", 50), false, Some(Parked), "c1", "a2", 10, 100, None),
            ("resolved-older", Some((Pending, None, "a1")), Some(300), ("a2", "resolved-older", 200), false, Some(Done), "resolved-older", "a1", 10, 100, Some(300)),
            ("resolved-newer", Some((Pending, None, "a1")), Some(150), ("a2", "c2", 200), true, Some(Pending), "c2", "a2", NOW, 200, Some(150)),
        ];
        for (backend, db, schema) in backends().await {
            let b = db.get_database_backend();
            let incidents_table = Schema::new(b).create_table_from_entity(incidents::Entity);
            db.execute(b.build(&incidents_table)).await.unwrap();
            autoresolve::insert_with(&db, flow_on("a2")).await.unwrap();
            for (
                value,
                prior,
                resolved_at,
                (firing_alert, firing_case, evidence_in),
                wrote,
                state,
                case_id,
                alert,
                seen_at,
                evidence,
                done_at,
            ) in cases
            {
                if let Some((prior, done_at, prior_alert)) = prior {
                    put(&db, value, prior_alert, prior, done_at).await;
                }
                if let Some(at) = resolved_at {
                    resolve(&db, value, at).await;
                }
                let firing = SeenEntity {
                    alert_id: firing_alert.into(),
                    ..seen(value, firing_case, evidence_in)
                };
                let written = record_with(&db, &firing, NOW).await.unwrap();
                let row = Entity::find()
                    .filter(Column::EntityValue.eq(value))
                    .one(&db)
                    .await
                    .unwrap();
                let got = row.map(|r| {
                    let ids = (r.state, r.case_id, r.alert_id);
                    (ids, r.seen_at_us, r.evidence_at_us, r.done_at_us)
                });
                let want = state.map(|s| {
                    let ids = (
                        s.as_str().to_string(),
                        case_id.to_string(),
                        alert.to_string(),
                    );
                    (ids, seen_at, evidence, done_at)
                });
                assert_eq!((written, got), (wrote, want), "{backend}: {value}");
            }
            let untaken = CloseOut::Untaken {
                org: "acme",
                region: "r1",
                autoresolve_id: "f1",
                all: false,
            };
            // Only pending-stale is pending under an alert other than the trigger a2.
            let dropped = close_out_with(&db, untaken).await.unwrap();
            assert_eq!(dropped, 1, "{backend}: untaken");
            drop_schema(schema).await;
        }
    }

    #[tokio::test]
    async fn two_claims_of_the_same_rows_give_them_once() {
        for (backend, db, schema) in backends().await {
            autoresolve::insert_with(&db, flow_on("a1")).await.unwrap();
            // (value, alert, claimed): a row whose alert no longer triggers f1 is never given
            let rows = [
                ("10.0.0.1", "a1", true),
                ("10.0.0.2", "a1", true),
                ("10.0.0.3", "a1", true),
                ("stale", "a0", false),
            ];
            for (value, alert, _) in rows {
                put(&db, value, alert, EntityState::Pending, None).await;
            }
            let scope = ClaimScope {
                org: "acme",
                autoresolve_id: "f1",
                case_id: "c1",
            };
            let claim = |id: &'static str| {
                claim_run_with(&db, scope, 50, NOW, move |rows: &[Model], left| {
                    assert_eq!((rows.len(), left), (3, 0), "{backend}");
                    Ok::<_, Error>(run_of(id, id))
                })
            };
            let (a, b) = tokio::join!(claim("run-a"), claim("run-b"));
            let won: Vec<String> = [a.unwrap(), b.unwrap()]
                .into_iter()
                .flatten()
                .map(|(run, rows)| {
                    assert_eq!(rows.len(), 3, "{backend}");
                    run.id
                })
                .collect();
            assert_eq!(won.len(), 1, "{backend}: one claim wins");
            for (value, _, claimed) in rows {
                let row = get(&db, value).await;
                let given = row.state == "given" && row.run_id == Some(won[0].clone());
                assert_eq!(given, claimed, "{backend}: {row:?}");
            }
            let runs = runs::Entity::find().count(&db).await.unwrap();
            assert_eq!(runs, 1, "{backend}");
            drop_schema(schema).await;
        }
    }

    #[tokio::test]
    async fn settle_maps_each_end_state() {
        use EntityState::*;
        // (end, planned, run's case, prior attempts, expected state, attempts, done_at)
        let cases = [
            (RunState::Worked, true, "c1", 0, Done, 0, Some(NOW)),
            (RunState::NoChange, true, "c1", 0, Done, 0, Some(NOW)),
            (RunState::Worse, true, "c1", 0, Done, 0, Some(NOW)),
            (RunState::OutcomeUnknown, true, "c1", 0, Done, 0, Some(NOW)),
            (RunState::StepFailed, true, "c1", 0, Done, 0, Some(NOW)),
            (RunState::Failed, true, "c1", 0, Done, 0, Some(NOW)),
            (RunState::Declined, true, "c1", 0, Parked, 0, None),
            (RunState::Lapsed, true, "c1", 0, Parked, 0, None),
            (RunState::Failed, false, "c1", 0, Pending, 1, None),
            (RunState::Failed, false, "c1", 1, Parked, 2, None),
            (RunState::Proceeding, true, "c1", 0, Given, 0, None),
            (RunState::Worked, true, "c0", 0, Pending, 0, None),
        ];
        for (backend, db, schema) in backends().await {
            for (i, (end, planned, run_case, prior, state, attempts, done_at)) in
                cases.into_iter().enumerate()
            {
                let value = format!("e{i}");
                put(&db, &value, "a1", Given, None).await;
                let mut row: ActiveModel = get(&db, &value).await.into();
                row.attempts = Set(prior);
                row.update(&db).await.unwrap();
                let run_id = format!("run-{value}");
                settle_with(&db, "acme", &run_id, run_case, end, planned, NOW)
                    .await
                    .unwrap();
                let row = get(&db, &value).await;
                assert_eq!(
                    (row.state.as_str(), row.attempts, row.done_at_us),
                    (state.as_str(), attempts, done_at),
                    "{backend}: {end:?} planned {planned} after {prior}"
                );
            }
            drop_schema(schema).await;
        }
    }
}
