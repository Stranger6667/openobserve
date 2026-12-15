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

//! Creates `autoresolve_case_entities`: one row per saved AutoResolve and entity a SIEM firing
//! brought, so each entity reaches one run of that AutoResolve.

use sea_orm_migration::prelude::*;

const ENTITY_IDX: &str = "autoresolve_case_entities_entity_idx";
const QUEUE_IDX: &str = "autoresolve_case_entities_queue_idx";
const RUN_IDX: &str = "autoresolve_case_entities_run_idx";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.create_table(create_statement()).await?;
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name(ENTITY_IDX)
                    .table(AutoresolveCaseEntities::Table)
                    .col(AutoresolveCaseEntities::Org)
                    .col(AutoresolveCaseEntities::AutoresolveId)
                    .col(AutoresolveCaseEntities::EntityKind)
                    .col(AutoresolveCaseEntities::EntityValue)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name(QUEUE_IDX)
                    .table(AutoresolveCaseEntities::Table)
                    .col(AutoresolveCaseEntities::Region)
                    .col(AutoresolveCaseEntities::State)
                    .col(AutoresolveCaseEntities::SeenAtUs)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name(RUN_IDX)
                    .table(AutoresolveCaseEntities::Table)
                    .col(AutoresolveCaseEntities::Org)
                    .col(AutoresolveCaseEntities::RunId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(AutoresolveCaseEntities::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum AutoresolveCaseEntities {
    Table,
    Id,
    Org,
    Region,
    AutoresolveId,
    AlertId,
    EntityKind,
    EntityValue,
    CaseId,
    State,
    SeenAtUs,
    EvidenceAtUs,
    RunId,
    GivenAtUs,
    DoneAtUs,
    Attempts,
}

fn create_statement() -> TableCreateStatement {
    let text = |col: AutoresolveCaseEntities, len: u32| {
        ColumnDef::new(col).string_len(len).not_null().to_owned()
    };
    let micros = |col: AutoresolveCaseEntities| ColumnDef::new(col).big_integer().to_owned();
    Table::create()
        .table(AutoresolveCaseEntities::Table)
        .if_not_exists()
        .col(
            ColumnDef::new(AutoresolveCaseEntities::Id)
                .string_len(27)
                .not_null()
                .primary_key(),
        )
        .col(text(AutoresolveCaseEntities::Org, 256))
        .col(text(AutoresolveCaseEntities::Region, 256))
        .col(text(AutoresolveCaseEntities::AutoresolveId, 256))
        .col(text(AutoresolveCaseEntities::AlertId, 256))
        .col(text(AutoresolveCaseEntities::EntityKind, 16))
        .col(text(AutoresolveCaseEntities::EntityValue, 512))
        .col(text(AutoresolveCaseEntities::CaseId, 256))
        .col(text(AutoresolveCaseEntities::State, 16))
        .col(micros(AutoresolveCaseEntities::SeenAtUs).not_null())
        .col(micros(AutoresolveCaseEntities::EvidenceAtUs).not_null())
        .col(
            ColumnDef::new(AutoresolveCaseEntities::RunId)
                .string_len(27)
                .null(),
        )
        .col(micros(AutoresolveCaseEntities::GivenAtUs).null())
        .col(micros(AutoresolveCaseEntities::DoneAtUs).null())
        .col(
            ColumnDef::new(AutoresolveCaseEntities::Attempts)
                .integer()
                .not_null()
                .default(0),
        )
        .to_owned()
}
