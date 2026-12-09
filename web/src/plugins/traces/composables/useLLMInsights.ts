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

import { ref } from "vue";
import { gt } from "@/types/i18n";
import { b64EncodeUnicode, generateTraceContext } from "@/utils/zincutils";
import type { GenAiAgentListItem } from "@/services/gen-ai-agent-mapping.service";
import { buildAgentTraceFilter } from "../llmAgentFilter";
import {
  agentOnlyTracesSql,
  compactSql,
  LLM_SPAN_FILTER,
  llmCallUsageSum,
  llmTraceErrorFilter,
  usageSpanFilter,
} from "../config/llmInsightsPanels";
import { traceUsageSum } from "../llmAttribution";
import useHttpStreaming from "@/composables/useStreamingSearch";
import { streamQueryError } from "./useLLMStreamQuery";
import { quoteStream } from "@/composables/firstEvent/confirmQuery";
import { useStore } from "vuex";

export interface LLMKPI {
  requestCount: number;
  traceCount: number;
  errorCount: number;
  totalTokens: number;
  totalCost: number;
  p95DurationMicros: number;
}

export interface LLMSparklineSeries {
  cost: number[];
  tokens: number[];
  traces: number[];
  p95Micros: number[];
  errorRate: number[];
}

/** `<spans> AND <agent> AND <page filters>`, or "" for the whole stream. */
function scopeClause(
  agent: GenAiAgentListItem | null | undefined,
  streamName: string,
  extraFilter: string,
  spanFilter = "",
): string {
  return [spanFilter, buildAgentTraceFilter(agent, streamName), extraFilter]
    .filter(Boolean)
    .join(" AND ");
}

/** `WHERE` over `scopeClause`, or "" for the whole stream. */
function scopeWhere(
  agent: GenAiAgentListItem | null | undefined,
  streamName: string,
  extraFilter: string,
  spanFilter = "",
): string {
  const clause = scopeClause(agent, streamName, extraFilter, spanFilter);
  return clause ? `WHERE ${clause}` : "";
}

const EMPTY_KPI: LLMKPI = {
  requestCount: 0,
  traceCount: 0,
  errorCount: 0,
  totalTokens: 0,
  totalCost: 0,
  p95DurationMicros: 0,
};

export function useLLMInsights() {
  const store = useStore();
  const { fetchQueryDataWithHttpStream, cancelStreamQueryBasedOnRequestId } = useHttpStreaming();

  const kpi = ref<LLMKPI>({ ...EMPTY_KPI });
  const sparklines = ref<LLMSparklineSeries>({
    cost: [],
    tokens: [],
    traces: [],
    p95Micros: [],
    errorRate: [],
  });
  const loading = ref(false);
  // Separate flag for the P95 card — it rides its own whole-window query, so
  // the rest of the strip (histogram-backed) never blocks on it.
  const p95Loading = ref(false);
  // The P95 query failed: the card shows "—" instead of a fake 0.
  const p95Unavailable = ref(false);
  const error = ref<string | null>(null);
  const hasLoadedOnce = ref(false);
  const availableStreams = ref<string[]>([]);
  const streamsLoaded = ref(false);

  let activeTraceIds: string[] = [];
  // Settles a query's promise when it is cancelled; the transport drops its callbacks then.
  const settleCancelled = new Map<string, () => void>();
  // Bumped per fetchAll so a slower earlier load can't overwrite a newer selection's tiles.
  let fetchSeq = 0;

  /** Stops this instance's in-flight queries on the server and settles their promises. */
  function abortActive() {
    activeTraceIds.forEach((id) => {
      cancelStreamQueryBasedOnRequestId({
        trace_id: id,
        org_id: store.state.selectedOrganization.identifier,
      });
    });
    activeTraceIds = [];
    settleCancelled.forEach((settle) => settle());
    settleCancelled.clear();
  }

  /** Cancels this instance's in-flight queries (org switch, unmount), so no stale result lands. */
  function cancelAll() {
    // Results of the cancelled queries must not land or be cached.
    fetchSeq++;
    abortActive();
    loading.value = false;
    p95Loading.value = false;
  }

  /**
   * Internal — fire one SQL query against the streaming search endpoint.
   *
   * Differs from `useLLMStreamQuery.executeQuery` in that this one drives
   * an `onData` callback as hits arrive (so we can update KPI / sparkline
   * series in-place) instead of accumulating + returning at completion.
   *
   * Resolves on `complete`. Rejects with an `Error` enriched with
   * `.status`, `.code`, `.raw` on the streaming endpoint's error event.
   */
  function executeQuery(
    sql: string,
    streamName: string,
    startTime: number,
    endTime: number,
    onData: (hits: any[], replace: boolean) => void,
    size: number = 100,
  ): Promise<void> {
    return new Promise((resolve, reject) => {
      const traceId = generateTraceContext().traceId;
      let streamingAggs = false;
      activeTraceIds.push(traceId);
      settleCancelled.set(traceId, resolve);

      const useBase64 = store.state.zoConfig?.sql_base64_enabled;
      fetchQueryDataWithHttpStream(
        {
          queryReq: {
            query: {
              sql: useBase64 ? b64EncodeUnicode(sql) : sql,
              start_time: startTime,
              end_time: endTime,
              from: 0,
              size,
            },
            ...(useBase64 ? { encoding: "base64" } : {}),
          },
          type: "search",
          pageType: "traces",
          searchType: "ui",
          traceId,
          org_id: store.state.selectedOrganization.identifier,
        },
        {
          data: (_payload: any, response: any) => {
            const content = response.content;
            streamingAggs ||= !!(content?.streaming_aggs ?? content?.results?.streaming_aggs);
            const hits: any[] = content?.results?.hits || [];
            if (hits.length > 0) onData(hits, streamingAggs);
          },
          error: (_payload: any, response: any) => {
            settleCancelled.delete(traceId);
            activeTraceIds = activeTraceIds.filter((t) => t !== traceId);
            reject(streamQueryError(response));
          },
          complete: () => {
            settleCancelled.delete(traceId);
            activeTraceIds = activeTraceIds.filter((t) => t !== traceId);
            resolve();
          },
          reset: () => {},
        },
      );
    });
  }

  // Own query because percentiles don't add across buckets. LLM calls only;
  // child/tool spans would drag the tail down.
  async function fetchLatency(
    streamName: string,
    startTime: number,
    endTime: number,
    agent?: GenAiAgentListItem | null,
    extraFilter = "",
  ): Promise<number> {
    const sql = compactSql(`
      SELECT
        COALESCE(approx_percentile_cont(duration, 0.95), 0) as p95_duration
      FROM ${quoteStream(streamName)}
      ${scopeWhere(agent, streamName, extraFilter, LLM_SPAN_FILTER)}
    `);

    let p95 = 0;
    await executeQuery(sql, streamName, startTime, endTime, (hits) => {
      p95 = Number(hits[0].p95_duration) || 0;
    });
    return p95;
  }

  /**
   * Totals use whole-window queries since distinct counts aren't additive across buckets.
   * A trace counts when it has an LLM span; usage is summed per trace over the spans carrying it.
   */
  async function fetchSummary(
    streamName: string,
    startTime: number,
    endTime: number,
    agent?: GenAiAgentListItem | null,
    extraFilter = "",
  ): Promise<{ totals: Omit<LLMKPI, "p95DurationMicros">; series: LLMSparklineSeries }> {
    // One size must cover every bucket — there's no pagination here. 10_000
    // is a wide margin (even a 1-year window at a coarse interval stays under).
    const size = 10_000;

    const stream = quoteStream(streamName);
    const scope = scopeClause(agent, streamName, extraFilter);
    const andScope = scope ? ` AND (${scope})` : "";
    const where = (spans: string) => scopeWhere(agent, streamName, extraFilter, spans);
    const [tokens, cost] = ["gen_ai_usage_total_tokens", "gen_ai_usage_cost"];
    const usageSpans = usageSpanFilter([tokens, cost]);
    // One scan and no subquery, so it stays on the streaming-aggregation path; perTraceSql adds the rest.
    const mainSql = compactSql(`
      SELECT
        histogram(_timestamp) as ts,
        COUNT(*) FILTER (WHERE ${LLM_SPAN_FILTER}) as request_count,
        approx_distinct(trace_id) FILTER (WHERE ${LLM_SPAN_FILTER}) as trace_count,
        ${llmCallUsageSum(tokens)} as llm_tokens,
        ${llmCallUsageSum(cost)} as llm_cost,
        COALESCE(approx_percentile_cont(duration, 0.95) FILTER (WHERE ${LLM_SPAN_FILTER}), 0) as p95_duration
      FROM ${stream}
      ${where(`(${LLM_SPAN_FILTER} OR ${usageSpans})`)}
      GROUP BY ts
      ORDER BY ts
    `);
    // What a bucket cannot tell from its own spans: errored LLM traces, and usage that only agent spans carry.
    const perTraceSql = compactSql(`
      SELECT ts, SUM(errors) as error_count, SUM(tokens) as agent_tokens, SUM(cost) as agent_cost
      FROM (
        SELECT histogram(_timestamp) as ts, approx_distinct(trace_id) as errors, 0 as tokens, 0 as cost
        FROM ${stream}
        WHERE ${llmTraceErrorFilter(stream, andScope)}
        GROUP BY ts
        UNION ALL
        SELECT histogram(first_ts) as ts, 0 as errors, tokens, cost
        FROM (${agentOnlyTracesSql(
          [
            [tokens, "tokens"],
            [cost, "cost"],
          ],
          [tokens, cost],
          stream,
          andScope,
        )})
      )
      GROUP BY ts
      ORDER BY ts
    `);
    const countsSql = compactSql(`
      SELECT SUM(traces) as trace_count, SUM(errors) as error_count
      FROM (
        SELECT approx_distinct(trace_id) as traces, 0 as errors
        FROM ${stream}
        ${where(LLM_SPAN_FILTER)}
        UNION ALL
        SELECT 0 as traces, approx_distinct(trace_id) as errors
        FROM ${stream}
        WHERE ${llmTraceErrorFilter(stream, andScope)}
      )
    `);
    // A span without usage adds nothing to its trace's sums, so the grouping never reads it.
    const usageSql = compactSql(`
      SELECT
        SUM(tokens) as total_tokens,
        SUM(cost) as total_cost
      FROM (
        SELECT trace_id,
          ${traceUsageSum(tokens)} as tokens,
          ${traceUsageSum(cost)} as cost
        FROM ${stream}
        ${where(usageSpans)}
        GROUP BY trace_id
      )
    `);

    const buckets: Record<string, unknown>[] = [];
    const perTrace = new Map<unknown, Record<string, unknown>>();
    const totals = {
      requestCount: 0,
      traceCount: 0,
      errorCount: 0,
      totalTokens: 0,
      totalCost: 0,
    };

    const histogram = executeQuery(
      mainSql,
      streamName,
      startTime,
      endTime,
      (hits, replace) => {
        // Under streaming_aggs every batch is the whole series so far, so it replaces.
        if (replace) buckets.length = 0;
        buckets.push(...hits);
      },
      size,
    );
    const counts = executeQuery(countsSql, streamName, startTime, endTime, (hits) => {
      totals.traceCount = Number(hits[0].trace_count) || 0;
      totals.errorCount = Number(hits[0].error_count) || 0;
    });
    const usage = executeQuery(usageSql, streamName, startTime, endTime, (hits) => {
      totals.totalTokens = Number(hits[0].total_tokens) || 0;
      totals.totalCost = Number(hits[0].total_cost) || 0;
    });
    const perTraceParts = executeQuery(
      perTraceSql,
      streamName,
      startTime,
      endTime,
      (hits) => {
        for (const row of hits) perTrace.set(row.ts, row);
      },
      size,
    );
    await Promise.all([histogram, counts, usage, perTraceParts]);

    const series: LLMSparklineSeries = {
      cost: [],
      tokens: [],
      traces: [],
      p95Micros: [],
      errorRate: [],
    };
    for (const row of buckets) {
      const parts = perTrace.get(row.ts);
      const traceCount = Number(row.trace_count) || 0;
      const errorCount = Number(parts?.error_count) || 0;

      series.tokens.push((Number(row.llm_tokens) || 0) + (Number(parts?.agent_tokens) || 0));
      series.cost.push((Number(row.llm_cost) || 0) + (Number(parts?.agent_cost) || 0));
      series.traces.push(traceCount);
      series.p95Micros.push(Number(row.p95_duration) || 0);
      // Capped: an errored span can fall in a later bucket than its trace's LLM spans.
      series.errorRate.push(traceCount > 0 ? Math.min(100, (errorCount / traceCount) * 100) : 0);

      totals.requestCount += Number(row.request_count) || 0;
    }

    return { totals, series };
  }

  async function fetchAll(
    streamName: string,
    startTime: number,
    endTime: number,
    agent?: GenAiAgentListItem | null,
    extraFilter = "",
  ): Promise<{ kpi: LLMKPI; sparklines: LLMSparklineSeries } | null> {
    if (!streamName || !startTime || !endTime) return null;
    const seq = ++fetchSeq;
    const isLatest = () => seq === fetchSeq;
    // The load this one supersedes resolves null; its queries stop scanning on the server.
    abortActive();
    loading.value = true;
    p95Loading.value = true;
    p95Unavailable.value = false;
    error.value = null;

    // The returned snapshot (KPI cache) is built from these, never from the shared refs.
    const own: {
      summary?: { totals: Omit<LLMKPI, "p95DurationMicros">; series: LLMSparklineSeries };
      p95: number;
      p95Failed?: boolean;
    } = { p95: 0 };

    // Resolves independently of P95 so the strip never waits on the slower query.
    const summaryPromise = fetchSummary(streamName, startTime, endTime, agent, extraFilter)
      .then((summary) => {
        own.summary = summary;
        if (!isLatest()) return;
        const { totals, series } = summary;
        sparklines.value = series;
        // Preserve whatever the (independent) P95 query has set so far — it's
        // patched into `p95DurationMicros` separately when it resolves.
        kpi.value = {
          ...EMPTY_KPI,
          ...totals,
          p95DurationMicros: kpi.value.p95DurationMicros,
        };
        hasLoadedOnce.value = true;
      })
      .catch((e: any) => {
        if (!isLatest()) return;
        error.value = e?.message || gt("traces.failedToFetchLlmInsights");
        console.error("LLM Insights summary fetch error:", e);
      })
      .finally(() => {
        if (isLatest()) loading.value = false;
      });

    // Separate whole-window P95 with its own loader — never blocks the strip.
    // On failure the card shows "—" instead of failing the whole page.
    const p95Promise = fetchLatency(streamName, startTime, endTime, agent, extraFilter)
      .then((p95DurationMicros) => {
        own.p95 = p95DurationMicros;
      })
      .catch((e: any) => {
        console.error("LLM Insights P95 fetch error:", e);
        own.p95 = 0;
        own.p95Failed = true;
      })
      .finally(() => {
        if (!isLatest()) return;
        kpi.value = { ...kpi.value, p95DurationMicros: own.p95 };
        p95Unavailable.value = !!own.p95Failed;
        p95Loading.value = false;
      });

    await Promise.all([summaryPromise, p95Promise]);
    // Superseded or failed: nothing for the caller to cache.
    if (!isLatest() || !own.summary) return null;
    return {
      kpi: { ...EMPTY_KPI, ...own.summary.totals, p95DurationMicros: own.p95 },
      sparklines: own.summary.series,
    };
  }

  /** Shows a cached selection's numbers, superseding and cancelling any in-flight `fetchAll`. */
  function restore(snapshot: { kpi: LLMKPI; sparklines: LLMSparklineSeries }) {
    fetchSeq++;
    abortActive();
    kpi.value = snapshot.kpi;
    sparklines.value = snapshot.sparklines;
    error.value = null;
    loading.value = false;
    p95Loading.value = false;
    p95Unavailable.value = false;
    hasLoadedOnce.value = true;
  }

  return {
    kpi,
    sparklines,
    loading,
    p95Loading,
    p95Unavailable,
    error,
    hasLoadedOnce,
    availableStreams,
    streamsLoaded,
    fetchAll,
    restore,
    cancelAll,
  };
}
