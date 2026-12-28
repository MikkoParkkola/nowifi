// Tests for aggregateRankings: pure aggregation used by the cron handler.
// Run: node --test worker/telemetry/
import test from "node:test";
import assert from "node:assert/strict";
import { aggregateRankings } from "./worker.js";

test("orders techniques by wins desc, ties by attempts desc", () => {
  const r = aggregateRankings([
    { technique: "b", wins: 30, attempts: 100 },
    { technique: "a", wins: 50, attempts: 100 },
    { technique: "c", wins: 20, attempts: 50 },
    { technique: "d", wins: 20, attempts: 80 },
  ]);
  // d and c tie on wins; the higher-attempt one ranks first.
  assert.deepEqual(r.order, ["a", "b", "d", "c"]);
});

test("filters techniques with fewer than 20 attempts", () => {
  const r = aggregateRankings([
    { technique: "hot", wins: 90, attempts: 100 },
    { technique: "noise", wins: 19, attempts: 19 },
  ]);
  assert.deepEqual(r.order, ["hot"]);
  assert.deepEqual(Object.keys(r.win_rates), ["hot"]);
});

test("computes win rates rounded to 3 decimals", () => {
  const r = aggregateRankings([{ technique: "a", wins: 333, attempts: 1000 }]);
  assert.equal(r.win_rates.a, 0.333);
});

test("emits the served schema", () => {
  const r = aggregateRankings([]);
  assert.deepEqual(Object.keys(r).sort(), ["order", "updated", "version", "win_rates"]);
  assert.equal(typeof r.version, "number");
  assert.ok(!Number.isNaN(Date.parse(r.updated)));
  assert.deepEqual(r.order, []);
  assert.deepEqual(r.win_rates, {});
});

test("ignores malformed rows", () => {
  const r = aggregateRankings([null, { technique: "", wins: 5, attempts: 50 }, { technique: "ok", wins: 5, attempts: 50 }]);
  assert.deepEqual(r.order, ["ok"]);
});
