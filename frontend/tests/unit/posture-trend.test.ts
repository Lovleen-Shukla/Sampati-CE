// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { PostureHistory } from "../../src/lib/openapi.types.ts";
import {
  areaPath,
  axisDates,
  dayNumber,
  linePath,
  nearestIndex,
  plotPoints,
  presetRange,
  rangeError,
  scoreChange,
  shortDate,
  trendSeries,
} from "../../src/lib/posture-trend.ts";

function point(date: string, framework: string, total: number, pass: number, score: number) {
  return {
    date,
    framework,
    framework_version: "1",
    control_count: total,
    pass_count: pass,
    fail_count: 0,
    partial_count: 0,
    unknown_count: total - pass,
    posture_score: score,
  };
}

// Framework names are made up: nothing here may depend on a real one.
const history: PostureHistory = {
  from: "2026-03-01",
  to: "2026-03-10",
  frameworks: ["Alpha", "Beta"],
  points: [
    point("2026-03-10", "Alpha", 4, 3, 75),
    point("2026-03-01", "Alpha", 4, 1, 25),
    point("2026-03-01", "Beta", 6, 0, 0),
    point("2026-03-10", "Beta", 6, 3, 50),
  ],
  overall: [
    { date: "2026-03-01", control_count: 10, pass_count: 1, posture_score: 10 },
    { date: "2026-03-10", control_count: 10, pass_count: 6, posture_score: 60 },
  ],
};

describe("date ranges", () => {
  it("builds inclusive preset ranges ending today", () => {
    assert.deepEqual(presetRange("7d", "2026-03-10"), { from: "2026-03-04", to: "2026-03-10" });
    assert.deepEqual(presetRange("30d", "2026-03-10"), { from: "2026-02-09", to: "2026-03-10" });
    assert.deepEqual(presetRange("90d", "2026-01-15"), { from: "2025-10-18", to: "2026-01-15" });
  });

  it("rejects malformed and impossible dates", () => {
    assert.ok(Number.isNaN(dayNumber("10-03-2026")));
    assert.ok(Number.isNaN(dayNumber("2026-02-30")));
    assert.equal(dayNumber("2026-03-02") - dayNumber("2026-02-27"), 3);
  });

  it("explains unusable custom ranges", () => {
    assert.equal(rangeError({ from: "2026-03-01", to: "2026-03-10" }), null);
    assert.equal(rangeError({ from: "2026-03-10", to: "2026-03-10" }), null);
    assert.equal(rangeError({ from: "", to: "2026-03-10" }), "invalid");
    assert.equal(rangeError({ from: "2026-03-11", to: "2026-03-10" }), "order");
    assert.equal(rangeError({ from: "2025-03-10", to: "2026-03-10" }), null);
    assert.equal(rangeError({ from: "2025-03-09", to: "2026-03-10" }), "tooLong");
  });
});

describe("trendSeries", () => {
  it("uses the combined series when no framework is chosen", () => {
    assert.deepEqual(trendSeries(history, ""), [
      { date: "2026-03-01", score: 10, pass: 1, total: 10 },
      { date: "2026-03-10", score: 60, pass: 6, total: 10 },
    ]);
  });

  it("returns one framework's points oldest first", () => {
    assert.deepEqual(
      trendSeries(history, "Alpha").map((p) => [p.date, p.score]),
      [
        ["2026-03-01", 25],
        ["2026-03-10", 75],
      ]
    );
  });

  it("is empty for no data or an unknown framework", () => {
    assert.deepEqual(trendSeries(null, ""), []);
    assert.deepEqual(trendSeries(history, "Gamma"), []);
  });
});

describe("scoreChange", () => {
  it("is the difference between the last and first point", () => {
    assert.equal(scoreChange(trendSeries(history, "")), 50);
    assert.equal(
      scoreChange([
        { date: "2026-03-01", score: 60.4, pass: 0, total: 0 },
        { date: "2026-03-02", score: 48.1, pass: 0, total: 0 },
      ]),
      -12.3
    );
  });

  it("is null when there is nothing to compare", () => {
    assert.equal(scoreChange([]), null);
    assert.equal(scoreChange([{ date: "2026-03-01", score: 10, pass: 1, total: 10 }]), null);
  });
});

describe("chart geometry", () => {
  const area = { left: 40, right: 240, top: 10, bottom: 110 };
  const range = { from: "2026-03-01", to: "2026-03-11" };

  it("places points by date across the whole range and by score on 0-100", () => {
    const plotted = plotPoints(
      [
        { date: "2026-03-01", score: 0, pass: 0, total: 10 },
        { date: "2026-03-06", score: 50, pass: 5, total: 10 },
        { date: "2026-03-11", score: 100, pass: 10, total: 10 },
      ],
      range,
      area
    );
    assert.deepEqual(
      plotted.map((p) => [p.x, p.y]),
      [
        [40, 110],
        [140, 60],
        [240, 10],
      ]
    );
  });

  it("leaves room for days without a snapshot instead of squeezing them out", () => {
    const plotted = plotPoints(
      [
        { date: "2026-03-01", score: 20, pass: 2, total: 10 },
        { date: "2026-03-03", score: 20, pass: 2, total: 10 },
      ],
      range,
      area
    );
    assert.equal(plotted[1].x, 80);
  });

  it("centres a single-day range and clamps out-of-range values", () => {
    const [only] = plotPoints(
      [{ date: "2026-03-05", score: 140, pass: 1, total: 1 }],
      { from: "2026-03-05", to: "2026-03-05" },
      area
    );
    assert.deepEqual([only.x, only.y], [140, 10]);
  });

  it("builds line and area paths", () => {
    const pts = [
      { x: 40, y: 110 },
      { x: 140, y: 60 },
    ];
    assert.equal(linePath(pts), "M40 110 L140 60");
    assert.equal(areaPath(pts, 110), "M40 110 L140 60 L140 110 L40 110 Z");
    assert.equal(linePath([]), "");
    assert.equal(areaPath([{ x: 1, y: 1 }], 110), "");
  });

  it("finds the point nearest to the pointer", () => {
    const pts = [{ x: 40 }, { x: 140 }, { x: 240 }];
    assert.equal(nearestIndex(pts, 0), 0);
    assert.equal(nearestIndex(pts, 100), 1);
    assert.equal(nearestIndex(pts, 500), 2);
    assert.equal(nearestIndex([], 10), -1);
  });
});

describe("axis labels", () => {
  it("keeps labels a whole number of days apart and always labels the last day", () => {
    assert.deepEqual(axisDates({ from: "2026-03-01", to: "2026-03-07" }, 5), [
      "2026-03-01",
      "2026-03-03",
      "2026-03-05",
      "2026-03-07",
    ]);
    assert.deepEqual(axisDates({ from: "2026-03-01", to: "2026-03-30" }, 5), [
      "2026-03-06",
      "2026-03-14",
      "2026-03-22",
      "2026-03-30",
    ]);
  });

  it("spreads ticks across the range", () => {
    assert.deepEqual(axisDates({ from: "2026-03-01", to: "2026-03-31" }, 4), [
      "2026-03-01",
      "2026-03-11",
      "2026-03-21",
      "2026-03-31",
    ]);
    assert.deepEqual(axisDates({ from: "2026-03-01", to: "2026-03-02" }, 5), ["2026-03-01", "2026-03-02"]);
    assert.deepEqual(axisDates({ from: "2026-03-01", to: "2026-03-01" }, 5), ["2026-03-01"]);
    assert.deepEqual(axisDates({ from: "2026-03-05", to: "2026-03-01" }, 5), []);
  });

  it("formats dates without depending on the local time zone", () => {
    assert.equal(shortDate("2026-03-09"), "9 Mar");
    assert.equal(shortDate("2026-12-31", true), "31 Dec 2026");
    assert.equal(shortDate("nope"), "nope");
  });
});
