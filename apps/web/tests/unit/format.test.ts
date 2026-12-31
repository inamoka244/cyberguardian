import { describe, expect, it } from "vitest";
import { gradeClass, pluralize, scansInProgress, sortFindings, truncate } from "@/lib/format";
import type { Finding, Scan } from "@/lib/types";

function finding(id: string, severity: Finding["severity"]): Finding {
  return {
    id,
    asset_id: "ast_1",
    asset_label: "Example",
    asset_type: "website",
    scanner: "website",
    scan_id: "scn_1",
    check_id: "web.test",
    title: id,
    description: "",
    severity,
    confidence: "high",
    status: "open",
    evidence: {},
    observed: "",
    detected_at: "2026-01-01T00:00:00Z",
    remediation_available: false,
    remediation: null,
    manual_steps: [],
    remediation_action_id: null,
    references: [],
    status_note: null,
    demo: false,
  };
}

function scan(id: string, status: Scan["status"]): Scan {
  return {
    id,
    type: "website",
    asset_id: "ast_1",
    target: "example.com",
    status,
    created_at: "2026-01-01T00:00:00Z",
    started_at: null,
    finished_at: null,
    score: null,
    grade: null,
    coverage: null,
    status_counts: {},
    severity_counts: {},
    findings_total: 0,
    checks_total: 0,
    scoring_version: null,
    error: null,
    device_id: null,
    extended: false,
    demo: false,
  };
}

describe("format helpers", () => {
  it("orders findings by severity, most severe first", () => {
    const sorted = sortFindings([finding("a", "low"), finding("b", "critical"), finding("c", "medium"), finding("d", "informational")]);
    expect(sorted.map((f) => f.id)).toEqual(["b", "c", "a", "d"]);
  });

  it("keeps the input array untouched", () => {
    const input = [finding("a", "low"), finding("b", "high")];
    sortFindings(input);
    expect(input.map((f) => f.id)).toEqual(["a", "b"]);
  });

  it("maps grades to colours and treats unknown grades as failing", () => {
    expect(gradeClass("A")).toContain("emerald");
    expect(gradeClass("B")).toContain("blue");
    expect(gradeClass("C")).toContain("amber");
    expect(gradeClass("F")).toContain("rose");
    expect(gradeClass(null)).toContain("rose");
  });

  it("pluralises counts", () => {
    expect(pluralize(1, "finding")).toBe("1 finding");
    expect(pluralize(3, "finding")).toBe("3 findings");
    expect(pluralize(2, "scan", "scans")).toBe("2 scans");
  });

  it("counts only in-progress scans", () => {
    expect(scansInProgress([scan("1", "queued"), scan("2", "running"), scan("3", "waiting_for_agent"), scan("4", "completed"), scan("5", "failed")])).toBe(3);
  });

  it("truncates long text with an ellipsis", () => {
    expect(truncate("short")).toBe("short");
    expect(truncate("x".repeat(100), 10)).toBe("xxxxxxxxx…");
  });
});
