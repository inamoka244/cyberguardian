"use client";

import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, type Severity } from "@/lib/format";

export function SeverityChart({ bySeverity }: { bySeverity: Record<string, number> }) {
  const data = SEVERITY_ORDER.map((sev) => ({ name: SEVERITY_LABEL[sev], key: sev, value: bySeverity[sev] ?? 0 })).filter((d) => d.value > 0);
  if (data.length === 0) return <p className="py-8 text-center text-sm text-ink-muted">No open findings.</p>;
  return (
    <div className="h-64 w-full" role="img" aria-label={`Open findings by severity: ${data.map((d) => `${d.value} ${d.name}`).join(", ")}`}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 12, left: -16, bottom: 0 }} accessibilityLayer>
          <XAxis dataKey="name" tick={{ fill: "#9aa8c3", fontSize: 12 }} axisLine={false} tickLine={false} />
          <YAxis allowDecimals={false} tick={{ fill: "#6b7a99", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip cursor={{ fill: "rgba(255,255,255,0.04)" }} contentStyle={{ background: "#182440", border: "1px solid #2a3a60", borderRadius: 10, color: "#e6ecf7", fontSize: 12 }} labelStyle={{ color: "#e6ecf7" }} />
          <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={56}>
            {data.map((d) => (
              <Cell key={d.key} fill={SEVERITY_COLOR[d.key as Severity]} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
