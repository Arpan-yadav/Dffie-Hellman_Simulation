import type { ComparisonRow, SimulationResponse } from '../types/simulation';

interface ComparisonTabProps {
  data: SimulationResponse;
}

export function ComparisonTab({ data }: ComparisonTabProps) {
  return (
    <div className="space-y-6">
      {/* Matrix Table */}
      <div className="rounded-xl border border-outline bg-surface-container overflow-hidden">
        <div className="px-5 py-4 border-b border-outline">
          <h3 className="text-sm font-semibold text-on-surface">
            Protocol Security &amp; Behavior Comparison Matrix
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-surface-container-low text-text-secondary uppercase tracking-wider">
              <tr>
                <th className="px-5 py-3 font-semibold">Aspect</th>
                <th className="px-5 py-3 font-semibold">Normal DH</th>
                <th className="px-5 py-3 font-semibold text-amber-intercept">MITM Attack on DH</th>
                <th className="px-5 py-3 font-semibold text-emerald-secure">
                  Authenticated DH (RSA-PSS + SHA-256)
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {data.comparison.map((row: ComparisonRow, idx: number) => (
                <tr key={idx} className="hover:bg-surface-container-high/50">
                  <td className="px-5 py-3.5 font-semibold text-on-surface">{row.Aspect}</td>
                  <td className="px-5 py-3.5 text-text-secondary">{row['Normal DH']}</td>
                  <td className="px-5 py-3.5 text-on-amber-container">{row['MITM Attack on DH']}</td>
                  <td className="px-5 py-3.5 text-on-emerald-container">
                    {row['Authenticated DH (RSA-PSS + SHA-256)']}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3-Column Transcript Viewer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-outline bg-surface-container-low p-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-indigo-accent mb-3">
            Normal DH Transcript
          </div>
          <div className="font-mono text-[11px] leading-relaxed text-text-secondary space-y-1 max-h-80 overflow-y-auto">
            {data.normal.transcript.map((line, i) => (
              <div key={i} className="break-all">
                {line}
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-amber-intercept/40 bg-surface-container-low p-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-amber-intercept mb-3">
            MITM Attack Transcript
          </div>
          <div className="font-mono text-[11px] leading-relaxed text-text-secondary space-y-1 max-h-80 overflow-y-auto">
            {data.mitm.transcript.map((line, i) => (
              <div key={i} className="break-all">
                {line}
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-emerald-secure/40 bg-surface-container-low p-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-emerald-secure mb-3">
            Authenticated DH Transcript
          </div>
          <div className="font-mono text-[11px] leading-relaxed text-text-secondary space-y-1 max-h-80 overflow-y-auto">
            {data.authenticated.transcript.map((line, i) => (
              <div key={i} className="break-all">
                {line}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
