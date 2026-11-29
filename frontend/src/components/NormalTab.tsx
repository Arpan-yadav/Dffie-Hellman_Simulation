import type { NormalDHData } from '../types/simulation';
import { TranscriptBox } from './TranscriptBox';

interface NormalTabProps {
  data: NormalDHData;
  p: string | null;
  g: string;
}

export function NormalTab({ data, p, g }: NormalTabProps) {
  return (
    <div className="space-y-6">
      {/* KPI Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-xl border border-outline bg-surface-container p-5">
          <div className="text-xs font-semibold uppercase tracking-wider text-text-secondary">
            Alice Public Key (A = g^a mod p)
          </div>
          <div className="mt-2 font-mono text-xl font-semibold text-on-surface break-all">
            {data.alice_public}
          </div>
          <div className="mt-1 text-xs font-mono text-text-muted">Private a = {data.alice_private}</div>
        </div>

        <div className="rounded-xl border border-outline bg-surface-container p-5">
          <div className="text-xs font-semibold uppercase tracking-wider text-text-secondary">
            Bob Public Key (B = g^b mod p)
          </div>
          <div className="mt-2 font-mono text-xl font-semibold text-on-surface break-all">
            {data.bob_public}
          </div>
          <div className="mt-1 text-xs font-mono text-text-muted">Private b = {data.bob_private}</div>
        </div>

        <div className="rounded-xl border border-emerald-secure/40 bg-emerald-container/40 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-on-emerald-container">
              Shared Secret (K_A = K_B)
            </span>
            {data.verified_match && (
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-container px-2.5 py-0.5 text-[11px] font-semibold text-on-emerald-container border border-emerald-secure/40">
                <span className="material-symbols-outlined text-[14px]">verified</span>
                Math Verified
              </span>
            )}
          </div>
          <div className="mt-2 font-mono text-xl font-semibold text-on-emerald-container break-all">
            {data.alice_shared_secret}
          </div>
          <div className="mt-1 text-xs font-mono text-emerald-secure">
            K_A == K_B ({data.success ? 'MATCHED' : 'MISMATCH'})
          </div>
        </div>
      </div>

      {/* Sequence Flow */}
      <div className="rounded-xl border border-outline bg-surface-container p-6">
        <h3 className="text-sm font-semibold text-on-surface mb-4">
          Key Agreement Flow (Public Parameters: p = {p}, g = {g})
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-center">
          <div className="rounded-lg border border-outline bg-surface-container-low p-4">
            <div className="flex items-center gap-2 text-indigo-accent font-semibold text-sm">
              <span className="material-symbols-outlined text-[18px]">person</span>
              Alice
            </div>
            <p className="mt-2 text-xs font-mono text-text-secondary">1. Generates a = {data.alice_private}</p>
            <p className="text-xs font-mono text-text-secondary">2. Sends A = {data.alice_public}</p>
            <p className="text-xs font-mono text-on-emerald-container mt-1">
              3. K_A = B^a mod p = {data.alice_shared_secret}
            </p>
          </div>

          <div className="flex flex-col items-center justify-center py-3 px-4 rounded-lg border border-dashed border-outline bg-surface/60 text-center">
            <span className="text-[11px] uppercase tracking-wider font-semibold text-text-muted">
              Insecure Public Channel
            </span>
            <div className="mt-2 text-xs font-mono text-indigo-accent">A = {data.alice_public} ──▶</div>
            <div className="mt-1 text-xs font-mono text-emerald-secure">◀── B = {data.bob_public}</div>
            <span className="mt-2 text-[11px] text-text-secondary">
              Passive eavesdropper cannot compute K
            </span>
          </div>

          <div className="rounded-lg border border-outline bg-surface-container-low p-4">
            <div className="flex items-center gap-2 text-emerald-secure font-semibold text-sm">
              <span className="material-symbols-outlined text-[18px]">person</span>
              Bob
            </div>
            <p className="mt-2 text-xs font-mono text-text-secondary">1. Generates b = {data.bob_private}</p>
            <p className="text-xs font-mono text-text-secondary">2. Sends B = {data.bob_public}</p>
            <p className="text-xs font-mono text-on-emerald-container mt-1">
              3. K_B = A^b mod p = {data.bob_shared_secret}
            </p>
          </div>
        </div>
      </div>

      <TranscriptBox title="Normal Diffie-Hellman Protocol Log" lines={data.transcript} />
    </div>
  );
}
