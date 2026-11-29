import type { AuthenticatedDHData, TamperMode } from '../types/simulation';
import { TranscriptBox } from './TranscriptBox';

interface AuthenticatedTabProps {
  data: AuthenticatedDHData;
  tamperMode: TamperMode;
  onTamperModeChange: (mode: TamperMode) => void;
}

const SCENARIOS: { label: string; value: TamperMode }[] = [
  { label: 'Valid Exchange (No Attack)', value: null },
  { label: "Tamper Alice's Public Key", value: 'public_key' },
  { label: 'Corrupt Digital Signature', value: 'signature' },
  { label: 'Wrong Verification Key', value: 'wrong_key' },
];

export function AuthenticatedTab({
  data,
  tamperMode,
  onTamperModeChange,
}: AuthenticatedTabProps) {
  return (
    <div className="space-y-6">
      {/* Scenario Selector Pills */}
      <div className="rounded-xl border border-outline bg-surface-container p-4 flex flex-wrap items-center gap-2.5">
        <span className="text-xs font-semibold uppercase tracking-wider text-text-secondary mr-2">
          Security Scenario:
        </span>
        {SCENARIOS.map((sc) => {
          const active = tamperMode === sc.value;
          return (
            <button
              key={String(sc.value)}
              type="button"
              onClick={() => onTamperModeChange(sc.value)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors border ${
                active
                  ? 'bg-indigo-soft border-indigo-accent text-on-indigo-soft'
                  : 'bg-surface-container-low border-outline text-text-secondary hover:text-on-surface'
              }`}
            >
              {sc.label}
            </button>
          );
        })}
      </div>

      {/* Outcome Banner */}
      {data.tamper_detected ? (
        <div className="rounded-xl border border-rose-compromised/50 bg-rose-container/50 px-5 py-4 flex items-center gap-3">
          <span className="material-symbols-outlined text-rose-compromised text-[24px]">shield</span>
          <div>
            <div className="text-sm font-semibold text-on-rose-container">
              STATUS: ATTACK PREVENTED — Tampering Detected ({data.tamper_mode})
            </div>
            <div className="text-xs text-on-rose-container/80">
              RSA-PSS digital signature verification failed. Handshake aborted; no shared secret was established.
            </div>
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-emerald-secure/50 bg-emerald-container/40 px-5 py-4 flex items-center gap-3">
          <span className="material-symbols-outlined text-emerald-secure text-[24px]">verified_user</span>
          <div>
            <div className="text-sm font-semibold text-on-emerald-container">
              STATUS: SUCCESS — Authenticated Key Agreement Established (K = {data.alice_shared_secret})
            </div>
            <div className="text-xs text-on-emerald-container/80">
              AES-256-GCM Protected Message Verified: &quot;{data.secure_message_received}&quot;
            </div>
          </div>
        </div>
      )}

      {/* Signature Verification Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-outline bg-surface-container p-5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-on-surface">Alice Signature Check (by Bob)</span>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                data.alice_signature_valid
                  ? 'bg-emerald-container border-emerald-secure/50 text-on-emerald-container'
                  : 'bg-rose-container border-rose-compromised/50 text-on-rose-container'
              }`}
            >
              {data.alice_signature_valid ? 'VALID' : 'INVALID'}
            </span>
          </div>
          <div className="mt-3 text-xs font-mono text-text-secondary">
            Alice DH Public Key (A): {data.alice_public}
          </div>
          <div className="mt-1 text-xs font-mono text-text-muted break-all">
            SHA-256: {data.alice_payload_hash}
          </div>
        </div>

        <div className="rounded-xl border border-outline bg-surface-container p-5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-on-surface">Bob Signature Check (by Alice)</span>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                data.tamper_detected
                  ? 'bg-surface-container-low border-outline text-text-muted'
                  : data.bob_signature_valid
                    ? 'bg-emerald-container border-emerald-secure/50 text-on-emerald-container'
                    : 'bg-rose-container border-rose-compromised/50 text-on-rose-container'
              }`}
            >
              {data.tamper_detected ? 'SKIPPED (ABORTED)' : data.bob_signature_valid ? 'VALID' : 'INVALID'}
            </span>
          </div>
          <div className="mt-3 text-xs font-mono text-text-secondary">
            Bob DH Public Key (B): {data.bob_public}
          </div>
          <div className="mt-1 text-xs font-mono text-text-muted break-all">
            SHA-256: {data.bob_payload_hash ?? 'Not computed (handshake aborted)'}
          </div>
        </div>
      </div>

      <TranscriptBox title="Authenticated Diffie-Hellman Protocol Log" lines={data.transcript} />
    </div>
  );
}
