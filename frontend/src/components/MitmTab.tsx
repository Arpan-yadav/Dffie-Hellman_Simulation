import type { MITMData } from '../types/simulation';
import { TranscriptBox } from './TranscriptBox';

interface MitmTabProps {
  data: MITMData;
  originalMessage: string;
  modifiedMessage: string;
  onOriginalMessageChange: (val: string) => void;
  onModifiedMessageChange: (val: string) => void;
  onRun: () => void;
}

export function MitmTab({
  data,
  originalMessage,
  modifiedMessage,
  onOriginalMessageChange,
  onModifiedMessageChange,
  onRun,
}: MitmTabProps) {
  return (
    <div className="space-y-6">
      {/* Alert Banner */}
      <div className="rounded-xl border border-rose-compromised/50 bg-rose-container/50 px-5 py-3.5 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className="material-symbols-outlined text-rose-compromised text-[22px]">gpp_bad</span>
          <div>
            <div className="text-sm font-semibold text-on-rose-container">
              STATUS: ATTACK SUCCESSFUL — Communication Compromised
            </div>
            <div className="text-xs text-on-rose-container/80">
              Eve intercepted both public keys and established two separate shared secrets without detection.
            </div>
          </div>
        </div>
      </div>

      {/* 3-Actor Flow */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-stretch">
        <div className="rounded-xl border border-outline bg-surface-container p-5">
          <div className="text-sm font-semibold text-indigo-accent">Alice</div>
          <div className="mt-2 text-xs font-mono text-text-secondary">Sent genuine A = {data.alice_public}</div>
          <div className="mt-1 text-xs font-mono text-amber-intercept">
            Received forged E_A = {data.eve_public_for_alice}
          </div>
          <div className="mt-3 pt-3 border-t border-outline text-xs font-mono text-on-rose-container">
            Alice ↔ Eve Secret (K_AE): {data.alice_eve_secret}
          </div>
        </div>

        <div className="rounded-xl border border-amber-intercept/50 bg-amber-container/30 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-amber-intercept">
            <span className="material-symbols-outlined text-[18px]">warning</span>
            Eve (MITM Attacker)
          </div>
          <div className="mt-2 text-xs font-mono text-on-amber-container">
            Intercepted A={data.alice_public}, sent E_B={data.eve_public_for_bob} → Bob
          </div>
          <div className="mt-1 text-xs font-mono text-on-amber-container">
            Intercepted B={data.bob_public}, sent E_A={data.eve_public_for_alice} → Alice
          </div>
          <div className="mt-3 pt-3 border-t border-amber-intercept/30 text-xs font-mono text-on-surface">
            Knows BOTH K_AE ({data.eve_alice_secret}) &amp; K_EB ({data.eve_bob_secret})
          </div>
        </div>

        <div className="rounded-xl border border-outline bg-surface-container p-5">
          <div className="text-sm font-semibold text-emerald-secure">Bob</div>
          <div className="mt-2 text-xs font-mono text-text-secondary">Sent genuine B = {data.bob_public}</div>
          <div className="mt-1 text-xs font-mono text-amber-intercept">
            Received forged E_B = {data.eve_public_for_bob}
          </div>
          <div className="mt-3 pt-3 border-t border-outline text-xs font-mono text-on-rose-container">
            Bob ↔ Eve Secret (K_EB): {data.bob_eve_secret}
          </div>
        </div>
      </div>

      {/* Message Tampering Panel */}
      <div className="rounded-xl border border-outline bg-surface-container p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-on-surface">
            Interactive AES-256-GCM Message Interception &amp; Modification
          </h3>
          <button
            type="button"
            onClick={onRun}
            className="px-3.5 py-1.5 rounded-lg bg-rose-compromised/20 border border-rose-compromised/50 text-xs font-semibold text-on-rose-container hover:bg-rose-compromised/30 transition-colors"
          >
            Simulate Tampered Transfer
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <label className="block">
            <span className="text-xs font-medium text-text-secondary">Alice&apos;s Original Message</span>
            <input
              type="text"
              value={originalMessage}
              onChange={(e) => onOriginalMessageChange(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-sm font-mono text-on-surface focus:border-indigo-accent focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-xs font-medium text-text-secondary">Eve&apos;s Modified Message</span>
            <input
              type="text"
              value={modifiedMessage}
              onChange={(e) => onModifiedMessageChange(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-sm font-mono text-on-rose-container focus:border-rose-compromised focus:outline-none"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
          <div className="rounded-lg border border-outline bg-surface-container-low p-3.5">
            <div className="text-[11px] font-semibold uppercase text-text-muted">1. Encrypted by Alice (K_AE)</div>
            <div className="mt-1 text-xs font-mono text-on-surface">{data.original_message}</div>
            <div className="mt-1 text-[11px] font-mono text-text-muted truncate">
              Hex: {data.alice_ciphertext_hex}
            </div>
          </div>

          <div className="rounded-lg border border-amber-intercept/40 bg-amber-container/20 p-3.5">
            <div className="text-[11px] font-semibold uppercase text-amber-intercept">2. Intercepted &amp; Altered</div>
            <div className="mt-1 text-xs font-mono text-on-amber-container">
              Decrypted: {data.intercepted_message}
            </div>
            <div className="mt-1 text-xs font-mono text-on-rose-container">
              Re-encrypted: {data.modified_message}
            </div>
          </div>

          <div className="rounded-lg border border-rose-compromised/40 bg-rose-container/30 p-3.5">
            <div className="text-[11px] font-semibold uppercase text-on-rose-container">3. Received by Bob (K_EB)</div>
            <div className="mt-1 text-xs font-mono font-semibold text-on-rose-container">
              {data.bob_received_message}
            </div>
            <div className="mt-1 text-[11px] font-mono text-text-muted truncate">
              Hex: {data.forged_ciphertext_hex}
            </div>
          </div>
        </div>
      </div>

      <TranscriptBox title="MITM Attack Protocol Log" lines={data.transcript} />
    </div>
  );
}
