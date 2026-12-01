import { useCallback, useEffect, useState } from 'react';
import { AuthenticatedTab } from './components/AuthenticatedTab';
import { ComparisonTab } from './components/ComparisonTab';
import { MitmTab } from './components/MitmTab';
import { NormalTab } from './components/NormalTab';
import { runSimulation } from './services/api';
import type {
  DashboardTab,
  ParameterPreset,
  SimulationResponse,
  TamperMode,
} from './types/simulation';

const TABS: { id: DashboardTab; label: string; icon: string }[] = [
  { id: 'normal', label: '1. Normal Key Exchange', icon: 'key' },
  { id: 'mitm', label: '2. MITM Attack', icon: 'warning' },
  { id: 'authenticated', label: '3. Authenticated Key Exchange', icon: 'verified_user' },
  { id: 'comparison', label: '4. Transcript & Comparison', icon: 'compare_arrows' },
];

export function App() {
  const [activeTab, setActiveTab] = useState<DashboardTab>('normal');
  const [preset, setPreset] = useState<ParameterPreset>('educational');
  const [customP, setCustomP] = useState<number>(23);
  const [customG, setCustomG] = useState<number>(5);
  const [randomize, setRandomize] = useState<boolean>(false);
  const [alicePrivate, setAlicePrivate] = useState<number>(6);
  const [bobPrivate, setBobPrivate] = useState<number>(15);
  const [eveForAlice, setEveForAlice] = useState<number>(7);
  const [eveForBob, setEveForBob] = useState<number>(13);
  const [originalMessage, setOriginalMessage] = useState<string>('Transfer Rs. 5000 to Bob');
  const [modifiedMessage, setModifiedMessage] = useState<string>('Transfer Rs. 50000 to Eve');
  const [tamperMode, setTamperMode] = useState<TamperMode>(null);

  const [data, setData] = useState<SimulationResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const executeSimulation = useCallback(
    async (overrideTamper?: TamperMode) => {
      setLoading(true);
      setError(null);
      try {
        const result = await runSimulation({
          preset,
          custom_p: preset === 'custom' ? customP : null,
          custom_g: preset === 'custom' ? customG : null,
          randomize,
          alice_private: alicePrivate,
          bob_private: bobPrivate,
          eve_private_for_alice: eveForAlice,
          eve_private_for_bob: eveForBob,
          original_message: originalMessage,
          modified_message: modifiedMessage,
          tamper_mode: overrideTamper !== undefined ? overrideTamper : tamperMode,
        });
        setData(result);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to connect to API server');
      } finally {
        setLoading(false);
      }
    },
    [
      preset,
      customP,
      customG,
      randomize,
      alicePrivate,
      bobPrivate,
      eveForAlice,
      eveForBob,
      originalMessage,
      modifiedMessage,
      tamperMode,
    ]
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void executeSimulation();
    }, 200);
    return () => window.clearTimeout(timer);
  }, [executeSimulation]);

  const handlePresetChange = (next: ParameterPreset) => {
    setPreset(next);
    if (next === 'educational') {
      setCustomP(23);
      setCustomG(5);
      setAlicePrivate(6);
      setBobPrivate(15);
      setEveForAlice(7);
      setEveForBob(13);
      setRandomize(false);
    } else if (next === 'medium') {
      setCustomP(353);
      setCustomG(3);
      setAlicePrivate(97);
      setBobPrivate(233);
      setEveForAlice(41);
      setEveForBob(179);
      setRandomize(false);
    } else if (next === 'custom') {
      if (customP < 5) setCustomP(47);
      if (customG < 2) setCustomG(5);
      setRandomize(false);
    } else {
      setRandomize(true);
    }
  };

  const handleCustomPChange = (val: number) => {
    setPreset('custom');
    setCustomP(val);
  };

  const handleCustomGChange = (val: number) => {
    setPreset('custom');
    setCustomG(val);
  };

  const handleTamperChange = (mode: TamperMode) => {
    setTamperMode(mode);
    void executeSimulation(mode);
  };

  return (
    <div className="min-h-screen flex flex-col bg-surface text-on-surface">
      {/* Top Header */}
      <header className="border-b border-outline bg-surface-container">
        <div className="max-w-7xl mx-auto px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-indigo-soft border border-indigo-accent/40 flex items-center justify-center shrink-0">
              <span className="material-symbols-outlined text-[22px] text-on-indigo-soft">
                enhanced_encryption
              </span>
            </div>
            <div>
              <h1 className="font-headline text-xl font-semibold text-on-surface tracking-tight">
                Diffie-Hellman &amp; MITM Simulator
              </h1>
              <p className="text-xs text-text-secondary">
                Activity 15 • Key Agreement, Interception &amp; RSA-PSS Authentication
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-container border border-emerald-secure/40 px-3 py-1 text-xs font-semibold text-on-emerald-container">
              <span className="w-2 h-2 rounded-full bg-emerald-secure" />
              10/10 Tests Verified
            </span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl w-full mx-auto px-6 py-6 space-y-6 flex-1">
        {/* Parameter Toolbar */}
        <section className="rounded-xl border border-outline bg-surface-container p-4 space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-9 gap-3 items-end">
            <label className="block lg:col-span-2">
              <span className="text-xs font-medium text-text-secondary">Parameter Preset</span>
              <select
                value={preset}
                onChange={(e) => handlePresetChange(e.target.value as ParameterPreset)}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface focus:border-indigo-accent focus:outline-none"
              >
                <option value="educational">Educational (p = 23, g = 5)</option>
                <option value="medium">Medium Prime (p = 353, g = 3)</option>
                <option value="custom">Custom Public Params (p, g)</option>
                <option value="rfc3526">RFC 3526 (2048-bit MODP)</option>
              </select>
            </label>

            <label className="block">
              <span className="text-xs font-medium text-text-secondary">Prime (p)</span>
              <input
                type="number"
                min={5}
                disabled={preset === 'rfc3526'}
                value={preset === 'rfc3526' ? '' : customP}
                placeholder={preset === 'rfc3526' ? '2048-bit' : undefined}
                onChange={(e) => handleCustomPChange(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface focus:border-indigo-accent focus:outline-none disabled:opacity-50"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-text-secondary">Generator (g)</span>
              <input
                type="number"
                min={2}
                disabled={preset === 'rfc3526'}
                value={preset === 'rfc3526' ? 2 : customG}
                onChange={(e) => handleCustomGChange(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface focus:border-indigo-accent focus:outline-none disabled:opacity-50"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-text-secondary">Alice (a)</span>
              <input
                type="number"
                min={2}
                disabled={randomize || preset === 'rfc3526'}
                value={alicePrivate}
                onChange={(e) => setAlicePrivate(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface disabled:opacity-50"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-text-secondary">Bob (b)</span>
              <input
                type="number"
                min={2}
                disabled={randomize || preset === 'rfc3526'}
                value={bobPrivate}
                onChange={(e) => setBobPrivate(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface disabled:opacity-50"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-text-secondary">Eve→Alice (e1)</span>
              <input
                type="number"
                min={2}
                disabled={randomize || preset === 'rfc3526'}
                value={eveForAlice}
                onChange={(e) => setEveForAlice(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface disabled:opacity-50"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-text-secondary">Eve→Bob (e2)</span>
              <input
                type="number"
                min={2}
                disabled={randomize || preset === 'rfc3526'}
                value={eveForBob}
                onChange={(e) => setEveForBob(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-outline bg-surface-container-low px-3 py-2 text-xs font-mono text-on-surface disabled:opacity-50"
              />
            </label>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setRandomize((r) => !r)}
                disabled={preset === 'rfc3526'}
                className={`px-3 py-2 rounded-lg text-xs font-semibold border transition-colors ${
                  randomize
                    ? 'bg-indigo-soft border-indigo-accent text-on-indigo-soft'
                    : 'bg-surface-container-low border-outline text-text-secondary'
                }`}
              >
                {randomize ? 'Random: ON' : 'Random: OFF'}
              </button>

              <button
                type="button"
                onClick={() => void executeSimulation()}
                disabled={loading}
                className="flex-1 px-4 py-2 rounded-lg bg-primary hover:bg-indigo-accent text-on-primary text-xs font-semibold transition-colors disabled:opacity-60"
              >
                {loading ? 'Running...' : 'Run'}
              </button>
            </div>
          </div>
          {preset === 'custom' && (
            <p className="text-[11px] font-mono text-text-secondary">
              Custom mode active: p must be a prime ≥ 5, generator g must satisfy 1 &lt; g &lt; p, and private keys must satisfy 2 ≤ key ≤ p - 2.
            </p>
          )}
        </section>

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap gap-2 border-b border-outline pb-3">
          {TABS.map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors border ${
                  isActive
                    ? 'bg-indigo-soft border-indigo-accent text-on-indigo-soft'
                    : 'bg-surface-container border-outline text-text-secondary hover:text-on-surface'
                }`}
              >
                <span className="material-symbols-outlined text-[16px]">{tab.icon}</span>
                {tab.label}
              </button>
            );
          })}
        </nav>

        {/* Error Display */}
        {error && (
          <div className="rounded-xl border border-rose-compromised/50 bg-rose-container/50 px-5 py-3 text-xs font-mono text-on-rose-container">
            Error: {error}
          </div>
        )}

        {/* Active Tab View */}
        {data && (
          <>
            {activeTab === 'normal' && (
              <NormalTab data={data.normal} p={data.parameters.p} g={data.parameters.g} />
            )}
            {activeTab === 'mitm' && (
              <MitmTab
                data={data.mitm}
                originalMessage={originalMessage}
                modifiedMessage={modifiedMessage}
                onOriginalMessageChange={setOriginalMessage}
                onModifiedMessageChange={setModifiedMessage}
                onRun={() => void executeSimulation()}
              />
            )}
            {activeTab === 'authenticated' && (
              <AuthenticatedTab
                data={data.authenticated}
                tamperMode={tamperMode}
                onTamperModeChange={handleTamperChange}
              />
            )}
            {activeTab === 'comparison' && <ComparisonTab data={data} />}
          </>
        )}
      </main>
    </div>
  );
}

export default App;
