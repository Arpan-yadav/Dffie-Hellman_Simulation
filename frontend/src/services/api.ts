import type { SimulationRequest, SimulationResponse } from '../types/simulation';

const API_BASE = import.meta.env.VITE_API_URL ?? '';

export async function runSimulation(payload: SimulationRequest): Promise<SimulationResponse> {
  const response = await fetch(`${API_BASE}/api/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const err = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(err.detail || 'Simulation request failed');
  }

  return response.json() as Promise<SimulationResponse>;
}
