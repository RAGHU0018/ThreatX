import type {
  AlertItem,
  AutomatonData,
  AutomatonMetrics,
  DashboardSummary,
  ScanHistoryItem,
  ScanResponse,
  SeverityLevel,
  SignatureItem,
  SimulationResponse,
} from '../types/nids';

const API_BASE = import.meta.env.VITE_API_BASE || '/api';

export class ApiError extends Error {
  status: number;
  code?: string;
  symbol?: string;
  position?: number;

  constructor(
    message: string,
    status: number,
    details?: { code?: string; symbol?: string; position?: number }
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = details?.code;
    this.symbol = details?.symbol;
    this.position = details?.position;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers || {}),
    },
    ...init,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(data.error || `Request failed (${res.status})`, res.status, {
      code: data.code,
      symbol: data.symbol,
      position: data.position,
    });
  }
  return data as T;
}

export const nidsApi = {
  getHealth: () =>
    requestJson<{
      status: string;
      alphabet: Record<string, string>;
      automaton: AutomatonMetrics;
    }>('/health'),

  getDashboard: () => requestJson<DashboardSummary>('/dashboard'),

  resetDemoData: () =>
    requestJson<{ message: string; dashboard: DashboardSummary }>('/dashboard/reset', {
      method: 'POST',
    }),

  getAutomaton: () => requestJson<AutomatonData>('/automaton'),

  detectSequence: (payload: {
    sequence: string;
    source?: string;
    scenario_name?: string;
  }) =>
    requestJson<ScanResponse>('/detect', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  simulateTraffic: (payload: {
    mode: string;
    length?: number;
    auto_scan?: boolean;
  }) =>
    requestJson<SimulationResponse>('/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getSignatures: () =>
    requestJson<{
      signatures: SignatureItem[];
      alphabet: Record<string, string>;
      automaton_metrics: AutomatonMetrics;
    }>('/signatures'),

  createSignature: (payload: {
    name: string;
    pattern: string;
    description: string;
    severity: SeverityLevel;
    enabled: boolean;
  }) =>
    requestJson<{ signature: SignatureItem; automaton_metrics: AutomatonMetrics }>(
      '/signatures',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  updateSignature: (
    id: number,
    payload: Partial<{
      name: string;
      pattern: string;
      description: string;
      severity: SeverityLevel;
      enabled: boolean;
    }>
  ) =>
    requestJson<{ signature: SignatureItem; automaton_metrics: AutomatonMetrics }>(
      `/signatures/${id}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),

  deleteSignature: (id: number) =>
    requestJson<{ deleted_id: number; automaton_metrics: AutomatonMetrics }>(
      `/signatures/${id}`,
      {
        method: 'DELETE',
      }
    ),

  getAlerts: (params?: {
    severity?: string;
    attack_name?: string;
    date?: string;
    status?: string;
  }) => {
    const sp = new URLSearchParams();
    if (params?.severity && params.severity !== 'All') sp.set('severity', params.severity);
    if (params?.attack_name && params.attack_name !== 'All')
      sp.set('attack_name', params.attack_name);
    if (params?.date) sp.set('date', params.date);
    if (params?.status && params.status !== 'All') sp.set('status', params.status);
    const qs = sp.toString();
    return requestJson<{ alerts: AlertItem[] }>(`/alerts${qs ? `?${qs}` : ''}`);
  },

  reviewAlert: (id: number, status: 'Reviewed' | 'Unreviewed' = 'Reviewed') =>
    requestJson<{ alert: AlertItem }>(`/alerts/${id}/review`, {
      method: 'PUT',
      body: JSON.stringify({ status }),
    }),

  getScans: (limit = 100) =>
    requestJson<{ scans: ScanHistoryItem[] }>(`/scans?limit=${limit}`),

  getScanById: (id: number) =>
    requestJson<{ scan: ScanHistoryItem }>(`/scans/${id}`),

  getCsvExportUrl: () => `${API_BASE}/reports/export`,
};
