import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import type { AutomatonData, DashboardSummary, ScanResponse } from '../types/nids';

const mockAutomaton: AutomatonData = {
  formal_model: {
    tuple: 'M = (Q, Σ, δ, q0, F)',
    q_count: 4,
    alphabet: ['F', 'S', 'P', 'E', 'D', 'X'],
    alphabet_definitions: {
      F: 'Failed Login',
      S: 'Successful Login',
      P: 'Port Scanning',
      E: 'Privilege Escalation',
      D: 'Data Transfer',
      X: 'Unauthorized Access',
    },
    q0: 0,
    accepting_states: [3],
  },
  metrics: {
    state_count: 4,
    transition_count: 24,
    trie_edge_count: 3,
    active_signature_count: 1,
    construction_time_ms: 0.12,
  },
  states: [
    {
      id: 0,
      label: 'q0',
      depth: 0,
      prefix: '',
      parent_id: null,
      via_symbol: null,
      failure_state: 0,
      is_initial: true,
      is_accepting: false,
      direct_outputs: [],
      output: [],
    },
    {
      id: 1,
      label: 'q1',
      depth: 1,
      prefix: 'F',
      parent_id: 0,
      via_symbol: 'F',
      failure_state: 0,
      is_initial: false,
      is_accepting: false,
      direct_outputs: [],
      output: [],
    },
    {
      id: 2,
      label: 'q2',
      depth: 2,
      prefix: 'FF',
      parent_id: 1,
      via_symbol: 'F',
      failure_state: 1,
      is_initial: false,
      is_accepting: false,
      direct_outputs: [],
      output: [],
    },
    {
      id: 3,
      label: 'q3',
      depth: 3,
      prefix: 'FFF',
      parent_id: 2,
      via_symbol: 'F',
      failure_state: 2,
      is_initial: false,
      is_accepting: true,
      direct_outputs: [{ id: 1, name: 'Brute Force Attack', pattern: 'FFF', severity: 'High' }],
      output: [{ id: 1, name: 'Brute Force Attack', pattern: 'FFF', severity: 'High' }],
    },
  ],
  trie_edges: [
    { source: 0, target: 1, symbol: 'F', kind: 'trie' },
    { source: 1, target: 2, symbol: 'F', kind: 'trie' },
    { source: 2, target: 3, symbol: 'F', kind: 'trie' },
  ],
  failure_edges: [
    { source: 1, target: 0, kind: 'failure' },
    { source: 2, target: 1, kind: 'failure' },
    { source: 3, target: 2, kind: 'failure' },
  ],
  dfa_edges: [],
  transition_table: {
    '0': { F: 1, S: 0, P: 0, E: 0, D: 0, X: 0 },
    '1': { F: 2, S: 0, P: 0, E: 0, D: 0, X: 0 },
    '2': { F: 3, S: 0, P: 0, E: 0, D: 0, X: 0 },
    '3': { F: 3, S: 0, P: 0, E: 0, D: 0, X: 0 },
  },
};

const mockDashboard: DashboardSummary = {
  total_events_processed: 6,
  total_scans_performed: 1,
  threats_detected: 4,
  threat_scans: 1,
  safe_sequences: 0,
  active_signatures: 6,
  total_signatures: 6,
  threat_detection_rate: 100,
  unreviewed_alerts: 4,
  attack_distribution: [{ attack_name: 'Brute Force Attack', severity: 'High', count: 1 }],
  event_activity: [
    { scan_label: 'Scan #1', events: 6, threats: 4, timestamp: '2026-12-01T00:00:00Z' },
  ],
  recent_alerts: [],
  recent_scans: [],
  automaton_metrics: mockAutomaton.metrics,
  alphabet: mockAutomaton.formal_model.alphabet_definitions,
};

const mockScanResponse: ScanResponse = {
  scan_id: 2,
  input_sequence: 'FFFSED',
  event_count: 6,
  is_threat: true,
  threat_count: 2,
  matches: [
    {
      signature_id: 1,
      attack_name: 'Brute Force Attack',
      pattern: 'FFF',
      matched_sequence: 'FFF',
      start_pos: 1,
      end_pos: 3,
      severity: 'High',
      matched_at_state: 3,
      via_failure_propagation: false,
    },
    {
      signature_id: 3,
      attack_name: 'Suspicious Login',
      pattern: 'FFS',
      matched_sequence: 'FFS',
      start_pos: 2,
      end_pos: 4,
      severity: 'Medium',
      matched_at_state: 4,
      via_failure_propagation: false,
    },
  ],
  transition_trace: [
    {
      step_index: 1,
      symbol: 'F',
      event_name: 'Failed Login',
      from_state: 0,
      to_state: 1,
      is_trie_edge: true,
      failure_state_of_from: 0,
      emitted_matches: [],
    },
  ],
  visited_states: [0, 1],
  final_state: 1,
  processing_time_ms: 0.05,
  created_at: '2026-12-01T00:00:00Z',
  alerts: [],
  automaton_metrics: mockAutomaton.metrics,
};

describe('ThreatX Frontend Application', () => {
  beforeEach(() => {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith('/dashboard')) {
          return new Response(JSON.stringify(mockDashboard), { status: 200 });
        }
        if (url.endsWith('/signatures')) {
          return new Response(
            JSON.stringify({
              signatures: [
                {
                  id: 1,
                  name: 'Brute Force Attack',
                  pattern: 'FFF',
                  description: 'Three consecutive failed login attempts',
                  severity: 'High',
                  enabled: true,
                  is_default: true,
                  created_at: '2026-12-01T00:00:00Z',
                  updated_at: '2026-12-01T00:00:00Z',
                },
              ],
              alphabet: mockAutomaton.formal_model.alphabet_definitions,
              automaton_metrics: mockAutomaton.metrics,
            }),
            { status: 200 }
          );
        }
        if (url.endsWith('/automaton')) {
          return new Response(JSON.stringify(mockAutomaton), { status: 200 });
        }
        if (url.endsWith('/detect') && init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}'));
          if (String(body.sequence).includes('Y')) {
            return new Response(
              JSON.stringify({
                error: "Invalid event symbol 'Y' at position 2.",
                code: 'INVALID_SYMBOL',
              }),
              { status: 400 }
            );
          }
          return new Response(JSON.stringify(mockScanResponse), { status: 200 });
        }
        if (url.includes('/alerts')) {
          return new Response(JSON.stringify({ alerts: [] }), { status: 200 });
        }
        if (url.includes('/scans')) {
          return new Response(JSON.stringify({ scans: [] }), { status: 200 });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );
  });

  it('renders Overview dashboard with ThreatX branding and backend KPIs', async () => {
    render(<App />);
    expect(await screen.findByText('Security Operations Overview')).toBeInTheDocument();
    expect(screen.getAllByText(/Automata-Powered Network Intrusion Detection System/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Total Events Processed')).toBeInTheDocument();
    expect(screen.getByText('Threat Detection Rate')).toBeInTheDocument();
  });

  it('navigates to Intrusion Detection and handles valid and invalid scans', async () => {
    render(<App />);
    await screen.findByText('Security Operations Overview');

    fireEvent.click(screen.getByRole('button', { name: /Intrusion Detection/i }));
    expect(screen.getByText('Intrusion Detection Scanner')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Scan Sequence/i }));
    expect(
      await screen.findByText(/Intrusion Detected — 2 Pattern Match/i)
    ).toBeInTheDocument();

    // Test invalid symbol error rendering
    const input = screen.getByLabelText('Network Event Sequence Input');
    fireEvent.change(input, { target: { value: 'F Y P' } });
    fireEvent.click(screen.getByRole('button', { name: /Scan Sequence/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent("Invalid event symbol 'Y'");
    });
  });

  it('navigates across all 8 sidebar pages cleanly', async () => {
    render(<App />);
    await screen.findByText('Security Operations Overview');

    fireEvent.click(screen.getByRole('button', { name: /Traffic Simulator/i }));
    expect(screen.getByText('Network Traffic Simulator')).toBeInTheDocument();
    expect(screen.getAllByText(/Simulated Traffic Only/i).length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole('button', { name: /Attack Signatures/i }));
    expect(screen.getByText('Attack Signature Management')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Security Alerts/i }));
    expect(screen.getByText('Intrusion Alert Center')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Scan History/i }));
    expect(screen.getByText('Scan History & Reports')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /About Project/i }));
    expect(
      screen.getByText(/1\. Formal Mathematical Model: M = \(Q, Σ, δ, q₀, F\)/i)
    ).toBeInTheDocument();
    expect(
      screen.getAllByText(/Automata-Powered Network Intrusion Detection System/i).length
    ).toBeGreaterThanOrEqual(2);
  });
});
