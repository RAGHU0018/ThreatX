export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export type NavPage =
  | 'overview'
  | 'simulator'
  | 'detection'
  | 'visualizer'
  | 'signatures'
  | 'alerts'
  | 'history'
  | 'about';

export interface AutomatonMetrics {
  state_count: number;
  transition_count: number;
  trie_edge_count: number;
  active_signature_count: number;
  accepting_state_count?: number;
  construction_time_ms: number;
}

export interface SignatureItem {
  id: number;
  name: string;
  pattern: string;
  description: string;
  severity: SeverityLevel;
  enabled: boolean;
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

export interface DetectionMatch {
  signature_id: number | null;
  attack_name: string;
  pattern: string;
  matched_sequence: string;
  start_pos: number;
  end_pos: number;
  severity: SeverityLevel;
  matched_at_state: number;
  via_failure_propagation: boolean;
}

export interface TransitionStep {
  step_index: number;
  symbol: string;
  event_name: string;
  from_state: number;
  to_state: number;
  is_trie_edge: boolean;
  failure_state_of_from: number;
  emitted_matches: string[];
}

export interface AlertItem {
  id: number;
  scan_id: number;
  signature_id: number | null;
  attack_name: string;
  pattern: string;
  matched_sequence: string;
  start_pos: number;
  end_pos: number;
  severity: SeverityLevel;
  status: 'Unreviewed' | 'Reviewed';
  created_at: string;
  reviewed_at: string | null;
}

export interface ScanResponse {
  scan_id: number;
  input_sequence: string;
  event_count: number;
  is_threat: boolean;
  threat_count: number;
  matches: DetectionMatch[];
  transition_trace: TransitionStep[];
  visited_states: number[];
  final_state: number;
  processing_time_ms: number;
  created_at: string;
  alerts: AlertItem[];
  automaton_metrics: AutomatonMetrics;
}

export interface ScanHistoryItem {
  id: number;
  input_sequence: string;
  event_count: number;
  is_threat: boolean;
  threat_count: number;
  detected_patterns: DetectionMatch[];
  transition_trace?: TransitionStep[];
  processing_time_ms: number;
  source: string;
  scenario_name: string;
  created_at: string;
}

export interface DashboardSummary {
  total_events_processed: number;
  total_scans_performed: number;
  threats_detected: number;
  threat_scans: number;
  safe_sequences: number;
  active_signatures: number;
  total_signatures: number;
  threat_detection_rate: number;
  unreviewed_alerts: number;
  attack_distribution: {
    attack_name: string;
    severity: SeverityLevel;
    count: number;
  }[];
  event_activity: {
    scan_label: string;
    events: number;
    threats: number;
    timestamp: string;
  }[];
  recent_alerts: AlertItem[];
  recent_scans: ScanHistoryItem[];
  automaton_metrics: AutomatonMetrics;
  alphabet: Record<string, string>;
}

export interface AutomatonStateNode {
  id: number;
  label: string;
  depth: number;
  prefix: string;
  parent_id: number | null;
  via_symbol: string | null;
  failure_state: number;
  is_initial: boolean;
  is_accepting: boolean;
  direct_outputs: {
    id: number | null;
    name: string;
    pattern: string;
    severity: SeverityLevel;
  }[];
  output: {
    id: number | null;
    name: string;
    pattern: string;
    severity: SeverityLevel;
  }[];
}

export interface AutomatonEdge {
  source: number;
  target: number;
  symbol?: string;
  kind: 'trie' | 'failure' | 'fallback';
}

export interface AutomatonData {
  formal_model: {
    tuple: string;
    q_count: number;
    alphabet: string[];
    alphabet_definitions: Record<string, string>;
    q0: number;
    accepting_states: number[];
  };
  metrics: AutomatonMetrics;
  states: AutomatonStateNode[];
  trie_edges: AutomatonEdge[];
  failure_edges: AutomatonEdge[];
  dfa_edges: AutomatonEdge[];
  transition_table: Record<string, Record<string, number>>;
}

export interface SimulatedEventEntry {
  position: number;
  symbol: string;
  event_name: string;
  simulated: boolean;
  timestamp: string;
}

export interface SimulationResponse {
  simulated: boolean;
  disclaimer: string;
  mode: string;
  scenario_label: string;
  description: string;
  sequence: string;
  spaced_sequence: string;
  event_count: number;
  event_log: SimulatedEventEntry[];
  scan_result?: ScanResponse;
}
