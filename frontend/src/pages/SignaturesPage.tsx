import React, { useState } from 'react';
import { Edit2, Plus, Power, Trash2, X } from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, nidsApi } from '../services/api';
import type { AutomatonMetrics, SeverityLevel, SignatureItem } from '../types/nids';

interface SignaturesPageProps {
  signatures: SignatureItem[];
  automatonMetrics: AutomatonMetrics | null;
  onSignaturesChanged: () => Promise<void>;
}

const SEVERITIES: SeverityLevel[] = ['Critical', 'High', 'Medium', 'Low'];

export const SignaturesPage: React.FC<SignaturesPageProps> = ({
  signatures,
  automatonMetrics,
  onSignaturesChanged,
}) => {
  const [name, setName] = useState('');
  const [pattern, setPattern] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<SeverityLevel>('High');
  const [editingId, setEditingId] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const resetForm = () => {
    setName('');
    setPattern('');
    setDescription('');
    setSeverity('High');
    setEditingId(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setStatusMsg(null);

    try {
      if (editingId !== null) {
        const res = await nidsApi.updateSignature(editingId, {
          name,
          pattern,
          description,
          severity,
        });
        setStatusMsg(
          `Signature updated. Automaton rebuilt with ${res.automaton_metrics.state_count} states.`
        );
      } else {
        const res = await nidsApi.createSignature({
          name,
          pattern,
          description,
          severity,
          enabled: true,
        });
        setStatusMsg(
          `Signature added. Automaton rebuilt with ${res.automaton_metrics.state_count} states.`
        );
      }
      resetForm();
      await onSignaturesChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save signature.');
    } finally {
      setSaving(false);
    }
  };

  const handleEdit = (sig: SignatureItem) => {
    setEditingId(sig.id);
    setName(sig.name);
    setPattern(sig.pattern);
    setDescription(sig.description);
    setSeverity(sig.severity);
    setError(null);
    setStatusMsg(null);
  };

  const handleToggle = async (sig: SignatureItem) => {
    setError(null);
    try {
      const res = await nidsApi.updateSignature(sig.id, { enabled: !sig.enabled });
      setStatusMsg(
        `Signature "${sig.name}" ${!sig.enabled ? 'enabled' : 'disabled'}. DFA now has ${
          res.automaton_metrics.state_count
        } states.`
      );
      await onSignaturesChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update signature.');
    }
  };

  const handleDelete = async (sig: SignatureItem) => {
    setError(null);
    try {
      const res = await nidsApi.deleteSignature(sig.id);
      if (editingId === sig.id) resetForm();
      setStatusMsg(
        `Signature "${sig.name}" deleted. DFA rebuilt with ${res.automaton_metrics.state_count} states.`
      );
      await onSignaturesChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete signature.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Attack Signature Management</h1>
          <p className="mt-1 text-sm text-slate-400">
            Add, edit, enable, disable, or delete patterns over Σ = {'{F, S, P, E, D, X}'}. The
            backend combined DFA automatically rebuilds on every change.
          </p>
        </div>

        {automatonMetrics && (
          <div className="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-2.5 text-xs">
            <div>
              <span className="text-slate-400">DFA States:</span>{' '}
              <strong className="font-mono text-cyan-300">{automatonMetrics.state_count}</strong>
            </div>
            <div className="h-4 w-px bg-slate-700" />
            <div>
              <span className="text-slate-400">Active Rules:</span>{' '}
              <strong className="font-mono text-emerald-300">
                {automatonMetrics.active_signature_count}
              </strong>
            </div>
            <div className="h-4 w-px bg-slate-700" />
            <div>
              <span className="text-slate-400">Build:</span>{' '}
              <strong className="font-mono text-slate-200">
                {automatonMetrics.construction_time_ms} ms
              </strong>
            </div>
          </div>
        )}
      </div>

      {/* Add / Edit Form */}
      <form onSubmit={handleSubmit} className="cyber-panel rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">
            {editingId !== null ? 'Edit Attack Signature' : 'Add Custom Attack Signature'}
          </h2>
          {editingId !== null && (
            <button
              type="button"
              onClick={resetForm}
              className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"
            >
              <X className="h-3.5 w-3.5" /> Cancel Edit
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Attack Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Lateral Probe"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">
              Pattern (Σ = F,S,P,E,D,X)
            </label>
            <input
              type="text"
              required
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder="e.g. PXD"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-emerald-300 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Severity</label>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            >
              {SEVERITIES.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Description</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Educational rule description"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
        {statusMsg && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-300">
            {statusMsg}
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 transition disabled:opacity-60"
          >
            <Plus className="h-3.5 w-3.5" />
            {saving
              ? 'Rebuilding DFA...'
              : editingId !== null
              ? 'Update & Rebuild Automaton'
              : 'Add & Rebuild Automaton'}
          </button>
        </div>
      </form>

      {/* Signatures Table */}
      <div className="cyber-panel rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Attack Name</th>
                <th className="px-4 py-3">Pattern</th>
                <th className="px-4 py-3">Description</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {signatures.map((sig) => (
                <tr key={sig.id} className="hover:bg-slate-900/40">
                  <td className="px-4 py-3 font-semibold text-white">{sig.name}</td>
                  <td className="px-4 py-3">
                    <span className="font-mono px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                      {sig.pattern}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{sig.description || '—'}</td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={sig.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                        sig.enabled
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-slate-700/60 text-slate-400'
                      }`}
                    >
                      {sig.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleToggle(sig)}
                        title={sig.enabled ? 'Disable' : 'Enable'}
                        className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
                      >
                        <Power className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleEdit(sig)}
                        title="Edit"
                        className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300"
                      >
                        <Edit2 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(sig)}
                        title="Delete"
                        className="p-1.5 rounded-lg bg-slate-800 hover:bg-rose-500/20 text-rose-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
