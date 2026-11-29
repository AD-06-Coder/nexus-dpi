import React, { useEffect, useState } from 'react';
import { Edit2, Plus, Trash2 } from 'lucide-react';
import { api } from '../services/api';
import type { FirewallRule, RuleAction, RuleType } from '../types/api';
import { LiveProxyPanel } from '../components/LiveProxyPanel';
import { EmptyState, ErrorBanner, LoadingBlock, Panel, StatusBadge } from '../components/ui';

export const RulesPage: React.FC<{
  refreshToken?: number;
  onToast: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}> = ({ refreshToken = 0, onToast }) => {
  const [rules, setRules] = useState<FirewallRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [ruleType, setRuleType] = useState<RuleType>('domain');
  const [value, setValue] = useState('');
  const [action, setAction] = useState<RuleAction>('block');
  const [priority, setPriority] = useState(100);
  const [expiresAt, setExpiresAt] = useState('');

  const load = async () => {
    try {
      setError(null);
      setRules(await api.rules());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load rules');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const resetForm = () => {
    setEditingId(null);
    setName('');
    setRuleType('domain');
    setValue('');
    setAction('block');
    setPriority(100);
    setExpiresAt('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const expIso = expiresAt ? new Date(expiresAt).toISOString() : null;
      if (editingId) {
        await api.updateRule(editingId, {
          name,
          rule_type: ruleType,
          value,
          action,
          priority: Number(priority),
          expires_at: expIso,
        });
        onToast('success', 'Rule updated', name);
      } else {
        await api.createRule({
          name: name || `${action}_${ruleType}_${value}`,
          rule_type: ruleType,
          value,
          action,
          enabled: true,
          priority: Number(priority),
          expires_at: expIso,
        });
        onToast('success', 'Rule created', value);
      }
      resetForm();
      await load();
    } catch (err) {
      onToast('error', 'Rule save failed', err instanceof Error ? err.message : String(err));
    }
  };

  const toggleRule = async (r: FirewallRule) => {
    try {
      await api.updateRule(r.id, { enabled: !r.enabled });
      await load();
    } catch (err) {
      onToast('error', 'Failed to toggle rule', err instanceof Error ? err.message : String(err));
    }
  };

  const removeRule = async (r: FirewallRule) => {
    try {
      await api.deleteRule(r.id);
      onToast('info', 'Rule deleted', r.name);
      await load();
    } catch (err) {
      onToast('error', 'Delete failed', err instanceof Error ? err.message : String(err));
    }
  };

  const startEdit = (r: FirewallRule) => {
    setEditingId(r.id);
    setName(r.name);
    setRuleType(r.rule_type);
    setValue(r.value);
    setAction(r.action);
    setPriority(r.priority);
    setExpiresAt(r.expires_at ? r.expires_at.slice(0, 16) : '');
  };

  return (
    <div className="space-y-4">
      <LiveProxyPanel refreshToken={refreshToken} onToast={onToast} />

      <div className="rounded-md border border-cyan-500/30 bg-cyan-950/20 px-4 py-2.5 text-xs text-cyan-200">
        <strong>Rule Scope &amp; Evaluation Order:</strong> Rules are evaluated in ascending priority order (lower number
        evaluated first; first match wins). In offline PCAP mode, <strong>BLOCK</strong> rules exclude matching packets
        from the filtered output PCAP. When the <strong>Live Browser Blocking Proxy</strong> above is enabled, matching{' '}
        <code>domain</code>, <code>app</code>, <code>port</code>, and <code>dst_ip</code> rules also block browser HTTP/HTTPS requests live.
      </div>

      <Panel title={editingId ? 'Edit Filtering Rule' : 'Create Filtering Rule'}>
        <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-3 md:grid-cols-6">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Rule name"
            className="rounded border border-slate-800 bg-[#090d14] px-3 py-1.5 text-xs text-slate-200 md:col-span-2"
            required
          />
          <select
            value={ruleType}
            onChange={(e) => setRuleType(e.target.value as RuleType)}
            className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="domain">Domain (*.example.com)</option>
            <option value="app">Application (YouTube, ...)</option>
            <option value="src_ip">Source IP</option>
            <option value="dst_ip">Destination IP</option>
            <option value="port">Port (1-65535)</option>
            <option value="protocol">Protocol (TCP/UDP/ICMP)</option>
          </select>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Value (e.g. *.tiktok.com)"
            className="rounded border border-slate-800 bg-[#090d14] px-3 py-1.5 font-mono text-xs text-slate-200"
            required
          />
          <select
            value={action}
            onChange={(e) => setAction(e.target.value as RuleAction)}
            className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="block">Block</option>
            <option value="allow">Allow</option>
          </select>
          <input
            type="number"
            min={1}
            max={10000}
            value={priority}
            onChange={(e) => setPriority(Number(e.target.value))}
            title="Priority (lower = higher precedence)"
            className="rounded border border-slate-800 bg-[#090d14] px-3 py-1.5 font-mono text-xs text-slate-200"
          />
          <div className="flex items-center gap-2 md:col-span-4">
            <label className="text-xs text-slate-400">Optional Expiry:</label>
            <input
              type="datetime-local"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
              className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1 text-xs text-slate-200"
            />
          </div>
          <div className="flex justify-end gap-2 md:col-span-2">
            {editingId && (
              <button
                type="button"
                onClick={resetForm}
                className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
            )}
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded bg-cyan-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              <Plus className="h-3.5 w-3.5" />
              {editingId ? 'Save Changes' : 'Add Rule'}
            </button>
          </div>
        </form>
      </Panel>

      <Panel title="Configured Rules" subtitle="Applied automatically on the next engine run">
        {loading ? (
          <LoadingBlock />
        ) : error ? (
          <ErrorBanner message={error} onRetry={load} />
        ) : rules.length === 0 ? (
          <EmptyState title="No Rules Configured" detail="Add a rule above to filter traffic in offline PCAP sessions." />
        ) : (
          <div className="overflow-auto rounded border border-slate-800">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="bg-[#111927] text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Priority</th>
                  <th className="px-3 py-2.5">Name</th>
                  <th className="px-3 py-2.5">Type</th>
                  <th className="px-3 py-2.5">Value</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Enforcement Scope</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5 text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {rules.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/40">
                    <td className="px-3 py-2.5 font-mono text-slate-300">{r.priority}</td>
                    <td className="px-3 py-2.5 font-medium text-slate-100">{r.name}</td>
                    <td className="px-3 py-2.5 font-mono text-slate-400">{r.rule_type}</td>
                    <td className="px-3 py-2.5 font-mono text-cyan-300">{r.value}</td>
                    <td className="px-3 py-2.5">
                      <StatusBadge label={r.action.toUpperCase()} variant={r.action === 'block' ? 'red' : 'green'} />
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">{r.enforcement_scope}</td>
                    <td className="px-3 py-2.5">
                      <button onClick={() => toggleRule(r)}>
                        <StatusBadge label={r.enabled ? 'ENABLED' : 'DISABLED'} variant={r.enabled ? 'green' : 'neutral'} />
                      </button>
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      <div className="inline-flex gap-1.5">
                        <button
                          onClick={() => startEdit(r)}
                          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                          title="Edit rule"
                        >
                          <Edit2 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => removeRule(r)}
                          className="rounded p-1 text-slate-400 hover:bg-rose-950 hover:text-rose-300"
                          title="Delete rule"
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
        )}
      </Panel>
    </div>
  );
};
