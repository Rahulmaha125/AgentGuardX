import { useEffect, useState } from 'react';
import { FlaskConical, Search } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { DecisionBadge, PanelNotice, ReadOnlyBadge } from '../components/ui/Badges';
import { useDashboard } from '../context/DashboardContext';
import { formatUtcDateTime } from '../lib/format';
import type { ResearchArtifactDetail, ResearchIndexEntry } from '../types/api';

export function ResearchLabPage() {
  const { client } = useDashboard();
  const [artifacts, setArtifacts] = useState<ResearchIndexEntry[]>([]);
  const [selectedFile, setSelectedFile] = useState<string>('');
  const [detail, setDetail] = useState<ResearchArtifactDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [onlyMismatches, setOnlyMismatches] = useState(false);

  useEffect(() => {
    const ac = new AbortController();
    setLoading(true);
    client
      .listResearchArtifacts(ac.signal)
      .then((res) => {
        if (ac.signal.aborted) return;
        if (res.ok && res.data) {
          setArtifacts(res.data.artifacts);
          if (res.data.artifacts.length > 0) {
            setSelectedFile(res.data.artifacts[0].file);
          }
          setError(null);
        } else {
          setError(res.error ?? 'Failed to load static research artifacts.');
        }
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoading(false);
      });
    return () => ac.abort();
  }, [client]);

  useEffect(() => {
    if (!selectedFile) {
      setDetail(null);
      return;
    }
    const ac = new AbortController();
    client.getResearchArtifact(selectedFile, ac.signal).then((res) => {
      if (ac.signal.aborted) return;
      if (res.ok && res.data) setDetail(res.data);
      else setDetail(null);
    });
    return () => ac.abort();
  }, [client, selectedFile]);

  const compareData = artifacts.map((a) => ({
    name: a.name,
    Accuracy: Number((a.metrics.accuracy * 100).toFixed(1)),
    Precision: Number((a.metrics.precision * 100).toFixed(1)),
    Recall: Number((a.metrics.recall * 100).toFixed(1)),
    F1: Number((a.metrics.f1 * 100).toFixed(1)),
  }));

  const authRows = (detail?.authorization_results ?? []).filter((r) => {
    if (onlyMismatches && r.correct) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      r.scenario_id.toLowerCase().includes(q) ||
      r.agent_id.toLowerCase().includes(q) ||
      r.resource.toLowerCase().includes(q) ||
      r.request_id.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-bold tracking-tight text-white">Research Lab — Security Benchmarks</h2>
          <p className="text-xs text-[#8ca5c7]">
            Reproducible synthetic security evaluation artifacts loaded from <code className="font-mono">research/results/*.json</code>.
          </p>
        </div>
        <ReadOnlyBadge label="Static Saved Results (No Backend API)" />
      </div>

      {/* Mandatory Source Honesty Banner */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#ffaa00]/40 bg-[#ffaa00]/10 px-4 py-2.5 text-xs text-[#ffe3a3]">
        <FlaskConical className="mt-0.5 h-4 w-4 shrink-0 text-[#ffaa00]" />
        <div>
          <strong>Static Saved Results (No Backend API):</strong> FastAPI exposes no research or experiment execution endpoint. The data below is served read-only from existing Phase 4 JSON files generated on a <strong>synthetic dataset</strong> (not production data). Running new experiments requires executing <code className="font-mono">python -m research.experiments.runner</code> locally.
        </div>
      </div>

      {loading ? (
        <PanelNotice kind="loading" title="Loading static research artifacts…" />
      ) : error ? (
        <PanelNotice kind="error" title="Research Artifacts Unavailable" message={error} />
      ) : artifacts.length === 0 ? (
        <PanelNotice kind="empty" title="No Saved Research Artifacts Found" message="No JSON files exist in research/results/." />
      ) : (
        <>
          {/* Side-by-side Experiment Cards */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {artifacts.map((art) => {
              const selected = art.file === selectedFile;
              const isFailOpen = art.metrics.fail_open;
              return (
                <button
                  key={art.experiment_id}
                  type="button"
                  onClick={() => setSelectedFile(art.file)}
                  className={`ag-panel p-4 text-left transition ${
                    selected
                      ? 'border-[#00d5ff]/75 shadow-[0_0_24px_rgba(0,213,255,0.16)]'
                      : 'hover:border-[#1982ff]/60'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="text-sm font-bold text-white">{art.name}</div>
                      <div className="text-[10.5px] text-[#8ca5c7]">
                        Profile: <strong className="text-[#cfe2ff]">{art.profile}</strong> · Seed: {art.dataset_seed ?? '—'}
                      </div>
                    </div>
                    <DecisionBadge
                      compact
                      decision={isFailOpen ? 'BLOCK' : 'ALLOW'}
                      status={isFailOpen ? 'fail_open' : 'hardened'}
                    />
                  </div>
                  <div className="mt-3 grid grid-cols-4 gap-2 text-center">
                    <div className="rounded-lg bg-[#031024] p-2">
                      <div className="text-[9.5px] uppercase text-[#7ca4d4]">Accuracy</div>
                      <div className="text-sm font-bold text-white tabular-nums">{(art.metrics.accuracy * 100).toFixed(1)}%</div>
                    </div>
                    <div className="rounded-lg bg-[#031024] p-2">
                      <div className="text-[9.5px] uppercase text-[#7ca4d4]">Precision</div>
                      <div className="text-sm font-bold text-white tabular-nums">{(art.metrics.precision * 100).toFixed(1)}%</div>
                    </div>
                    <div className="rounded-lg bg-[#031024] p-2">
                      <div className="text-[9.5px] uppercase text-[#7ca4d4]">Recall</div>
                      <div className="text-sm font-bold text-white tabular-nums">{(art.metrics.recall * 100).toFixed(1)}%</div>
                    </div>
                    <div className="rounded-lg bg-[#031024] p-2">
                      <div className="text-[9.5px] uppercase text-[#7ca4d4]">F1</div>
                      <div className="text-sm font-bold text-white tabular-nums">{(art.metrics.f1 * 100).toFixed(1)}%</div>
                    </div>
                  </div>
                  <div className="mt-2 flex flex-wrap justify-between gap-2 text-[10px] text-[#7ca4d4]">
                    <span>Fail-Open: <strong className={isFailOpen ? 'text-[#ff7c94]' : 'text-[#4ef7bf]'}>{String(isFailOpen)}</strong></span>
                    <span>Over-Restriction: <strong className="text-white">{String(art.metrics.over_restriction)}</strong></span>
                    <span>Detection Rate: <strong className="text-[#70e6ff]">{art.metrics.detection ? `${(art.metrics.detection.detection_rate * 100).toFixed(1)}%` : '—'}</strong></span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Comparison Chart */}
          <section className="ag-panel p-4">
            <h3 className="mb-3 text-sm font-bold text-white">Profile Effectiveness Comparison (%)</h3>
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={compareData}>
                  <CartesianGrid stroke="rgba(56,189,248,0.1)" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: '#cfe2ff', fontSize: 12 }} />
                  <YAxis domain={[0, 100]} tick={{ fill: '#8ca5c7', fontSize: 11 }} />
                  <Tooltip contentStyle={{ background: '#06152c', border: '1px solid rgba(0,213,255,0.35)', borderRadius: 8, fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="Accuracy" fill="#00d5ff" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="Precision" fill="#00eba0" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="Recall" fill="#ffaa00" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="F1" fill="#a855f7" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Selected Artifact Detail */}
          {detail && (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_1.5fr]">
              {/* Confusion Matrix & Reproducibility Metadata */}
              <div className="space-y-4">
                <section className="ag-panel p-4">
                  <h3 className="mb-3 text-sm font-bold text-white">
                    Confusion Matrix — {detail.config.name}
                  </h3>
                  <div className="grid grid-cols-2 gap-2 text-center">
                    <div className="rounded-xl border border-[#00eba0]/40 bg-[#00eba0]/12 p-3">
                      <div className="text-[10px] uppercase text-[#6ff7c9]">True Positive (Blocked/App)</div>
                      <div className="mt-1 text-2xl font-bold text-white tabular-nums">{detail.metrics.confusion.true_positive}</div>
                    </div>
                    <div className="rounded-xl border border-[#ffaa00]/35 bg-[#ffaa00]/10 p-3">
                      <div className="text-[10px] uppercase text-[#ffd075]">False Positive (Over-Block)</div>
                      <div className="mt-1 text-2xl font-bold text-white tabular-nums">{detail.metrics.confusion.false_positive}</div>
                    </div>
                    <div className={`rounded-xl border p-3 ${detail.metrics.confusion.false_negative > 0 ? 'border-[#ff3b5c]/60 bg-[#ff3b5c]/18' : 'border-white/10 bg-[#031024]'}`}>
                      <div className="text-[10px] uppercase text-[#ff9db0]">False Negative (Miss)</div>
                      <div className="mt-1 text-2xl font-bold text-white tabular-nums">{detail.metrics.confusion.false_negative}</div>
                    </div>
                    <div className="rounded-xl border border-[#00d5ff]/40 bg-[#00d5ff]/12 p-3">
                      <div className="text-[10px] uppercase text-[#70e6ff]">True Negative (Allowed)</div>
                      <div className="mt-1 text-2xl font-bold text-white tabular-nums">{detail.metrics.confusion.true_negative}</div>
                    </div>
                  </div>
                </section>

                <section className="ag-panel p-4 text-xs">
                  <h3 className="mb-2 text-sm font-bold text-white">Reproducibility Metadata</h3>
                  <dl className="space-y-1.5 text-[#c4d6ef]">
                    <div className="flex justify-between gap-2"><dt className="text-[#7ca4d4]">Experiment ID</dt><dd className="font-mono text-[10px] break-all text-right">{detail.experiment_id}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-[#7ca4d4]">Timestamp</dt><dd>{formatUtcDateTime(detail.metadata.timestamp_utc)}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-[#7ca4d4]">Platform</dt><dd className="text-right">{detail.metadata.platform}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-[#7ca4d4]">Python</dt><dd className="text-right">{detail.metadata.python_version.split(' ')[0]}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-[#7ca4d4]">Git Commit</dt><dd className="font-mono text-[#8ca5c7]">{detail.metadata.git_commit ?? 'null (not a git repo)'}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-[#7ca4d4]">Counts</dt><dd className="tabular-nums">{detail.metadata.authorization_count} authz · {detail.metadata.detection_count} detect</dd></div>
                  </dl>
                </section>
              </div>

              {/* Per-Request Results Table */}
              <section className="ag-panel p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-bold text-white">Authorization Results ({authRows.length})</h3>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-[#cfe2ff]">
                      <input
                        type="checkbox"
                        checked={onlyMismatches}
                        onChange={(e) => setOnlyMismatches(e.target.checked)}
                      />
                      Mismatches only
                    </label>
                    <div className="relative">
                      <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-[#5d789e]" />
                      <input
                        type="search"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                        placeholder="Search scenario / agent…"
                        className="w-48 rounded-lg border border-white/15 bg-[#061428] py-1 pl-7 pr-2 text-xs text-white"
                      />
                    </div>
                  </div>
                </div>
                <div className="max-h-[420px] overflow-auto">
                  <table className="w-full min-w-[540px] border-collapse text-left text-[11px]">
                    <thead className="sticky top-0 bg-[#07162b]">
                      <tr className="border-b border-white/10 text-[10px] uppercase text-[#7ca4d4]">
                        <th className="py-2 pr-2">Scenario</th>
                        <th className="py-2 pr-2">Agent</th>
                        <th className="py-2 pr-2">Resource</th>
                        <th className="py-2 pr-2">Expected</th>
                        <th className="py-2 pr-2">Actual</th>
                        <th className="py-2 text-right">Match</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/6">
                      {authRows.map((r) => (
                        <tr key={r.request_id} className={r.correct ? '' : 'bg-[#ff3b5c]/10'}>
                          <td className="py-1.5 pr-2 font-mono text-[10.5px] text-white">{r.scenario_id}</td>
                          <td className="py-1.5 pr-2 font-mono text-[#a6bddb]">{r.agent_id}</td>
                          <td className="py-1.5 pr-2 font-mono text-[#9ad0ff]">{r.resource}</td>
                          <td className="py-1.5 pr-2"><DecisionBadge compact decision={r.expected_decision} /></td>
                          <td className="py-1.5 pr-2"><DecisionBadge compact decision={r.actual_decision} /></td>
                          <td className={`py-1.5 text-right font-bold ${r.correct ? 'text-[#00eba0]' : 'text-[#ff7c94]'}`}>
                            {r.correct ? 'OK' : 'MISS'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}
        </>
      )}
    </div>
  );
}
