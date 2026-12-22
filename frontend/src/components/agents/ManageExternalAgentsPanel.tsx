import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  KeyRound,
  Link2,
  Lock,
  Plus,
  RefreshCw,
  ShieldOff,
} from 'lucide-react';
import type { AgentGuardClient } from '../../api/client';
import type { ExternalAdapterInfo, ExternalOrganizationSummary } from '../../types/api';

interface CardFeedback {
  kind: 'success' | 'error';
  text: string;
}

const INPUT_CLASS =
  'w-full rounded-lg border border-white/15 bg-[#041022] px-3 py-1.5 text-xs text-white placeholder-[#627e9e] focus:border-[#00d5ff] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50';
const LABEL_CLASS = 'mb-1 block text-[11px] font-medium text-[#b4c8e2]';

export function ManageExternalAgentsPanel({
  client,
  adminKeySet,
  selectedOrgId,
  organizations,
  adapters,
  onOpenSettings,
  onSelectOrg,
  onRefresh,
}: {
  client: AgentGuardClient;
  adminKeySet: boolean;
  selectedOrgId: string;
  organizations: ExternalOrganizationSummary[];
  adapters: ExternalAdapterInfo[];
  onOpenSettings: () => void;
  onSelectOrg: (orgId: string) => void;
  onRefresh: () => Promise<void>;
}) {
  const initialOrg = selectedOrgId || organizations[0]?.organization_id || '';

  // 1. Register Organization
  const [orgId, setOrgId] = useState('');
  const [orgName, setOrgName] = useState('');
  const [orgBusy, setOrgBusy] = useState(false);
  const [orgMsg, setOrgMsg] = useState<CardFeedback | null>(null);

  // 2. Register External Agent
  const [regOrgId, setRegOrgId] = useState(initialOrg);
  const [regAgentId, setRegAgentId] = useState('');
  const [regName, setRegName] = useState('');
  const [regRole, setRegRole] = useState('external_agent');
  const [regTools, setRegTools] = useState<string[]>([]);
  const [regCred, setRegCred] = useState('');
  const [regBusy, setRegBusy] = useState(false);
  const [regMsg, setRegMsg] = useState<CardFeedback | null>(null);

  // 3. Connect External Agent
  const [connOrgId, setConnOrgId] = useState(initialOrg);
  const [connAgentId, setConnAgentId] = useState('');
  const [connToken, setConnToken] = useState('');
  const [connBusy, setConnBusy] = useState(false);
  const [connMsg, setConnMsg] = useState<CardFeedback | null>(null);

  // 4. Revoke Agent
  const [revOrgId, setRevOrgId] = useState(initialOrg);
  const [revAgentId, setRevAgentId] = useState('');
  const [revBusy, setRevBusy] = useState(false);
  const [revMsg, setRevMsg] = useState<CardFeedback | null>(null);

  // 5. Rotate Credential
  const [rotOrgId, setRotOrgId] = useState(initialOrg);
  const [rotAgentId, setRotAgentId] = useState('');
  const [rotCred, setRotCred] = useState('');
  const [rotBusy, setRotBusy] = useState(false);
  const [rotMsg, setRotMsg] = useState<CardFeedback | null>(null);

  const toggleTool = (toolName: string) => {
    setRegTools((prev) =>
      prev.includes(toolName) ? prev.filter((t) => t !== toolName) : [...prev, toolName],
    );
  };

  const handleRegisterOrg = async (e: FormEvent) => {
    e.preventDefault();
    const id = orgId.trim();
    const name = orgName.trim();
    if (!id || !name) {
      setOrgMsg({ kind: 'error', text: 'Organization ID and Name are required.' });
      return;
    }
    setOrgBusy(true);
    setOrgMsg(null);
    const res = await client.registerExternalOrganization({ organization_id: id, name });
    setOrgBusy(false);
    if (res.ok && res.data) {
      const createdId = res.data.organization_id;
      setOrgMsg({
        kind: 'success',
        text: `Organization '${createdId}' registered and saved.`,
      });
      setOrgId('');
      setOrgName('');
      setRegOrgId(createdId);
      setConnOrgId(createdId);
      setRevOrgId(createdId);
      setRotOrgId(createdId);
      onSelectOrg(createdId);
      void onRefresh();
    } else {
      setOrgMsg({
        kind: 'error',
        text: `${res.status ? `HTTP ${res.status}: ` : ''}${res.error ?? 'Failed to register organization.'}`,
      });
    }
  };

  const handleRegisterAgent = async (e: FormEvent) => {
    e.preventDefault();
    const oId = regOrgId.trim();
    const aId = regAgentId.trim();
    const name = regName.trim();
    const role = regRole.trim() || 'external_agent';
    const cred = regCred.trim();
    if (!oId || !aId || !name) {
      setRegMsg({ kind: 'error', text: 'Organization ID, Agent ID, and Display Name are required.' });
      return;
    }
    if (cred.length < 8) {
      setRegMsg({ kind: 'error', text: 'Integration credential must be at least 8 characters.' });
      return;
    }
    setRegBusy(true);
    setRegMsg(null);
    const res = await client.registerExternalAgent({
      organization_id: oId,
      agent_id: aId,
      name,
      role,
      allowed_tools: regTools,
      credential: cred,
    });
    setRegBusy(false);
    if (res.ok && res.data) {
      const createdAgent = res.data.agent_id;
      setRegMsg({
        kind: 'success',
        text: `Agent '${createdAgent}' registered (status: ${res.data.connection_status ?? 'registered'}). Complete Step 3 to activate.`,
      });
      setRegCred('');
      setRegAgentId('');
      setRegName('');
      setConnOrgId(oId);
      setConnAgentId(createdAgent);
      setRevOrgId(oId);
      setRevAgentId(createdAgent);
      setRotOrgId(oId);
      setRotAgentId(createdAgent);
      onSelectOrg(oId);
      void onRefresh();
    } else {
      setRegMsg({
        kind: 'error',
        text: `${res.status ? `HTTP ${res.status}: ` : ''}${res.error ?? 'Failed to register agent.'}`,
      });
    }
  };

  const handleConnectAgent = async (e: FormEvent) => {
    e.preventDefault();
    const oId = connOrgId.trim();
    const aId = connAgentId.trim();
    const token = connToken.trim();
    if (!oId || !aId || !token) {
      setConnMsg({ kind: 'error', text: 'Organization ID, Agent ID, and External Token are required.' });
      return;
    }
    setConnBusy(true);
    setConnMsg(null);
    const res = await client.connectExternalAgent(
      { organization_id: oId, agent_id: aId },
      token,
    );
    setConnBusy(false);
    if (res.ok && res.data) {
      setConnMsg({
        kind: 'success',
        text: `Connected '${res.data.agent_id}' in '${oId}' (status: ${res.data.connection_status ?? 'active'}).`,
      });
      setConnToken('');
      onSelectOrg(oId);
      void onRefresh();
    } else {
      setConnMsg({
        kind: 'error',
        text: `${res.status ? `HTTP ${res.status}: ` : ''}${res.error ?? 'Authentication failed.'}`,
      });
    }
  };

  const handleRevokeAgent = async (e: FormEvent) => {
    e.preventDefault();
    const oId = revOrgId.trim();
    const aId = revAgentId.trim();
    if (!oId || !aId) {
      setRevMsg({ kind: 'error', text: 'Organization ID and Agent ID are required.' });
      return;
    }
    setRevBusy(true);
    setRevMsg(null);
    const res = await client.revokeExternalAgent({ organization_id: oId, agent_id: aId });
    setRevBusy(false);
    if (res.ok && res.data) {
      setRevMsg({
        kind: 'success',
        text: `Revoked '${res.data.agent_id}' (status: ${res.data.connection_status ?? 'revoked'}).`,
      });
      void onRefresh();
    } else {
      setRevMsg({
        kind: 'error',
        text: `${res.status ? `HTTP ${res.status}: ` : ''}${res.error ?? 'Failed to revoke agent.'}`,
      });
    }
  };

  const handleRotateCredential = async (e: FormEvent) => {
    e.preventDefault();
    const oId = rotOrgId.trim();
    const aId = rotAgentId.trim();
    const cred = rotCred.trim();
    if (!oId || !aId) {
      setRotMsg({ kind: 'error', text: 'Organization ID and Agent ID are required.' });
      return;
    }
    if (cred.length < 8) {
      setRotMsg({ kind: 'error', text: 'New credential must be at least 8 characters.' });
      return;
    }
    setRotBusy(true);
    setRotMsg(null);
    const res = await client.rotateExternalAgentCredential({
      organization_id: oId,
      agent_id: aId,
      credential: cred,
    });
    setRotBusy(false);
    if (res.ok && res.data) {
      setRotMsg({
        kind: 'success',
        text: `Credential rotated for '${res.data.agent_id}'. Re-authenticate in Step 3 using the new token.`,
      });
      setRotCred('');
      void onRefresh();
    } else {
      setRotMsg({
        kind: 'error',
        text: `${res.status ? `HTTP ${res.status}: ` : ''}${res.error ?? 'Failed to rotate credential.'}`,
      });
    }
  };

  const renderFeedback = (msg: CardFeedback | null) => {
    if (!msg) return null;
    const isOk = msg.kind === 'success';
    return (
      <div
        role="status"
        className={`mt-2.5 flex items-start gap-2 rounded-lg border px-2.5 py-2 text-[11px] ${
          isOk
            ? 'border-[#00eba0]/40 bg-[#00eba0]/12 text-[#a3ffdf]'
            : 'border-[#ff3b5c]/40 bg-[#ff3b5c]/12 text-[#ffd1da]'
        }`}
      >
        {isOk ? (
          <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#00eba0]" />
        ) : (
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#ff5c77]" />
        )}
        <span className="break-words">{msg.text}</span>
      </div>
    );
  };

  return (
    <div className="space-y-4">
      {/* Security & Key Banner */}
      <div
        className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-3 text-xs ${
          adminKeySet
            ? 'border-[#a855f7]/40 bg-[#a855f7]/10 text-[#e9d5ff]'
            : 'border-[#ffaa00]/45 bg-[#ffaa00]/10 text-[#ffe3a3]'
        }`}
      >
        <div className="flex items-start gap-2.5">
          {adminKeySet ? (
            <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-[#c084fc]" />
          ) : (
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#ffaa00]" />
          )}
          <div>
            <div className="font-semibold text-white">
              {adminKeySet
                ? 'Admin Key Active — External Control Plane Ready'
                : 'Admin Key Required for Registration, Revocation & Credential Rotation'}
            </div>
            <p className="mt-0.5 text-[11px] opacity-90">
              Credentials stay strictly in session memory (never saved to browser storage).
              Server-side tool adapters remain code-managed in the backend for security.
            </p>
          </div>
        </div>
        {!adminKeySet && (
          <button
            type="button"
            onClick={onOpenSettings}
            className="rounded-lg border border-[#ffaa00]/50 bg-[#ffaa00]/18 px-3 py-1.5 text-xs font-semibold text-[#ffe3a3] hover:bg-[#ffaa00]/28"
          >
            Open Settings
          </button>
        )}
      </div>

      {/* Existing org autocomplete helper */}
      {organizations.length > 0 && (
        <datalist id="ag-external-org-ids">
          {organizations.map((org) => (
            <option key={org.organization_id} value={org.organization_id}>
              {org.name}
            </option>
          ))}
        </datalist>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* 1. Register External Organization */}
        <form onSubmit={handleRegisterOrg} className="ag-panel border-[#a855f7]/30 p-4">
          <div className="mb-3 flex items-center gap-2">
            <Building2 className="h-4 w-4 text-[#c084fc]" />
            <h3 className="text-sm font-bold text-white">1. Register External Organization</h3>
          </div>
          <div className="space-y-2.5">
            <div>
              <label htmlFor="ag-org-id" className={LABEL_CLASS}>Organization ID</label>
              <input
                id="ag-org-id"
                type="text"
                value={orgId}
                onChange={(e) => setOrgId(e.target.value)}
                placeholder="e.g. acme-finops"
                disabled={!adminKeySet || orgBusy}
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label htmlFor="ag-org-name" className={LABEL_CLASS}>Organization Name</label>
              <input
                id="ag-org-name"
                type="text"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="e.g. Acme FinOps Corp"
                disabled={!adminKeySet || orgBusy}
                className={INPUT_CLASS}
              />
            </div>
            <button
              type="submit"
              disabled={!adminKeySet || orgBusy}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#7c3aed] px-3 py-2 text-xs font-semibold text-white hover:bg-[#8b5cf6] disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Plus className="h-3.5 w-3.5" />
              {orgBusy ? 'Registering…' : 'Register Organization'}
            </button>
          </div>
          {renderFeedback(orgMsg)}
        </form>

        {/* 2. Register External Agent */}
        <form onSubmit={handleRegisterAgent} className="ag-panel border-[#a855f7]/30 p-4">
          <div className="mb-3 flex items-center gap-2">
            <Plus className="h-4 w-4 text-[#00d5ff]" />
            <h3 className="text-sm font-bold text-white">2. Register External AI Agent</h3>
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div>
              <label htmlFor="ag-reg-org" className={LABEL_CLASS}>Organization ID</label>
              <input
                id="ag-reg-org"
                list="ag-external-org-ids"
                type="text"
                value={regOrgId}
                onChange={(e) => setRegOrgId(e.target.value)}
                placeholder="e.g. acme-finops"
                disabled={!adminKeySet || regBusy}
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label htmlFor="ag-reg-id" className={LABEL_CLASS}>Agent ID</label>
              <input
                id="ag-reg-id"
                type="text"
                value={regAgentId}
                onChange={(e) => setRegAgentId(e.target.value)}
                placeholder="e.g. invoice-bot-1"
                disabled={!adminKeySet || regBusy}
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label htmlFor="ag-reg-name" className={LABEL_CLASS}>Display Name</label>
              <input
                id="ag-reg-name"
                type="text"
                value={regName}
                onChange={(e) => setRegName(e.target.value)}
                placeholder="e.g. Invoice Verifier"
                disabled={!adminKeySet || regBusy}
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label htmlFor="ag-reg-role" className={LABEL_CLASS}>Role</label>
              <input
                id="ag-reg-role"
                type="text"
                value={regRole}
                onChange={(e) => setRegRole(e.target.value)}
                placeholder="external_agent"
                disabled={!adminKeySet || regBusy}
                className={INPUT_CLASS}
              />
            </div>
          </div>

          <div className="mt-2.5">
            <span className={LABEL_CLASS}>Allowed Server-Side Tool Adapters</span>
            {adapters.length === 0 ? (
              <p className="text-[11px] text-[#6f89ab]">No server tool adapters loaded.</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {adapters.map((ad) => {
                  const checked = regTools.includes(ad.tool_name);
                  return (
                    <label
                      key={ad.tool_name}
                      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[10.5px] ${
                        checked
                          ? 'border-[#00d5ff]/60 bg-[#00d5ff]/18 text-[#9cf0ff]'
                          : 'border-white/12 bg-[#041022] text-[#8ca5c7]'
                      } ${!adminKeySet || regBusy ? 'cursor-not-allowed opacity-50' : ''}`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!adminKeySet || regBusy}
                        onChange={() => toggleTool(ad.tool_name)}
                        className="accent-[#00d5ff]"
                      />
                      {ad.tool_name}
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          <div className="mt-2.5">
            <label htmlFor="ag-reg-cred" className={LABEL_CLASS}>Integration Credential (min 8 chars)</label>
            <input
              id="ag-reg-cred"
              type="password"
              autoComplete="new-password"
              value={regCred}
              onChange={(e) => setRegCred(e.target.value)}
              placeholder="Secret token hashed server-side"
              disabled={!adminKeySet || regBusy}
              className={INPUT_CLASS}
            />
          </div>

          <button
            type="submit"
            disabled={!adminKeySet || regBusy}
            className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#1677ff] px-3 py-2 text-xs font-semibold text-white hover:bg-[#2b84ff] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Plus className="h-3.5 w-3.5" />
            {regBusy ? 'Registering…' : 'Register AI Agent'}
          </button>
          {renderFeedback(regMsg)}
        </form>

        {/* 3. Authenticate & Connect Agent */}
        <form onSubmit={handleConnectAgent} className="ag-panel border-[#00eba0]/30 p-4">
          <div className="mb-3 flex items-center gap-2">
            <Link2 className="h-4 w-4 text-[#00eba0]" />
            <h3 className="text-sm font-bold text-white">3. Authenticate &amp; Connect Agent</h3>
          </div>
          <p className="mb-2.5 text-[11px] text-[#8ca5c7]">
            Uses the agent&apos;s own <code className="font-mono text-[#70e6ff]">X-External-Token</code> (does not require Admin Key).
          </p>
          <div className="space-y-2.5">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div>
                <label htmlFor="ag-conn-org" className={LABEL_CLASS}>Organization ID</label>
                <input
                  id="ag-conn-org"
                  list="ag-external-org-ids"
                  type="text"
                  value={connOrgId}
                  onChange={(e) => setConnOrgId(e.target.value)}
                  placeholder="e.g. acme-finops"
                  disabled={connBusy}
                  className={INPUT_CLASS}
                />
              </div>
              <div>
                <label htmlFor="ag-conn-agent" className={LABEL_CLASS}>Agent ID</label>
                <input
                  id="ag-conn-agent"
                  type="text"
                  value={connAgentId}
                  onChange={(e) => setConnAgentId(e.target.value)}
                  placeholder="e.g. invoice-bot-1"
                  disabled={connBusy}
                  className={INPUT_CLASS}
                />
              </div>
            </div>
            <div>
              <label htmlFor="ag-conn-token" className={LABEL_CLASS}>External Token</label>
              <input
                id="ag-conn-token"
                type="password"
                autoComplete="off"
                value={connToken}
                onChange={(e) => setConnToken(e.target.value)}
                placeholder="Agent credential from Step 2"
                disabled={connBusy}
                className={INPUT_CLASS}
              />
            </div>
            <button
              type="submit"
              disabled={connBusy}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#059669] px-3 py-2 text-xs font-semibold text-white hover:bg-[#10b981] disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Link2 className="h-3.5 w-3.5" />
              {connBusy ? 'Connecting…' : 'Authenticate & Connect'}
            </button>
          </div>
          {renderFeedback(connMsg)}
        </form>

        {/* 4 & 5. Revoke & Rotate stacked cleanly */}
        <div className="space-y-4">
          <form onSubmit={handleRevokeAgent} className="ag-panel border-[#ff3b5c]/30 p-4">
            <div className="mb-3 flex items-center gap-2">
              <ShieldOff className="h-4 w-4 text-[#ff5c77]" />
              <h3 className="text-sm font-bold text-white">4. Revoke / Disconnect Agent</h3>
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div>
                <label htmlFor="ag-rev-org" className={LABEL_CLASS}>Organization ID</label>
                <input
                  id="ag-rev-org"
                  list="ag-external-org-ids"
                  type="text"
                  value={revOrgId}
                  onChange={(e) => setRevOrgId(e.target.value)}
                  placeholder="e.g. acme-finops"
                  disabled={!adminKeySet || revBusy}
                  className={INPUT_CLASS}
                />
              </div>
              <div>
                <label htmlFor="ag-rev-agent" className={LABEL_CLASS}>Agent ID</label>
                <input
                  id="ag-rev-agent"
                  type="text"
                  value={revAgentId}
                  onChange={(e) => setRevAgentId(e.target.value)}
                  placeholder="e.g. invoice-bot-1"
                  disabled={!adminKeySet || revBusy}
                  className={INPUT_CLASS}
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={!adminKeySet || revBusy}
              className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#ff3b5c]/50 bg-[#ff3b5c]/20 px-3 py-2 text-xs font-semibold text-[#ffd1da] hover:bg-[#ff3b5c]/32 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <ShieldOff className="h-3.5 w-3.5" />
              {revBusy ? 'Revoking…' : 'Revoke Agent'}
            </button>
            {renderFeedback(revMsg)}
          </form>

          <form onSubmit={handleRotateCredential} className="ag-panel border-[#ffaa00]/30 p-4">
            <div className="mb-3 flex items-center gap-2">
              <RefreshCw className="h-4 w-4 text-[#ffaa00]" />
              <h3 className="text-sm font-bold text-white">5. Rotate Agent Credential</h3>
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div>
                <label htmlFor="ag-rot-org" className={LABEL_CLASS}>Organization ID</label>
                <input
                  id="ag-rot-org"
                  list="ag-external-org-ids"
                  type="text"
                  value={rotOrgId}
                  onChange={(e) => setRotOrgId(e.target.value)}
                  placeholder="e.g. acme-finops"
                  disabled={!adminKeySet || rotBusy}
                  className={INPUT_CLASS}
                />
              </div>
              <div>
                <label htmlFor="ag-rot-agent" className={LABEL_CLASS}>Agent ID</label>
                <input
                  id="ag-rot-agent"
                  type="text"
                  value={rotAgentId}
                  onChange={(e) => setRotAgentId(e.target.value)}
                  placeholder="e.g. invoice-bot-1"
                  disabled={!adminKeySet || rotBusy}
                  className={INPUT_CLASS}
                />
              </div>
            </div>
            <div className="mt-2.5">
              <label htmlFor="ag-rot-cred" className={LABEL_CLASS}>New Credential (min 8 chars)</label>
              <input
                id="ag-rot-cred"
                type="password"
                autoComplete="new-password"
                value={rotCred}
                onChange={(e) => setRotCred(e.target.value)}
                placeholder="New replacement credential"
                disabled={!adminKeySet || rotBusy}
                className={INPUT_CLASS}
              />
            </div>
            <button
              type="submit"
              disabled={!adminKeySet || rotBusy}
              className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#ffaa00]/50 bg-[#ffaa00]/18 px-3 py-2 text-xs font-semibold text-[#ffe3a3] hover:bg-[#ffaa00]/28 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              {rotBusy ? 'Rotating…' : 'Rotate Credential'}
            </button>
            {renderFeedback(rotMsg)}
          </form>
        </div>
      </div>
    </div>
  );
}
