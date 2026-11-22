import { useEffect, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { useLocation } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle,
  Copy,
  Key,
  Lock,
  Plugs,
  Plus,
  TerminalWindow,
  Trash,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { ApiKeyRecord } from '../../lib/types';
import { cn, formatDay } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import {
  Card,
  CardHeader,
  EmptyState,
  LockedNotice,
  PageHeader,
  StatCard,
} from '../../components/account/Cards';

function CopyButton({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }
  return (
    <Button variant="secondary" size="sm" onClick={() => void copy()}>
      {copied ? <CheckCircle className="h-3.5 w-3.5 text-emerald-600" weight="fill" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? 'Copied' : label}
    </Button>
  );
}

function CodeSample({ title, code }: { title: string; code: string }) {
  return (
    <div className="min-w-0 overflow-hidden rounded border border-line">
      <div className="flex items-center justify-between gap-3 border-b border-line bg-surface-soft/60 px-3.5 py-2">
        <p className="text-[0.8125rem] font-semibold text-ink">{title}</p>
        <CopyButton value={code} />
      </div>
      <pre className="max-h-64 overflow-auto bg-surface-soft px-3.5 py-3 text-[0.8125rem] leading-6 text-ink dark:bg-surface-soft">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function KeyUsage({ item, onRevoke, revoking }: { item: ApiKeyRecord; onRevoke: (id: string) => void; revoking: boolean }) {
  const percentage = item.monthly_limit
    ? Math.min(100, Math.round((item.used_this_month / item.monthly_limit) * 100))
    : 0;
  return (
    <div className="rounded border border-line bg-surface-soft/40 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded bg-surface text-muted">
            <Key className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="truncate text-[0.875rem] font-semibold text-ink">{item.name}</p>
              <span
                className={cn(
                  'rounded px-2 py-0.5 text-[0.75rem] font-medium',
                  item.active
                    ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300'
                    : 'bg-surface text-muted',
                )}
              >
                {item.active ? 'Active' : item.revoked_at ? 'Revoked' : 'Expired'}
              </span>
            </div>
            <p className="mt-0.5 font-mono text-[0.8125rem] text-muted">{item.masked}</p>
            <p className="mt-1 text-[0.8125rem] text-muted">
              Created {formatDay(item.created_at)} · Last used {item.last_used_at ? formatDay(item.last_used_at) : 'never'}
              {item.expires_at ? ` · Expires ${formatDay(item.expires_at)}` : ''}
            </p>
          </div>
        </div>
        {item.active ? (
          <Button
            variant="secondary"
            size="sm"
            disabled={revoking}
            onClick={() => {
              if (window.confirm('Revoke this key? Requests using it will stop immediately.')) {
                onRevoke(item.id);
              }
            }}
            className="text-red-700 hover:border-red-200 hover:bg-red-50 dark:text-red-300 dark:hover:border-red-500/30 dark:hover:bg-red-500/10"
          >
            <Trash className="h-3.5 w-3.5" />
            {revoking ? 'Revoking…' : 'Revoke'}
          </Button>
        ) : null}
      </div>
      <div className="mt-3">
        <div className="flex items-center justify-between gap-3 text-[0.8125rem] font-medium text-muted">
          <span>{item.used_this_month.toLocaleString()} used this month</span>
          <span>{item.remaining_this_month.toLocaleString()} remaining</span>
        </div>
        <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface">
          <div className="h-full rounded-full bg-brand-500" style={{ width: `${percentage}%` }} />
        </div>
      </div>
      <div className="mt-3 flex flex-wrap gap-1.5">
        {item.scopes.map((scope) => (
          <span
            key={scope}
            className="rounded border border-line bg-surface px-2 py-0.5 font-mono text-[0.75rem] text-muted"
          >
            {scope}
          </span>
        ))}
      </div>
    </div>
  );
}

export function ApiAccessPage() {
  const { account, refresh } = useAccount();
  const [keyName, setKeyName] = useState('');
  const [expiresInDays, setExpiresInDays] = useState('');
  const [secret, setSecret] = useState('');
  const [showAllKeys, setShowAllKeys] = useState(false);
  const [error, setError] = useState('');
  const location = useLocation();
  const keyLimit = 6;
  const visibleKeys = showAllKeys ? account.keys : account.keys.slice(0, keyLimit);
  const apiAccess = account.entitlements.api_access;
  const activeKeys = account.keys.filter((key) => key.active);
  const used = activeKeys.reduce((total, key) => total + key.used_this_month, 0);
  const limit = activeKeys.reduce((total, key) => total + key.monthly_limit, 0);
  const origin = window.location.origin;

  const createKey = useMutation({
    mutationFn: () =>
      api.createApiKey(
        keyName.trim() || 'Default key',
        expiresInDays ? Number(expiresInDays) : undefined,
      ),
    onSuccess: async (data) => {
      setSecret(data.secret);
      setKeyName('');
      setExpiresInDays('');
      setError('');
      await refresh();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not create the key.'),
  });

  const revokeKey = useMutation({
    mutationFn: (id: string) => api.revokeApiKey(id),
    onSuccess: async () => {
      setError('');
      await refresh();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not revoke the key.'),
  });

  useEffect(() => {
    if (location.hash !== '#mcp') return;
    const frame = window.requestAnimationFrame(() => {
      document.getElementById('mcp')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [location.hash]);

  const curl = `curl -X POST ${origin}/api/v1/verify \\
  -H "Authorization: Bearer vc_live_your_key" \\
  -H "Content-Type: application/json" \\
  -d '{"target":"https://example.com","profile":"web","authorized":true,"authorization_reference":"AUTH-123"}'`;
  const mcp = `claude mcp add vulncult \\
  --env VULNCULT_API_URL=${origin} \\
  --env VULNCULT_API_KEY=vc_live_your_key \\
  -- python3 /path/to/vulncult/mcp_server/server.py`;
  const python = `import os, requests

response = requests.post(
    f"{os.environ['VULNCULT_API_URL']}/api/v1/verify",
    headers={"Authorization": f"Bearer {os.environ['VULNCULT_API_KEY']}"},
    json={
        "target": "https://example.com",
        "profile": "web",
        "authorized": True,
        "authorization_reference": "AUTH-123",
    },
    timeout=120,
)
response.raise_for_status()
print(response.json()["id"])`;

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Integration', current: true },
        ]}
      />
      <PageHeader
        title="Integration"
        description="API keys, quotas, MCP server and REST examples."
      />

      {!apiAccess ? (
        <>
          <LockedNotice
            tone="warning"
            title="Business feature"
            body="API keys, 10,000 requests per month and the MCP server are included with Business. Free accounts cannot create keys."
          >
            <ButtonLink to="/checkout/business" size="sm">
              Unlock API access
              <ArrowRight className="h-3.5 w-3.5" />
            </ButtonLink>
          </LockedNotice>

          <Card className="p-5">
            <div className="grid gap-4 sm:grid-cols-3">
              {[
                ['Scoped keys', 'Assess and reports scopes with instant revocation.'],
                ['Usage visibility', 'Per-key monthly quotas and request history.'],
                ['MCP ready', 'Use the same tools from CI or Claude Code.'],
              ].map(([title, text]) => (
                <div key={title}>
                  <p className="text-[0.875rem] font-semibold text-ink">{title}</p>
                  <p className="mt-1 text-[0.8125rem] leading-5 text-muted">{text}</p>
                </div>
              ))}
            </div>
          </Card>
        </>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-3">
            <StatCard
              label="Active keys"
              value={activeKeys.length}
              detail={`of ${account.limits.max_keys} allowed`}
              icon={Key}
            />
            <StatCard label="Requests this month" value={used.toLocaleString()} detail="Across all active keys" icon={Plugs} />
            <StatCard label="Monthly allowance" value={limit.toLocaleString()} detail="Sum of per-key quotas" icon={TerminalWindow} />
          </div>

          <Card>
            <CardHeader
              icon={Key}
              title="API keys"
              description="Keys are shown once. Revocation takes effect immediately."
              action={
                <form
                  className="flex w-full gap-2 sm:w-auto"
                  onSubmit={(event) => {
                    event.preventDefault();
                    createKey.mutate();
                  }}
                >
                  <input
                    value={keyName}
                    onChange={(event) => setKeyName(event.target.value)}
                    placeholder="Key name"
                    aria-label="API key name"
                    className="h-9 w-full rounded border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10 sm:w-44"
                  />
                  <select
                    value={expiresInDays}
                    onChange={(event) => setExpiresInDays(event.target.value)}
                    aria-label="API key expiry"
                    className="h-9 rounded border border-line bg-surface px-2 text-[0.8125rem] font-medium text-ink outline-none focus:border-brand-400"
                  >
                    <option value="">No expiry</option>
                    <option value="30">30 days</option>
                    <option value="90">90 days</option>
                    <option value="365">365 days</option>
                  </select>
                  <Button type="submit" size="sm" disabled={createKey.isPending || activeKeys.length >= account.limits.max_keys}>
                    <Plus className="h-3.5 w-3.5" weight="bold" />
                    {createKey.isPending ? 'Creating…' : 'Create'}
                  </Button>
                </form>
              }
            />

            <div className="space-y-3 p-5">
              {secret ? (
                <div className="rounded border border-amber-200 bg-amber-50/60 p-4 dark:border-amber-500/25 dark:bg-amber-500/[0.08]">
                  <p className="flex items-center gap-2 text-[0.875rem] font-semibold text-amber-900 dark:text-amber-200">
                    <WarningCircle className="h-4 w-4" weight="fill" />
                    Copy this key now. It will not be shown again.
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <code className="min-w-0 flex-1 break-all rounded bg-surface px-3 py-2 font-mono text-[0.8125rem] text-ink dark:bg-black/20 dark:text-amber-100">
                      {secret}
                    </code>
                    <CopyButton value={secret} />
                    <Button variant="ghost" size="sm" onClick={() => setSecret('')}>
                      Dismiss
                    </Button>
                  </div>
                </div>
              ) : null}

              {error ? (
                <p
                  role="alert"
                  className="rounded border border-red-200 bg-red-50/60 px-3 py-2 text-[0.8125rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
                >
                  {error}
                </p>
              ) : null}

              {account.keys.length ? (
                <>
                  {visibleKeys.map((item) => (
                    <KeyUsage
                      key={item.id}
                      item={item}
                      onRevoke={(id) => revokeKey.mutate(id)}
                      revoking={revokeKey.isPending && revokeKey.variables === item.id}
                    />
                  ))}
                  {account.keys.length > keyLimit ? (
                    <button
                      type="button"
                      onClick={() => setShowAllKeys((value) => !value)}
                      className="w-full text-center text-[0.8125rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
                    >
                      {showAllKeys ? 'Show fewer keys' : `Show all ${account.keys.length} keys`}
                    </button>
                  ) : null}
                </>
              ) : (
                <div className="rounded border border-dashed border-line px-4 py-8 text-center">
                  <Key className="mx-auto h-5 w-5 text-muted" />
                  <p className="mt-2 text-[0.875rem] font-semibold text-ink">No API keys yet</p>
                  <p className="mt-1 text-[0.8125rem] text-muted">Create a key above to connect your workflow.</p>
                </div>
              )}
            </div>
          </Card>

          <div id="mcp">
            <Card>
              <CardHeader
                icon={Plugs}
                title="MCP server"
                description="Run assessments and pull reports directly from Claude Code."
              />
              <div className="space-y-4 p-5">
                <CodeSample title="Connect Claude Code" code={mcp} />
                <p className="text-[0.8125rem] leading-6 text-muted">
                  The MCP server exposes the same assessment and report tools as the REST API, with the
                  same authorization rules and safe-scan limits. Tool calls count against your monthly
                  API quota.
                </p>
              </div>
            </Card>
          </div>

          <Card>
            <CardHeader
              icon={TerminalWindow}
              title="REST quick start"
              description="Replace the placeholder key with a real one."
            />
            <div className="grid gap-4 p-5">
              <CodeSample title="Scan from the API" code={curl} />
              <CodeSample title="Python" code={python} />
            </div>
            <p className="border-t border-line px-5 py-3.5 text-[0.8125rem] leading-5 text-muted">
              Every scan requires <code className="font-mono text-ink">authorized=true</code> and a
              traceable authorization reference. Raw response evidence is never returned by the API
              or MCP tools.
            </p>
          </Card>
        </>
      )}
    </div>
  );
}
