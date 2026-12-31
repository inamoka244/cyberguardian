"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Bot, Plug, Save, ShieldCheck } from "lucide-react";
import type { AiProviders, Settings } from "@/lib/types";
import { describeError, proxySend } from "@/lib/api-client";
import { Button, FieldError, Input, Label, Pill, useToast } from "@/components/ui";
import { Switch } from "@/components/ui/extras";

type ProviderId = "ollama" | "openai_compatible" | "anthropic";

const PROVIDER_LABEL: Record<string, string> = { none: "None (AI disabled)", ollama: "Ollama (local)", openai_compatible: "OpenAI-compatible API", anthropic: "Anthropic" };

export function AiSettingsForm({ initial }: { initial: AiProviders }) {
  const router = useRouter();
  const { toast } = useToast();
  const [defaultProvider, setDefaultProvider] = useState<string>(initial.default_provider);
  const [ollamaUrl, setOllamaUrl] = useState(initial.providers.ollama.base_url);
  const [ollamaModel, setOllamaModel] = useState(initial.providers.ollama.model);
  const [openaiUrl, setOpenaiUrl] = useState(initial.providers.openai_compatible.base_url);
  const [openaiModel, setOpenaiModel] = useState(initial.providers.openai_compatible.model);
  const [openaiKey, setOpenaiKey] = useState("");
  const [anthropicModel, setAnthropicModel] = useState(initial.providers.anthropic.model);
  const [anthropicKey, setAnthropicKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tests, setTests] = useState<Record<string, { ok: boolean; detail: string; latency_ms: number | null }>>({});

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await proxySend<AiProviders>("PUT", "/settings/ai", {
        default_provider: defaultProvider,
        ollama_base_url: ollamaUrl || undefined,
        ollama_model: ollamaModel || undefined,
        openai_base_url: openaiUrl || undefined,
        openai_model: openaiModel || undefined,
        openai_api_key: openaiKey.trim() || undefined,
        anthropic_model: anthropicModel || undefined,
        anthropic_api_key: anthropicKey.trim() || undefined,
      });
      setOpenaiKey("");
      setAnthropicKey("");
      toast({ title: "AI settings saved", description: "Keys are stored encrypted on this server and never shown again.", tone: "success" });
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function test(provider: ProviderId) {
    setTests((t) => ({ ...t, [provider]: { ok: false, detail: "Testing…", latency_ms: null } }));
    try {
      const r = await proxySend<{ ok: boolean; detail: string; latency_ms: number | null }>("POST", "/ai/test", { provider });
      setTests((t) => ({ ...t, [provider]: r }));
    } catch (err) {
      setTests((t) => ({ ...t, [provider]: { ok: false, detail: describeError(err), latency_ms: null } }));
    }
  }

  return (
    <form onSubmit={save} className="space-y-5" noValidate>
      <div>
        <Label htmlFor="default-provider" hint="Keys are stored encrypted on this server and never sent to the browser. Switch providers at any time.">Default provider</Label>
        <select id="default-provider" value={defaultProvider} onChange={(e) => setDefaultProvider(e.target.value)} className="h-9 w-full rounded-lg border border-line bg-canvas px-3 text-sm text-ink focus:border-accent focus:outline-none">
          {Object.entries(PROVIDER_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>

      <fieldset className="space-y-3 rounded-lg border border-line p-4">
        <legend className="px-1 text-sm font-medium text-ink">Ollama (local)</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <div><Label htmlFor="ollama-url">Base URL</Label><Input id="ollama-url" value={ollamaUrl} onChange={(e) => setOllamaUrl(e.target.value)} placeholder="http://127.0.0.1:11434" /></div>
          <div><Label htmlFor="ollama-model">Model</Label><Input id="ollama-model" value={ollamaModel} onChange={(e) => setOllamaModel(e.target.value)} placeholder="llama3.1:8b" /></div>
        </div>
        <TestLine result={tests.ollama} onTest={() => test("ollama")} />
      </fieldset>

      <fieldset className="space-y-3 rounded-lg border border-line p-4">
        <legend className="px-1 text-sm font-medium text-ink">OpenAI-compatible API</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <div><Label htmlFor="openai-url">Base URL</Label><Input id="openai-url" value={openaiUrl} onChange={(e) => setOpenaiUrl(e.target.value)} placeholder="https://api.openai.com/v1" /></div>
          <div><Label htmlFor="openai-model">Model</Label><Input id="openai-model" value={openaiModel} onChange={(e) => setOpenaiModel(e.target.value)} placeholder="gpt-4o-mini" /></div>
        </div>
        <div>
          <Label htmlFor="openai-key" hint={initial.providers.openai_compatible.api_key_set ? "A key is stored. Leave empty to keep it." : "No key stored yet."}>API key {initial.providers.openai_compatible.api_key_set ? <Pill tone="success">Set</Pill> : null}</Label>
          <Input id="openai-key" type="password" value={openaiKey} onChange={(e) => setOpenaiKey(e.target.value)} autoComplete="off" placeholder="sk-…" />
        </div>
        <TestLine result={tests.openai_compatible} onTest={() => test("openai_compatible")} />
      </fieldset>

      <fieldset className="space-y-3 rounded-lg border border-line p-4">
        <legend className="px-1 text-sm font-medium text-ink">Anthropic</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <div><Label htmlFor="anthropic-model">Model</Label><Input id="anthropic-model" value={anthropicModel} onChange={(e) => setAnthropicModel(e.target.value)} placeholder="claude-sonnet-4-5" /></div>
          <div>
            <Label htmlFor="anthropic-key" hint={initial.providers.anthropic.api_key_set ? "A key is stored. Leave empty to keep it." : "No key stored yet."}>API key {initial.providers.anthropic.api_key_set ? <Pill tone="success">Set</Pill> : null}</Label>
            <Input id="anthropic-key" type="password" value={anthropicKey} onChange={(e) => setAnthropicKey(e.target.value)} autoComplete="off" placeholder="sk-ant-…" />
          </div>
        </div>
        <TestLine result={tests.anthropic} onTest={() => test("anthropic")} />
      </fieldset>

      {error ? <FieldError>{error}</FieldError> : null}
      <div className="flex items-center gap-3">
        <Button type="submit" loading={busy}><Save aria-hidden /> Save AI settings</Button>
        <span className="inline-flex items-center gap-1 text-xs text-ink-muted"><Bot className="h-3.5 w-3.5" aria-hidden /> Findings are redacted before they reach any provider.</span>
      </div>
    </form>
  );
}

function TestLine({ result, onTest }: { result?: { ok: boolean; detail: string; latency_ms: number | null }; onTest: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <Button type="button" size="sm" variant="outline" onClick={onTest}><Plug aria-hidden /> Test connection</Button>
      {result ? (
        <span className={result.ok ? "text-emerald-300" : "text-rose-300"}>
          {result.ok ? "Connected" : "Failed"} · {result.detail}{result.latency_ms !== null ? ` · ${result.latency_ms} ms` : ""}
        </span>
      ) : null}
    </div>
  );
}

export function RemediationSettingsForm({ initial }: { initial: Settings["remediation"] }) {
  const router = useRouter();
  const { toast } = useToast();
  const [enabled, setEnabled] = useState(initial.enabled);
  const [maxRisk, setMaxRisk] = useState<string>(initial.max_risk);
  const [allowReboot, setAllowReboot] = useState(initial.allow_reboot_requiring);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await proxySend("PUT", "/settings/remediation", { enabled, max_risk: maxRisk, allow_reboot_requiring: allowReboot });
      toast({ title: "Remediation policy saved", tone: "success" });
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={save} className="space-y-4" noValidate>
      <div className="flex items-center justify-between gap-4 rounded-lg border border-line p-4">
        <div>
          <div className="text-sm font-medium text-ink">Allow remediation on this server</div>
          <p className="text-xs text-ink-muted">Off by default. Even when enabled, each device must opt in and every job needs an approved preview.</p>
        </div>
        <Switch checked={enabled} onChange={setEnabled} label="Allow remediation on this server" />
      </div>
      <div>
        <Label htmlFor="max-risk" hint="Actions above this risk level are denied by policy.">Maximum risk</Label>
        <select id="max-risk" value={maxRisk} onChange={(e) => setMaxRisk(e.target.value)} className="h-9 w-full rounded-lg border border-line bg-canvas px-3 text-sm text-ink focus:border-accent focus:outline-none">
          <option value="low">Low only</option>
          <option value="medium">Low and medium</option>
          <option value="high">Low, medium and high</option>
        </select>
      </div>
      <label className="flex items-center gap-3 text-sm">
        <Switch checked={allowReboot} onChange={setAllowReboot} label="Allow actions that may require a restart" />
        <span>Allow actions that may require a restart</span>
      </label>
      {error ? <FieldError>{error}</FieldError> : null}
      <div className="flex items-center gap-3">
        <Button type="submit" loading={busy}><ShieldCheck aria-hidden /> Save remediation policy</Button>
      </div>
    </form>
  );
}
