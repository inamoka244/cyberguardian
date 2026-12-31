"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Bot, Send, Trash2, User } from "lucide-react";
import type { AiAnswer, Conversation, Scan } from "@/lib/types";
import { describeError, proxySend } from "@/lib/api-client";
import { Button, Pill, Textarea, useToast } from "@/components/ui";

type Message = { role: "system" | "user" | "assistant"; content: string };

const QUICK_PROMPTS = ["What should I fix first?", "Explain my most severe finding in plain language", "Summarize the latest scan", "Which findings have an automated fix?"];

/** Conversational assistant. All answers come from the server, grounded in stored findings. */
export function AssistantWorkspace({ initialConversations, scans, configured, provider }: { initialConversations: Conversation[]; scans: Scan[]; configured: boolean; provider: string }) {
  const router = useRouter();
  const { toast } = useToast();
  const [conversations, setConversations] = useState(initialConversations);
  const [activeId, setActiveId] = useState<string | null>(initialConversations[0]?.id ?? null);
  const [messages, setMessages] = useState<Message[]>(initialConversations[0]?.messages ?? []);
  const [question, setQuestion] = useState("");
  const [contextKind, setContextKind] = useState<"none" | "scan">("none");
  const [scanId, setScanId] = useState("");
  const [lastAnswer, setLastAnswer] = useState<AiAnswer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const bottom = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottom.current?.scrollIntoView({ block: "end" });
  }, [messages, busy]);

  function selectConversation(id: string) {
    const known = conversations.find((c) => c.id === id);
    if (!known) return;
    setActiveId(id);
    setMessages(known.messages);
    setLastAnswer(null);
    setError(null);
  }

  async function newConversation() {
    const c = await proxySend<Conversation>("POST", "/ai/conversations");
    setConversations((prev) => [c, ...prev]);
    setActiveId(c.id);
    setMessages(c.messages);
    setLastAnswer(null);
    setError(null);
  }

  async function ask(text: string) {
    const q = text.trim();
    if (!q || busy) return;
    setQuestion("");
    setError(null);
    setMessages((m) => [...m, { role: "user", content: q }]);
    setBusy(true);
    try {
      const answer = await proxySend<AiAnswer>("POST", "/ai/chat", {
        question: q,
        conversation_id: activeId,
        scan_id: contextKind === "scan" && scanId ? scanId : null,
      });
      setLastAnswer(answer);
      setMessages((m) => [...m, { role: "assistant", content: answer.answer }]);
      if (answer.conversation_id && answer.conversation_id !== activeId) setActiveId(answer.conversation_id);
      router.refresh();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function removeConversation(id: string) {
    try {
      await proxySend<void>("DELETE", `/ai/conversations/${id}`);
      const remaining = conversations.filter((c) => c.id !== id);
      setConversations(remaining);
      setActiveId(remaining[0]?.id ?? null);
      setMessages(remaining[0]?.messages ?? []);
      setLastAnswer(null);
      router.refresh();
    } catch (err) {
      toast({ title: "Could not delete conversation", description: describeError(err), tone: "error" });
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
      <aside className="flex flex-col rounded-panel border border-line bg-surface">
        <div className="border-b border-line p-3">
          <Button size="sm" className="w-full" onClick={newConversation}>New conversation</Button>
        </div>
        <ul className="max-h-[520px] overflow-y-auto p-2 text-sm">
          {conversations.length === 0 ? <li className="px-2 py-3 text-xs text-ink-muted">No conversations yet.</li> : null}
          {conversations.map((c) => (
            <li key={c.id} className={`group flex items-center justify-between rounded-lg px-2 py-1.5 ${c.id === activeId ? "bg-surface-3 text-white" : "text-ink-muted hover:bg-surface-2 hover:text-ink"}`}>
              <button type="button" className="min-w-0 flex-1 truncate text-left" onClick={() => selectConversation(c.id)}>{c.title || "New conversation"}</button>
              <button type="button" className="ml-1 rounded p-1 text-ink-subtle opacity-0 hover:text-rose-300 group-hover:opacity-100" aria-label={`Delete conversation ${c.title}`} onClick={() => removeConversation(c.id)}>
                <Trash2 className="h-3.5 w-3.5" aria-hidden />
              </button>
            </li>
          ))}
        </ul>
        <div className="border-t border-line p-3 text-[11px] text-ink-muted">
          Conversations are stored on this server ({provider === "none" ? "no provider configured" : `provider: ${provider}`}).
        </div>
      </aside>

      <section className="flex min-h-[560px] flex-col rounded-panel border border-line bg-surface" aria-label="Conversation">
        {!configured ? (
          <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
            <Bot className="h-8 w-8 text-accent" aria-hidden />
            <h2 className="mt-3 text-base font-semibold">No AI provider configured</h2>
            <p className="mt-1 max-w-md text-sm text-ink-muted">Choose a local Ollama model or a cloud provider in Settings. Without AI, scanning, scoring and remediation work fully; only explanations are unavailable.</p>
            <Link href="/settings" className="mt-4 text-sm font-medium text-accent hover:underline">Open Settings</Link>
          </div>
        ) : (
          <>
            <div className="flex-1 space-y-4 overflow-y-auto p-5" aria-live="polite">
              {messages.filter((m) => m.role !== "system").length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center text-center">
                  <Bot className="h-7 w-7 text-accent" aria-hidden />
                  <p className="mt-3 text-sm text-ink-muted">Ask about your findings, scans or remediation options. Answers cite the evidence they rely on.</p>
                  <div className="mt-4 flex flex-wrap justify-center gap-2">
                    {QUICK_PROMPTS.map((p) => <Button key={p} size="sm" variant="outline" onClick={() => ask(p)}>{p}</Button>)}
                  </div>
                </div>
              ) : (
                messages.filter((m) => m.role !== "system").map((m, i) => <Bubble key={i} role={m.role} content={m.content} answer={m.role === "assistant" && i === messages.length - 1 ? lastAnswer : null} />)
              )}
              {busy ? <p className="text-xs text-ink-muted"><span className="mr-1.5 inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-accent align-middle" aria-hidden />Thinking…</p> : null}
              {error ? <p role="alert" className="text-sm text-rose-300">{error}</p> : null}
              <div ref={bottom} />
            </div>
            <form
              className="border-t border-line p-4"
              onSubmit={(e) => {
                e.preventDefault();
                ask(question);
              }}
            >
              <div className="mb-2 flex flex-wrap items-center gap-3 text-xs text-ink-muted">
                <label className="flex items-center gap-2">
                  Context:
                  <select value={contextKind} onChange={(e) => setContextKind(e.target.value as "none" | "scan")} className="h-8 rounded-md border border-line bg-canvas px-2 text-xs text-ink">
                    <option value="none">Open findings</option>
                    <option value="scan">A specific scan</option>
                  </select>
                </label>
                {contextKind === "scan" ? (
                  <select value={scanId} onChange={(e) => setScanId(e.target.value)} className="h-8 max-w-xs rounded-md border border-line bg-canvas px-2 text-xs text-ink">
                    <option value="">Choose a scan…</option>
                    {scans.map((s) => <option key={s.id} value={s.id}>{s.target} · {s.status} · {new Date(s.created_at).toLocaleDateString()}</option>)}
                  </select>
                ) : null}
                <span className="ml-auto">Secrets are redacted before anything leaves this server.</span>
              </div>
              <div className="flex items-end gap-2">
                <Textarea value={question} onChange={(e) => setQuestion(e.target.value)} rows={2} placeholder="Ask about your findings…" className="min-h-[56px]" aria-label="Your question" onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); ask(question); } }} />
                <Button type="submit" size="lg" loading={busy} disabled={!question.trim()} aria-label="Send"><Send aria-hidden /></Button>
              </div>
            </form>
          </>
        )}
      </section>
    </div>
  );
}

function Bubble({ role, content, answer }: { role: "user" | "assistant" | "system"; content: string; answer: AiAnswer | null }) {
  const isUser = role === "user";
  return (
    <div className={`flex gap-3 ${isUser ? "justify-end" : ""}`}>
      {!isUser ? <span className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-accent/20 text-accent"><Bot className="h-4 w-4" aria-hidden /></span> : null}
      <div className={`max-w-[80%] rounded-2xl px-4 py-3 text-sm leading-relaxed ${isUser ? "bg-accent text-white" : "bg-surface-2 text-ink"}`}>
        <p className="whitespace-pre-wrap">{content}</p>
        {answer ? (
          <div className="mt-3 space-y-2 border-t border-line/60 pt-3 text-xs text-ink-muted">
            {answer.refused ? <Pill tone="warning">Declined</Pill> : null}
            {answer.key_points.length ? (
              <ul className="list-disc space-y-0.5 pl-4">
                {answer.key_points.map((k) => <li key={k}>{k}</li>)}
              </ul>
            ) : null}
            {answer.cited_finding_ids.length ? (
              <div>
                <span className="font-medium text-ink">Cites:</span>{" "}
                {answer.cited_finding_ids.map((id) => <Link key={id} href={`/findings?status=all#${id}`} className="mr-2 font-mono text-accent hover:underline">{id.replace(/^fnd_/, "")}</Link>)}
              </div>
            ) : null}
            {answer.disclaimers.map((d) => <p key={d} className="text-[11px] text-ink-subtle">{d}</p>)}
            <p className="text-[11px] text-ink-subtle">{answer.model} · {answer.redactions ? `${answer.redactions} redaction(s)` : "no redactions needed"}{answer.truncated ? " · response truncated" : ""}</p>
          </div>
        ) : null}
      </div>
      {isUser ? <span className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-surface-3 text-ink-muted"><User className="h-4 w-4" aria-hidden /></span> : null}
    </div>
  );
}
