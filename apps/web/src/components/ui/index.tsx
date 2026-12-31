"use client";

import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { Info, X } from "lucide-react";
import { createContext, useCallback, useContext, useState, type AnchorHTMLAttributes, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { cn, SEVERITY_CLASS, SEVERITY_LABEL, SEVERITY_ORDER, type Severity } from "@/lib/format";

/* ------------------------------------------------------------------ Button */

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "outline";
type ButtonSize = "sm" | "md" | "lg" | "icon";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

const BUTTON_VARIANT: Record<ButtonVariant, string> = {
  primary: "bg-accent text-white hover:bg-accent-strong shadow-[0_6px_16px_-8px_rgba(91,140,255,0.9)]",
  secondary: "bg-surface-3 text-ink hover:bg-line-strong border border-line",
  outline: "border border-line-strong text-ink hover:bg-surface-3 bg-transparent",
  ghost: "text-ink-muted hover:text-ink hover:bg-surface-2",
  danger: "bg-[#b42318] text-white hover:bg-[#912018]",
};

const BUTTON_SIZE: Record<ButtonSize, string> = {
  sm: "h-8 px-3 text-xs gap-1.5",
  md: "h-9 px-3.5 text-sm gap-2",
  lg: "h-11 px-5 text-sm gap-2",
  icon: "h-9 w-9 justify-center",
};

export function buttonClass(variant: ButtonVariant = "primary", size: ButtonSize = "md", className?: string) {
  return cn("inline-flex items-center justify-center whitespace-nowrap rounded-lg font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60 [&_svg]:h-4 [&_svg]:w-4", BUTTON_VARIANT[variant], BUTTON_SIZE[size], className);
}

/** Anchor styled as a button (for downloads and navigation that must be a real link). */
export function ButtonLink({ variant = "primary", size = "md", className, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { variant?: ButtonVariant; size?: ButtonSize }) {
  return <a className={buttonClass(variant, size, className)} {...rest} />;
}

export function Button({ variant = "primary", size = "md", loading, className, children, disabled, type = "button", ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={buttonClass(variant, size, className)}
      {...rest}
    >
      {loading ? <Spinner className="h-4 w-4" /> : null}
      {children}
    </button>
  );
}

export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cn("animate-spin", className)} viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

/* -------------------------------------------------------------------- Card */

export function Card({ className, children, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("rounded-panel border border-line bg-surface shadow-panel", className)} {...rest}>
      {children}
    </div>
  );
}

export function CardHeader({ title, description, actions, className }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4", className)}>
      <div className="min-w-0">
        <h2 className="text-[15px] font-semibold tracking-tight">{title}</h2>
        {description ? <p className="mt-0.5 text-[13px] text-ink-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function CardBody({ className, children, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("px-5 py-4", className)} {...rest}>
      {children}
    </div>
  );
}

type HTMLAttributes<T> = Omit<React.HTMLAttributes<T>, "children"> & { children?: ReactNode };

/* ------------------------------------------------------------------ Badges */

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={cn("inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ring-1 ring-inset", SEVERITY_CLASS[severity], className)}>
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

export function Pill({ children, className, tone = "neutral" }: { children: ReactNode; className?: string; tone?: "neutral" | "success" | "warning" | "danger" | "info" | "violet" }) {
  const tones = {
    neutral: "bg-slate-500/15 text-slate-300 ring-slate-500/30",
    success: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
    warning: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
    danger: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
    info: "bg-blue-500/15 text-blue-300 ring-blue-500/30",
    violet: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  };
  return <span className={cn("inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset", tones[tone], className)}>{children}</span>;
}

export function ConfidenceDot({ confidence }: { confidence: "high" | "medium" | "low" }) {
  const color = { high: "bg-emerald-400", medium: "bg-amber-400", low: "bg-slate-500" }[confidence];
  const label = { high: "High confidence", medium: "Medium confidence", low: "Low confidence" }[confidence];
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-ink-muted" title={label} aria-label={label}>
      <span className={cn("h-2 w-2 rounded-full", color)} aria-hidden /> {label.replace(" confidence", "")}
    </span>
  );
}

/* ------------------------------------------------------------------- Forms */

const inputClass = "h-9 w-full rounded-lg border border-line bg-canvas px-3 text-sm text-ink placeholder:text-ink-subtle focus:border-accent focus:outline-none disabled:opacity-60";

export function Input({ className, invalid, ...rest }: InputHTMLAttributes<HTMLInputElement> & { invalid?: boolean }) {
  return <input className={cn(inputClass, invalid && "border-rose-500/70", className)} aria-invalid={invalid || undefined} {...rest} />;
}

export function Textarea({ className, invalid, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & { invalid?: boolean }) {
  return <textarea className={cn(inputClass, "h-auto min-h-[88px] py-2", invalid && "border-rose-500/70", className)} aria-invalid={invalid || undefined} {...rest} />;
}

export function Select({ className, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={cn(inputClass, "appearance-none pr-8", className)} {...rest} />;
}

export function Label({ htmlFor, children, hint }: { htmlFor?: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <label htmlFor={htmlFor} className="flex flex-col gap-1.5 text-sm">
      <span className="font-medium text-ink">{children}</span>
      {hint ? <span className="text-xs text-ink-muted">{hint}</span> : null}
    </label>
  );
}

export function FieldError({ id, children }: { id?: string; children?: ReactNode }) {
  if (!children) return null;
  return (
    <p id={id} role="alert" className="text-xs text-rose-300">
      {children}
    </p>
  );
}

/* --------------------------------------------------------------- Skeletons */

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse-soft rounded-md bg-surface-3", className)} aria-hidden />;
}

export function PageSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading">
      <Skeleton className="h-8 w-64" />
      <div className="grid gap-4 md:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-24" />
        ))}
      </div>
      <Skeleton className="h-[420px]" />
      <div className="space-y-2">
        {Array.from({ length: rows }).map((_, i) => (
          <Skeleton key={i} className="h-12" />
        ))}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------ Empty state */

export function EmptyState({ icon, title, description, action }: { icon?: ReactNode; title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-panel border border-dashed border-line-strong bg-surface/50 px-6 py-12 text-center">
      {icon ? <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl bg-surface-3 text-ink-muted [&_svg]:h-5 [&_svg]:w-5">{icon}</div> : null}
      <h3 className="text-[15px] font-semibold">{title}</h3>
      {description ? <p className="mt-1 max-w-md text-sm text-ink-muted">{description}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

/* ------------------------------------------------------------------- Stat */

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "default" | "success" | "warning" | "danger" }) {
  const tones = { default: "text-ink", success: "text-emerald-300", warning: "text-amber-300", danger: "text-rose-300" };
  return (
    <Card className="px-5 py-4">
      <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-ink-subtle">{label}</div>
      <div className={cn("mt-1 text-[26px] font-semibold leading-none tracking-tight tabular-nums", tones[tone || "default"])}>{value}</div>
      {hint ? <div className="mt-1.5 text-xs text-ink-muted">{hint}</div> : null}
    </Card>
  );
}

/* -------------------------------------------------------------- ScoreRing */

export function ScoreRing({ score, grade, size = 120, label = "Security score" }: { score: number | null; grade?: string | null; size?: number; label?: string }) {
  const r = 44;
  const c = 2 * Math.PI * r;
  const pct = score === null ? 0 : Math.max(0, Math.min(100, score));
  const color = score === null ? "#334155" : score >= 90 ? "#34d399" : score >= 75 ? "#5b8cff" : score >= 60 ? "#fbbf24" : "#f87171";
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }} role="img" aria-label={score === null ? `${label}: no scans yet` : `${label} ${Math.round(pct)} out of 100`}>
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
        <circle cx="50" cy="50" r={r} fill="none" stroke="#1c2742" strokeWidth="9" />
        <circle cx="50" cy="50" r={r} fill="none" stroke={color} strokeWidth="9" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c - (c * pct) / 100} className="transition-[stroke-dashoffset] duration-700 ease-out" />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        {score === null ? (
          <span className="text-xs text-ink-subtle">No scan yet</span>
        ) : (
          <>
            <span className="text-3xl font-semibold tabular-nums tracking-tight">{Math.round(pct)}</span>
            {grade ? <span className="text-[11px] font-medium text-ink-muted">Grade {grade}</span> : null}
          </>
        )}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- Dialogs */

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;

export function DialogContent({ title, description, children, className, wide }: { title: ReactNode; description?: ReactNode; children: ReactNode; className?: string; wide?: boolean }) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm data-[state=open]:animate-in data-[state=open]:fade-in-0" />
      <DialogPrimitive.Content className={cn("fixed left-1/2 top-1/2 z-50 max-h-[88vh] w-[92vw] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-panel border border-line bg-surface p-6 shadow-2xl focus:outline-none", wide && "max-w-3xl", className)}>
        <div className="mb-4 pr-8">
          <DialogPrimitive.Title className="text-base font-semibold">{title}</DialogPrimitive.Title>
          {description ? <DialogPrimitive.Description className="mt-1 text-sm text-ink-muted">{description}</DialogPrimitive.Description> : null}
        </div>
        {children}
        <DialogPrimitive.Close className="absolute right-4 top-4 rounded-md p-1 text-ink-muted hover:bg-surface-2 hover:text-ink" aria-label="Close">
          <X className="h-4 w-4" />
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
}

/* ------------------------------------------------------------------- Tabs */

export const Tabs = TabsPrimitive.Root;
export const TabsList = ({ className, ...rest }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>) => (
  <TabsPrimitive.List className={cn("inline-flex items-center gap-1 rounded-lg border border-line bg-surface-2 p-1", className)} {...rest} />
);
export const TabsTrigger = ({ className, ...rest }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>) => (
  <TabsPrimitive.Trigger className={cn("rounded-md px-3 py-1.5 text-xs font-medium text-ink-muted transition-colors data-[state=active]:bg-surface-3 data-[state=active]:text-white", className)} {...rest} />
);
export const TabsContent = ({ className, ...rest }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.Content>) => <TabsPrimitive.Content className={cn("mt-4 focus:outline-none", className)} {...rest} />;

/* ----------------------------------------------------------------- Table */

export function Table({ head, children, className }: { head: ReactNode; children: ReactNode; className?: string }) {
  return (
    <div className={cn("overflow-x-auto", className)}>
      <table className="data-table w-full border-collapse">
        <thead>
          <tr>{head}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return <th scope="col" className={className}>{children}</th>;
}

export function Td({ children, className, ...rest }: HTMLAttributes<HTMLTableCellElement>) {
  return (
    <td className={className} {...rest}>
      {children}
    </td>
  );
}

/* ----------------------------------------------------------------- Toast */

interface Toast {
  id: number;
  title: string;
  description?: string;
  tone: "success" | "error" | "info";
}

const ToastContext = createContext<{ toast: (t: Omit<Toast, "id">) => void }>({ toast: () => undefined });

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toast = useCallback((t: Omit<Toast, "id">) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { ...t, id }]);
    window.setTimeout(() => setToasts((prev) => prev.filter((x) => x.id !== id)), 5000);
  }, []);
  return (
    <ToastContext.Provider value={{ toast }}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-80 flex-col gap-2" aria-live="polite" aria-atomic="false">
        {toasts.map((t) => (
          <div key={t.id} role="status" className={cn("pointer-events-auto rounded-lg border px-4 py-3 text-sm shadow-panel", t.tone === "success" && "border-emerald-500/40 bg-surface", t.tone === "error" && "border-rose-500/40 bg-surface", t.tone === "info" && "border-accent/40 bg-surface")}>
            <div className="font-medium">{t.title}</div>
            {t.description ? <div className="mt-0.5 text-xs text-ink-muted">{t.description}</div> : null}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}

/* ----------------------------------------------------------- Page header */

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {description ? <p className="mt-1 max-w-2xl text-sm text-ink-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function InfoTip({ children, content }: { children: ReactNode; content: ReactNode }) {
  return (
    <TooltipPrimitive.Provider delayDuration={200}>
      <TooltipPrimitive.Root>
        <TooltipPrimitive.Trigger asChild>
          <button type="button" className="inline-flex text-ink-subtle hover:text-ink-muted" aria-label="More information">
            <Info className="h-3.5 w-3.5" />
          </button>
        </TooltipPrimitive.Trigger>
        <TooltipPrimitive.Portal>
          <TooltipPrimitive.Content sideOffset={6} className="z-50 max-w-xs rounded-lg border border-line bg-surface-3 px-3 py-2 text-xs text-ink shadow-panel">
            {typeof children === "string" ? <div className="mb-1 font-medium">{children}</div> : null}
            {content}
            <TooltipPrimitive.Arrow className="fill-surface-3" />
          </TooltipPrimitive.Content>
        </TooltipPrimitive.Portal>
      </TooltipPrimitive.Root>
    </TooltipPrimitive.Provider>
  );
}

export { SEVERITY_ORDER };
