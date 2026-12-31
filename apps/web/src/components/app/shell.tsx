"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, Bot, FileText, Gauge, Globe, Laptop, Lock, Settings, ShieldCheck, Wrench, GitBranch, FolderGit2, LifeBuoy } from "lucide-react";
import { cn } from "@/lib/format";
import { APP_VERSION } from "@/lib/version";

const NAV = [
  { href: "/", label: "Dashboard", icon: Gauge },
  { href: "/devices", label: "Devices", icon: Laptop },
  { href: "/websites", label: "Websites", icon: Globe },
  { href: "/repositories", label: "Repositories", icon: GitBranch },
  { href: "/scans", label: "Scans", icon: Activity },
  { href: "/findings", label: "Findings", icon: ShieldCheck },
  { href: "/remediation", label: "Remediation", icon: Wrench },
  { href: "/assistant", label: "AI Assistant", icon: Bot },
  { href: "/reports", label: "Reports", icon: FileText },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  return (
    <div className="shell-glow min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-accent focus:px-3 focus:py-2 focus:text-white">
        Skip to content
      </a>
      <div className="mx-auto flex min-h-screen w-full max-w-[1440px]">
        <aside className="sticky top-0 hidden h-screen w-[236px] shrink-0 flex-col border-r border-line bg-surface/70 backdrop-blur lg:flex">
          <div className="flex items-center gap-2.5 px-5 pb-2 pt-5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-accent to-violet text-white shadow-[0_6px_18px_-6px_rgba(91,140,255,0.8)]">
              <ShieldCheck className="h-4.5 w-4.5" aria-hidden />
            </span>
            <div className="leading-tight">
              <div className="text-[15px] font-semibold tracking-tight">CyberGuardian</div>
              <div className="text-[11px] text-ink-subtle">AI cybersecurity for everyone</div>
            </div>
          </div>
          <nav className="mt-4 flex flex-col gap-0.5 px-3" aria-label="Primary navigation">
            {NAV.map(({ href, label, icon: Icon }) => {
              const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
              return (
                <Link
                  key={href}
                  href={href}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "flex items-center gap-3 rounded-lg px-3 py-2 text-[13.5px] font-medium transition-colors",
                    active ? "bg-surface-3 text-white shadow-[inset_2px_0_0_0_var(--color-accent)]" : "text-ink-muted hover:bg-surface-2 hover:text-ink",
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden />
                  {label}
                </Link>
              );
            })}
          </nav>
          <div className="mt-auto flex flex-col gap-0.5 px-3 pb-4">
            <nav className="flex flex-col gap-0.5" aria-label="Secondary navigation">
            <Link href="/settings" aria-current={pathname.startsWith("/settings") ? "page" : undefined} className={cn("flex items-center gap-3 rounded-lg px-3 py-2 text-[13.5px] font-medium", pathname.startsWith("/settings") ? "bg-surface-3 text-white" : "text-ink-muted hover:bg-surface-2 hover:text-ink")}>
              <Settings className="h-4 w-4" aria-hidden /> Settings
            </Link>
            <Link href="/about" aria-current={pathname.startsWith("/about") ? "page" : undefined} className={cn("flex items-center gap-3 rounded-lg px-3 py-2 text-[13.5px] font-medium", pathname.startsWith("/about") ? "bg-surface-3 text-white" : "text-ink-muted hover:bg-surface-2 hover:text-ink")}>
              <LifeBuoy className="h-4 w-4" aria-hidden /> About & help
            </Link>
            </nav>
            <div className="mt-4 flex items-center justify-between rounded-lg border border-line bg-surface-2 px-3 py-2 text-[11px] text-ink-subtle">
              <span className="flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-emerald-400" aria-hidden /> Local-first
              </span>
              <span className="font-mono">v{APP_VERSION}</span>
            </div>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-line bg-canvas/85 px-4 backdrop-blur lg:hidden">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-accent to-violet text-white">
              <ShieldCheck className="h-4.5 w-4.5" aria-hidden />
            </span>
            <span className="text-sm font-semibold">CyberGuardian</span>
            <MobileNav current={pathname} />
          </header>
          <main id="main" className="flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
            <div className="animate-rise">{children}</div>
          </main>
        </div>
      </div>
    </div>
  );
}

function MobileNav({ current }: { current: string }) {
  return (
    <details className="relative ml-auto">
      <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink-muted [&::-webkit-details-summary]:hidden">
        <FolderGit2 className="h-4 w-4" aria-hidden /> Menu
      </summary>
      <nav className="absolute right-0 top-11 z-40 w-56 rounded-panel border border-line bg-surface p-2 shadow-panel" aria-label="Mobile navigation">
        {[...NAV, { href: "/settings", label: "Settings", icon: Settings }, { href: "/about", label: "About & help", icon: LifeBuoy }].map(({ href, label, icon: Icon }) => {
          const active = href === "/" ? current === "/" : current.startsWith(href);
          return (
            <Link key={href} href={href} className={cn("flex items-center gap-3 rounded-lg px-3 py-2 text-sm", active ? "bg-surface-3 text-white" : "text-ink-muted hover:bg-surface-2 hover:text-ink")}>
              <Icon className="h-4 w-4" aria-hidden /> {label}
            </Link>
          );
        })}
      </nav>
    </details>
  );
}
