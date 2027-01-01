import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import { AppShell } from "@/components/app/shell";
import { ToastProvider } from "@/components/ui";

export const metadata: Metadata = {
  title: {
    default: "CyberGuardian",
    template: "%s · CyberGuardian",
  },
  description: "AI cybersecurity for everyone: device audits, website analysis, repository checks and safe remediation.",
  applicationName: "CyberGuardian",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full bg-canvas text-ink">
        <ToastProvider>
          <AppShell>{children}</AppShell>
        </ToastProvider>
      </body>
    </html>
  );
}
