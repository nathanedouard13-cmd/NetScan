import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "NetScan.io — Network Log Analyzer",
  description: "AI-powered network log analysis and threat detection",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
