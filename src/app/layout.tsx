import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";
import Navbar from "@/components/Navbar";
import Logo from "@/components/Logo";

export const metadata: Metadata = {
  title: "Spec to Code AI — From Natural Language to Intelligent Software",
  description:
    "An AI-powered platform for API generation, full-stack application development, and automated API testing.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" data-theme="dark">
      <body className="min-h-screen flex flex-col bg-[#090D18] text-[#F8FAFC] antialiased">
        <Navbar />
        <main className="flex-1 w-full">{children}</main>
        <footer className="border-t border-[#263247] bg-[#090D18] py-8 mt-auto">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Logo size={26} />
              <span className="hidden sm:inline text-[#263247]">|</span>
              <span className="text-xs text-[#94A3B8]">
                From Natural Language to Intelligent Software
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-5 text-xs text-[#94A3B8]">
              <Link href="/" className="hover:text-[#F8FAFC] transition-colors">
                Home
              </Link>
              <Link href="/generate" className="hover:text-[#F8FAFC] transition-colors">
                API Generator
              </Link>
              <Link href="/generate-fullstack" className="hover:text-[#F8FAFC] transition-colors">
                Full-Stack Generator
              </Link>
              <Link href="/audit" className="hover:text-[#F8FAFC] transition-colors">
                API Tester
              </Link>
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
