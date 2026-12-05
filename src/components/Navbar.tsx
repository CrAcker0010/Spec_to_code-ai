"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Home, Code2, Layers, ShieldCheck, Menu, X, Sun, Moon } from "lucide-react";
import Logo from "./Logo";

const links = [
  {
    href: "/",
    label: "Home",
    icon: Home,
  },
  {
    href: "/generate",
    label: "API Generator",
    icon: Code2,
  },
  {
    href: "/generate-fullstack",
    label: "Full-Stack Generator",
    icon: Layers,
  },
  {
    href: "/audit",
    label: "API Tester",
    icon: ShieldCheck,
  },
];

export default function Navbar() {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");

  useEffect(() => {
    try {
      const saved = localStorage.getItem("stcai_theme");
      if (saved === "light" || saved === "dark") {
        setTheme(saved);
        document.documentElement.setAttribute("data-theme", saved);
      } else {
        document.documentElement.setAttribute("data-theme", "dark");
      }
    } catch {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  }, []);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("stcai_theme", next);
    } catch {
      // ignore storage failure
    }
  };

  return (
    <header className="sticky top-0 z-40 border-b border-[#263247] bg-[#090D18]/90 backdrop-blur-md">
      <nav
        className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8 h-16"
        aria-label="Primary Navigation"
      >
        <Link href="/" className="shrink-0 focus:outline-none" onClick={() => setMobileOpen(false)}>
          <Logo size={32} />
        </Link>

        {/* Desktop Links */}
        <div className="hidden md:flex items-center gap-1.5">
          {links.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname === href || pathname?.startsWith(`${href}/`);

            return (
              <Link
                key={href}
                href={href}
                className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition-colors ${
                  active
                    ? "bg-[#6366F1] text-white shadow-sm"
                    : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
                }`}
              >
                <Icon size={15} className={active ? "text-white" : "text-[#22D3EE]"} />
                <span>{label}</span>
              </Link>
            );
          })}
        </div>

        {/* Right Controls */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            className="inline-flex items-center justify-center rounded-lg border border-[#263247] bg-[#111827] p-2 text-[#94A3B8] hover:text-[#F8FAFC] hover:border-[#6366F1]/50 transition-colors"
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>

          {/* Mobile Menu Toggle */}
          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            aria-label="Toggle navigation menu"
            aria-expanded={mobileOpen}
            className="md:hidden inline-flex items-center justify-center rounded-lg border border-[#263247] bg-[#111827] p-2 text-[#94A3B8] hover:text-[#F8FAFC]"
          >
            {mobileOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
        </div>
      </nav>

      {/* Mobile Collapsible Navigation */}
      {mobileOpen && (
        <div className="md:hidden border-t border-[#263247] bg-[#111827] px-4 py-3 space-y-1">
          {links.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname === href || pathname?.startsWith(`${href}/`);
            return (
              <Link
                key={href}
                href={href}
                onClick={() => setMobileOpen(false)}
                className={`flex items-center gap-2.5 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors ${
                  active
                    ? "bg-[#6366F1] text-white"
                    : "text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-[#182235]"
                }`}
              >
                <Icon size={16} className={active ? "text-white" : "text-[#22D3EE]"} />
                <span>{label}</span>
              </Link>
            );
          })}
        </div>
      )}
    </header>
  );
}
