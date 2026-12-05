"use client";

import React from "react";

interface LogoProps {
  size?: number;
  showWordmark?: boolean;
  subtitle?: string;
  className?: string;
}

export function LogoMark({ size = 32, className = "" }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <rect width="64" height="64" rx="14" fill="#111827" />
      <rect x="1.5" y="1.5" width="61" height="61" rx="12.5" stroke="#263247" strokeWidth="2" />
      {/* Document spec shape */}
      <path
        d="M19 15C17.8954 15 17 15.8954 17 17V47C17 48.1046 17.8954 49 19 49H45C46.1046 49 47 48.1046 47 47V24.5L37.5 15H19Z"
        fill="#090D18"
        stroke="#6366F1"
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      <path d="M37.5 15V24.5H47" stroke="#6366F1" strokeWidth="2.4" strokeLinejoin="round" />
      {/* Specification line */}
      <line x1="23" y1="22.5" x2="32" y2="22.5" stroke="#94A3B8" strokeWidth="2.2" strokeLinecap="round" />
      {/* Code brackets */}
      <path
        d="M27 31.5L21.5 37L27 42.5"
        stroke="#22D3EE"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M37 31.5L42.5 37L37 42.5"
        stroke="#22D3EE"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* AI sparkle node */}
      <path
        d="M32 32.2L33.2 35.8L36.8 37L33.2 38.2L32 41.8L30.8 38.2L27.2 37L30.8 35.8L32 32.2Z"
        fill="#6366F1"
      />
    </svg>
  );
}

export default function Logo({
  size = 34,
  showWordmark = true,
  subtitle,
  className = "",
}: LogoProps) {
  return (
    <div className={`inline-flex items-center gap-2.5 select-none ${className}`}>
      <LogoMark size={size} className="shrink-0" />
      {showWordmark && (
        <div className="flex flex-col leading-none">
          <span className="text-[15px] font-bold tracking-tight text-[#F8FAFC] flex items-center gap-1">
            Spec to Code <span className="text-[#22D3EE]">AI</span>
          </span>
          {subtitle && (
            <span className="text-[10px] font-medium text-[#94A3B8] mt-1 tracking-wide">
              {subtitle}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
