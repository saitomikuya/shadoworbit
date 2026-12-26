import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';

export function CopyButton({
  text,
  label = '复制',
  size = 'md',
  className = '',
}: {
  text: string;
  label?: string;
  size?: 'sm' | 'md';
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number>();

  useEffect(() => () => {
    if (timerRef.current !== undefined) window.clearTimeout(timerRef.current);
  }, []);

  const markCopied = () => {
    if (timerRef.current !== undefined) window.clearTimeout(timerRef.current);
    setCopied(true);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = undefined;
      setCopied(false);
    }, 1800);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      markCopied();
      return;
    } catch {
      const host = document.querySelector('dialog[open]') ?? document.body;
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      ta.style.pointerEvents = 'none';
      host.appendChild(ta);
      ta.select();
      let ok = false;
      try {
        ok = document.execCommand('copy');
      } finally {
        host.removeChild(ta);
      }
      if (ok) markCopied();
    }
  };

  const baseClass =
    size === 'sm'
      ? 'inline-flex h-6 max-sm:min-h-[32px] items-center justify-center gap-1 whitespace-nowrap rounded-md border border-slate-300 bg-white px-2 text-[11px] font-medium leading-none text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 [&_svg]:h-3 [&_svg]:w-3 [&_svg]:shrink-0'
      : 'btn-secondary';

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      aria-label={copied ? '已复制' : label}
      className={`${baseClass} ${className}`}
    >
      {copied ? (
        <>
          <Check className="text-emerald-500" />
          已复制
        </>
      ) : (
        <>
          <Copy />
          {label}
        </>
      )}
    </button>
  );
}
