import { useState } from 'react';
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

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  const baseClass =
    size === 'sm'
      ? 'inline-flex h-6 items-center justify-center gap-1 whitespace-nowrap rounded-md border border-slate-300 bg-white px-2 text-[11px] font-medium leading-none text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 [&_svg]:h-3 [&_svg]:w-3 [&_svg]:shrink-0'
      : 'btn-secondary';

  return (
    <button
      type="button"
      onClick={handleCopy}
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
