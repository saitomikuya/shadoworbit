import { useEffect, useId, useRef, useState } from 'react';
import { formatBytes } from '../utils/format';

type Unit = 'B' | 'MiB' | 'GiB' | 'TiB';

const UNIT_FACTORS: Record<Unit, number> = {
  B: 1,
  MiB: 1024 * 1024,
  GiB: 1024 * 1024 * 1024,
  TiB: 1024 * 1024 * 1024 * 1024,
};

function bestUnit(bytes: number): Unit {
  if (bytes === 0) return 'GiB';
  if (bytes % UNIT_FACTORS.TiB === 0 || bytes >= UNIT_FACTORS.TiB) return 'TiB';
  if (bytes % UNIT_FACTORS.GiB === 0 || bytes >= UNIT_FACTORS.GiB) return 'GiB';
  if (bytes % UNIT_FACTORS.MiB === 0 || bytes >= UNIT_FACTORS.MiB) return 'MiB';
  return 'B';
}

function formatDraft(bytes: number, unit: Unit): string {
  if (bytes === 0) return '0';
  return String(Number((bytes / UNIT_FACTORS[unit]).toFixed(4)));
}

export function ByteSizeInput({
  label,
  value,
  onChange,
  hint,
  zeroText = '0 = 不限制 / 关闭',
}: {
  label: string;
  value: number;
  onChange: (bytes: number) => void;
  hint?: string;
  zeroText?: string;
}) {
  const id = useId();
  const [unit, setUnit] = useState<Unit>(() => bestUnit(value));
  const [draft, setDraft] = useState<string>(() => formatDraft(value, bestUnit(value)));
  const lastEmittedRef = useRef<number>(value);

  useEffect(() => {
    if (value === lastEmittedRef.current) return;
    const nextUnit = bestUnit(value);
    lastEmittedRef.current = value;
    setUnit(nextUnit);
    setDraft(formatDraft(value, nextUnit));
  }, [value]);

  const handleNumberChange = (raw: string) => {
    setDraft(raw);
    if (raw.trim() === '') {
      lastEmittedRef.current = 0;
      onChange(0);
      return;
    }
    const num = Number(raw);
    if (!Number.isFinite(num) || num < 0) {
      lastEmittedRef.current = 0;
      onChange(0);
      return;
    }
    const nextBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.round(num * UNIT_FACTORS[unit]));
    lastEmittedRef.current = nextBytes;
    onChange(nextBytes);
  };

  const handleUnitChange = (nextUnit: Unit) => {
    setUnit(nextUnit);
    const trimmed = draft.trim();
    if (trimmed === '') {
      lastEmittedRef.current = 0;
      onChange(0);
      return;
    }
    const num = Number(trimmed);
    if (!Number.isFinite(num) || num < 0) {
      lastEmittedRef.current = 0;
      onChange(0);
      return;
    }
    const nextBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.round(num * UNIT_FACTORS[nextUnit]));
    lastEmittedRef.current = nextBytes;
    onChange(nextBytes);
  };

  const handleBlur = () => {
    const num = Number(draft);
    if (draft.trim() === '' || !Number.isFinite(num) || num < 0) {
      setDraft('0');
    }
  };

  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
        {label}
      </label>
      <div className="flex gap-2">
        <input
          id={id}
          aria-describedby={id + "-hint"}
          type="number"
          min={0}
          step="any"
          className="input-field flex-1"
          value={draft}
          onChange={(e) => handleNumberChange(e.target.value)}
          onBlur={handleBlur}
        />
        <select
          aria-label={label + "单位"}
          className="input-field w-24 shrink-0"
          value={unit}
          onChange={(e) => handleUnitChange(e.target.value as Unit)}
        >
          <option value="GiB">GiB</option>
          <option value="TiB">TiB</option>
          <option value="MiB">MiB</option>
          <option value="B">字节</option>
        </select>
      </div>
      <p id={id + "-hint"} className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
        {value === 0 ? zeroText : `精确值 ${value.toLocaleString()} B (${formatBytes(value)})`}
        {hint ? ` · ${hint}` : ''}
      </p>
    </div>
  );
}
