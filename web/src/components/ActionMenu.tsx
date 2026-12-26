import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ChevronDown, MoreHorizontal } from 'lucide-react';

export interface ActionMenuItem {
  key: string;
  label: string;
  description?: string;
  icon?: React.ReactNode;
  onClick: () => void;
  disabled?: boolean;
  tone?: 'default' | 'danger';
  dividerBefore?: boolean;
  sectionLabel?: string;
}

export interface ActionMenuProps {
  items: ActionMenuItem[];
  label?: string;
  ariaLabel?: string;
  align?: 'right' | 'left';
  size?: 'sm' | 'md';
  iconOnly?: boolean;
  className?: string;
}

export const ActionMenu: React.FC<ActionMenuProps> = ({
  items,
  label = '更多',
  ariaLabel,
  align = 'right',
  iconOnly = false,
  className = '',
}) => {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number; minWidth: number; maxHeight: number }>({
    top: 0,
    left: 0,
    minWidth: 216,
    maxHeight: 380,
  });
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number>();
  const uid = useId();
  const triggerId = `action-menu-btn-${uid}`;
  const menuId = `action-menu-list-${uid}`;

  const updatePosition = useCallback(() => {
    const btn = triggerRef.current;
    if (!btn) return;
    const rect = btn.getBoundingClientRect();
    if (rect.bottom < 0 || rect.top > window.innerHeight) {
      setOpen(false);
      return;
    }
    const menuEl = menuRef.current;
    const menuWidth = menuEl?.offsetWidth || 224;
    const naturalHeight = menuEl?.scrollHeight || Math.min(340, items.length * 46 + 24);
    const margin = 8;

    let left = align === 'right' ? rect.right - menuWidth : rect.left;
    if (left + menuWidth > window.innerWidth - margin) {
      left = window.innerWidth - margin - menuWidth;
    }
    if (left < margin) {
      left = margin;
    }

    const spaceBelow = Math.max(0, window.innerHeight - rect.bottom - margin - 6);
    const spaceAbove = Math.max(0, rect.top - margin - 6);
    const openAbove = spaceBelow < naturalHeight && spaceAbove > spaceBelow;
    const avail = Math.min(Math.round(window.innerHeight * 0.72), 400, openAbove ? spaceAbove : spaceBelow);
    const maxHeight = Math.max(120, avail);
    const effectiveHeight = Math.min(naturalHeight, maxHeight);
    const top = openAbove
      ? Math.max(margin, rect.top - effectiveHeight - 6)
      : Math.min(window.innerHeight - margin - effectiveHeight, rect.bottom + 6);

    setCoords({
      top: Math.max(margin, top),
      left,
      minWidth: Math.min(224, window.innerWidth - margin * 2),
      maxHeight,
    });
  }, [align, items.length]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
    const raf = requestAnimationFrame(updatePosition);
    return () => cancelAnimationFrame(raf);
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: MouseEvent | TouchEvent) => {
      const target = e.target as Node;
      if (
        rootRef.current &&
        !rootRef.current.contains(target) &&
        (!menuRef.current || !menuRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    const handleViewportChange = () => {
      if (rafRef.current !== undefined) return;
      rafRef.current = requestAnimationFrame(() => {
        rafRef.current = undefined;
        updatePosition();
      });
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('touchstart', handlePointerDown, { passive: true });
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('resize', handleViewportChange);
    window.addEventListener('scroll', handleViewportChange, true);
    return () => {
      if (rafRef.current !== undefined) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = undefined;
      }
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('touchstart', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('resize', handleViewportChange);
      window.removeEventListener('scroll', handleViewportChange, true);
    };
  }, [open, updatePosition]);

  const focusMenuItem = (targetIndex: number) => {
    const buttons = menuRef.current?.querySelectorAll<HTMLButtonElement>(
      'button[role="menuitem"]:not(:disabled)'
    );
    if (!buttons || buttons.length === 0) return;
    const normalized = ((targetIndex % buttons.length) + buttons.length) % buttons.length;
    buttons[normalized]?.focus();
  };

  const handleMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const buttons = Array.from(
      menuRef.current?.querySelectorAll<HTMLButtonElement>('button[role="menuitem"]:not(:disabled)') || []
    );
    if (buttons.length === 0) return;
    const currentIndex = buttons.indexOf(document.activeElement as HTMLButtonElement);

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      focusMenuItem(currentIndex + 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      focusMenuItem(currentIndex <= 0 ? buttons.length - 1 : currentIndex - 1);
    } else if (e.key === 'Home') {
      e.preventDefault();
      focusMenuItem(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      focusMenuItem(buttons.length - 1);
    } else if (e.key === 'Tab') {
      setOpen(false);
    }
  };

  const sizeClasses = iconOnly ? 'w-8 px-0' : 'px-2.5 gap-1';

  const computedAriaLabel = ariaLabel || (iconOnly ? label : undefined);

  return (
    <div
      ref={rootRef}
      className={`relative inline-flex ${className}`}
      onClick={(e) => e.stopPropagation()}
    >
      <button
        ref={triggerRef}
        id={triggerId}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={computedAriaLabel}
        title={ariaLabel || label}
        onClick={() => setOpen((prev) => !prev)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            if (!open) setOpen(true);
            requestAnimationFrame(() => focusMenuItem(0));
          }
        }}
        className={`btn-secondary ${sizeClasses} ${
          open
            ? '!border-indigo-300 dark:!border-indigo-500/60 !bg-indigo-50/80 dark:!bg-indigo-950/60 !text-indigo-700 dark:!text-indigo-200'
            : ''
        }`}
      >
        <MoreHorizontal size={14} aria-hidden />
        {!iconOnly && <span>{label}</span>}
        {!iconOnly && (
          <ChevronDown
            size={12}
            aria-hidden
            className={`text-slate-400 transition-transform duration-150 ${
              open ? 'rotate-180 text-indigo-500' : ''
            }`}
          />
        )}
      </button>

      {open &&
        createPortal(
          <div
            ref={menuRef}
            id={menuId}
            role="menu"
            aria-labelledby={triggerId}
            onKeyDown={handleMenuKeyDown}
            onClick={(e) => e.stopPropagation()}
            style={{
              position: 'fixed',
              top: `${coords.top}px`,
              left: `${coords.left}px`,
              minWidth: `${coords.minWidth}px`,
              maxWidth: 'calc(100vw - 16px)',
              maxHeight: `${coords.maxHeight}px`,
            }}
            className="z-50 w-56 overflow-y-auto overscroll-contain rounded-xl border border-slate-200 bg-white p-1.5 shadow-xl shadow-slate-900/15 dark:border-slate-700/90 dark:bg-slate-900 dark:shadow-black/50"
          >
            {items.map((item, index) => {
              const isDanger = item.tone === 'danger';
              return (
                <React.Fragment key={item.key}>
                  {item.dividerBefore && index > 0 && (
                    <div
                      role="separator"
                      className="my-1 border-t border-slate-100 dark:border-slate-800"
                    />
                  )}
                  {item.sectionLabel && (
                    <div
                      role="presentation"
                      className="px-2.5 pt-1.5 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 select-none"
                    >
                      {item.sectionLabel}
                    </div>
                  )}
                  <button
                    type="button"
                    role="menuitem"
                    disabled={item.disabled}
                    onClick={() => {
                      if (item.disabled) return;
                      setOpen(false);
                      item.onClick();
                    }}
                    className={`flex w-full items-start gap-2.5 rounded-lg px-2.5 py-2 max-sm:min-h-[44px] max-sm:items-center text-left text-xs transition cursor-pointer disabled:cursor-not-allowed disabled:opacity-45 focus-visible:ring-2 focus-visible:ring-indigo-500 ${
                      isDanger
                        ? 'text-rose-700 hover:bg-rose-50 focus:bg-rose-50 dark:text-rose-200 dark:hover:bg-rose-950/50 dark:focus:bg-rose-950/50'
                        : 'text-slate-700 hover:bg-slate-100/90 focus:bg-slate-100/90 dark:text-slate-200 dark:hover:bg-slate-800 dark:focus:bg-slate-800'
                    }`}
                  >
                    {item.icon && (
                      <span
                        className={`mt-0.5 shrink-0 ${
                          isDanger
                            ? 'text-rose-700 dark:text-rose-300'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {item.icon}
                      </span>
                    )}
                    <span className="min-w-0 flex-1">
                      <span className="block font-medium leading-4">{item.label}</span>
                      {item.description && (
                        <span
                          className={`mt-0.5 block text-[11px] leading-tight ${
                            isDanger
                              ? 'text-rose-700 dark:text-rose-200'
                              : 'text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {item.description}
                        </span>
                      )}
                    </span>
                  </button>
                </React.Fragment>
              );
            })}
          </div>,
          document.body
        )}
    </div>
  );
};
