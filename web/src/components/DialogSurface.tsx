import { useLayoutEffect, useRef, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

// WebKit does not focus a button on mouse clicks. Capture the opening
// control before the click, including dialogs that first fetch their data.
let trigger: HTMLElement | null = null;
document.addEventListener('click', event => {
  trigger = event.target instanceof Element ? event.target.closest<HTMLElement>('button, a[href], [role=button]') : null;
}, true);
document.addEventListener('keydown', event => { if (event.key === 'Tab') trigger = null; }, true);

const stack: HTMLDialogElement[] = [];
let previousOverflow: string;
const focusable = 'a[href],button,input:not([type=hidden]),textarea,select,[tabindex]';
const visible = (el: HTMLElement) => el.tabIndex >= 0 && !el.matches(':disabled,[aria-disabled=true]') &&
  el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';

function trapFocus(e: KeyboardEvent<HTMLDialogElement>) {
  if (e.key !== 'Tab' || e.currentTarget !== stack[stack.length - 1]) return;
  const items = Array.from(e.currentTarget.querySelectorAll<HTMLElement>(focusable)).filter(visible);
  const first = items[0], last = items[items.length - 1];
  if (!first) { e.preventDefault(); return; }
  const active = document.activeElement;
  if (active === e.currentTarget || (e.shiftKey ? active === first : active === last)) {
    e.preventDefault();
    (e.shiftKey ? last : first).focus();
  }
}

export function toastContainer() {
  return stack[stack.length - 1]?.querySelector<HTMLElement>('[data-toast-container]') || document.body;
}

type Props = {
  children: ReactNode;
  onDismiss: () => void;
  label?: string;
  labelledBy?: string;
  describedBy?: string;
  drawer?: boolean;
};

export function DialogSurface({children, onDismiss, label, labelledBy, describedBy, drawer}: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const dialog = ref.current!;
    const active = document.activeElement;
    const savedTrigger = trigger?.isConnected ? trigger : active instanceof HTMLElement ? active : null;
    const restore = savedTrigger;
    if (!stack.length) {
      previousOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
    }
    stack.push(dialog);
    dialog.showModal();
    const first = (selector: string) => Array.from(dialog.querySelectorAll<HTMLElement>(selector)).find(visible);
    const initial = first('[data-initial-focus]') || first('input, textarea, select') ||
      first('[data-dialog-content] button, [data-dialog-content] a[href], footer button') || first(focusable);
    initial?.focus({preventScroll: true});
    document.dispatchEvent(new Event('dialogstackchange'));
    const resize = () => {
      const viewport = window.visualViewport;
      if (!viewport) return;
      dialog.style.height = viewport.height + 'px';
      dialog.style.top = viewport.offsetTop + 'px';
    };
    resize();
    window.visualViewport?.addEventListener('resize', resize);
    window.visualViewport?.addEventListener('scroll', resize);
    return () => {
      window.visualViewport?.removeEventListener('resize', resize);
      window.visualViewport?.removeEventListener('scroll', resize);
      const idx = stack.indexOf(dialog);
      if (idx !== -1) stack.splice(idx, 1);
      dialog.close();
      if (!stack.length) {
        trigger = null;
        document.body.style.overflow = previousOverflow;
      }
      document.dispatchEvent(new Event('dialogstackchange'));
      // Nested discard can unmount both dialogs in one React commit. Wait until
      // the surviving top layer is known before restoring a connected control.
      queueMicrotask(() => {
        const top = stack[stack.length - 1];
        if (restore?.isConnected && (!top || top.contains(restore))) restore.focus({preventScroll: true});
      });
    };
  }, []);

  return createPortal(
    <dialog ref={ref} className={'dialog-surface' + (drawer ? ' side-drawer' : '')}
      aria-label={label} aria-labelledby={labelledBy} aria-describedby={describedBy} aria-modal="true"
      onCancel={e => { e.preventDefault(); onDismiss(); }}
      onClick={e => { if (drawer && e.target === e.currentTarget) onDismiss(); }}
      onKeyDown={trapFocus}>
      {children}
      <div data-toast-container/>
    </dialog>,
    document.body,
  );
}
