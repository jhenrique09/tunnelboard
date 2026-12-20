// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Attachment for every modal dialog element (`{@attach dialogFocus}`).
 *
 * When the dialog opens it remembers the control that had focus, the one that
 * opened it, and moves focus into the dialog (onto its descendant marked
 * `data-autofocus`, if any) so the keyboard does not stay on the page behind
 * it. When the dialog closes it gives focus back to that control, unless focus
 * has already moved somewhere else on purpose, such as into another dialog.
 */
/** Open modal dialogs, in the order they opened; the last one is on top. */
const openDialogs: HTMLElement[] = [];

export function isTopmostDialog(dialog: HTMLElement): boolean {
  return openDialogs.at(-1) === dialog;
}

export function hasOpenDialog(): boolean {
  return openDialogs.length > 0;
}

export function dialogFocus(dialog: HTMLElement): () => void {
  openDialogs.push(dialog);
  const active = document.activeElement;
  const opener = active instanceof HTMLElement && active !== document.body && !dialog.contains(active) ? active : null;
  if (!dialog.contains(document.activeElement)) {
    // A dialog can name the control that should take focus with data-autofocus;
    // otherwise the dialog itself takes it.
    const preferred = dialog.querySelector<HTMLElement>('[data-autofocus]');
    if (preferred) {
      preferred.focus({ preventScroll: true });
    } else {
      if (!dialog.hasAttribute('tabindex')) dialog.setAttribute('tabindex', '-1');
      dialog.focus({ preventScroll: true });
    }
  }
  return () => {
    const index = openDialogs.lastIndexOf(dialog);
    if (index >= 0) openDialogs.splice(index, 1);
    const current = document.activeElement;
    const focusLost = !current || current === document.body || dialog.contains(current);
    if (opener?.isConnected && focusLost) opener.focus({ preventScroll: true });
  };
}

/**
 * Whether an Escape key press belongs to this dialog: only the topmost dialog
 * answers it, and never while focus is inside an element that keeps Escape for
 * itself (marked `data-dialog-keeps-escape`, such as the container terminal).
 */
export function dialogOwnsEscape(event: KeyboardEvent, dialog: HTMLElement): boolean {
  if (event.key !== 'Escape' || event.defaultPrevented || !isTopmostDialog(dialog)) return false;
  const target = event.target as { closest?: (selector: string) => unknown } | null;
  return !target?.closest?.('[data-dialog-keeps-escape]');
}

/**
 * Attachment that runs `handler` when Escape is pressed while this dialog is the
 * topmost one (`{@attach dialogEscape(() => onclose())}`). Dialogs underneath and
 * the page behind ignore the same key press.
 */
export function dialogEscape(handler: () => void): (dialog: HTMLElement) => () => void {
  return (dialog) => {
    const listener = (event: KeyboardEvent) => {
      if (!dialogOwnsEscape(event, dialog)) return;
      event.preventDefault();
      handler();
    };
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  };
}
