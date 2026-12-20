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
export function dialogFocus(dialog: HTMLElement): () => void {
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
    const current = document.activeElement;
    const focusLost = !current || current === document.body || dialog.contains(current);
    if (opener?.isConnected && focusLost) opener.focus({ preventScroll: true });
  };
}
