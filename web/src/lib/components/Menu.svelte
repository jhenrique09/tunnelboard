<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // A menu button after the WAI-ARIA menu button pattern. The caller renders the
  // entries as buttons with role="menuitem" and tabindex="-1" (and role="separator"
  // dividers); this component owns opening, placement, arrow keys, Home and End,
  // typeahead, Escape, and returning focus to the trigger.
  import { tick, type Snippet } from 'svelte';
  import { shouldOpenDropdownAbove, visibleBand } from '#lib/dropdownMenus.ts';
  import { firstEnabled, lastEnabled, menuKeyAction, menuTriggerKeyAction } from '#lib/menuKeyboard.ts';

  let {
    open = $bindable(false),
    label,
    title,
    class: className = '',
    variant = 'row',
    trigger,
    children
  }: {
    open?: boolean;
    label: string;
    title?: string;
    class?: string;
    /** `row` opens above its trigger when there is more room there; `toolbar` always opens below. */
    variant?: 'row' | 'toolbar';
    trigger: Snippet;
    children: Snippet;
  } = $props();

  const id = $props.id();
  let root = $state<HTMLElement>();
  let triggerButton = $state<HTMLButtonElement>();
  let popup = $state<HTMLElement>();
  let above = $state(false);

  function entries(): HTMLButtonElement[] {
    return popup ? [...popup.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')] : [];
  }

  function describe(items: HTMLButtonElement[]) {
    return items.map((item) => ({ label: item.textContent ?? '', disabled: item.disabled }));
  }

  function place() {
    if (!popup || !triggerButton || variant !== 'row') {
      above = false;
      return;
    }
    const bounds = triggerButton.getBoundingClientRect();
    const band = visibleBand(triggerButton, document.documentElement.clientHeight);
    above = shouldOpenDropdownAbove({
      triggerTop: bounds.top - band.top,
      triggerBottom: bounds.bottom - band.top,
      menuHeight: popup.getBoundingClientRect().height,
      viewportHeight: band.bottom - band.top
    });
  }

  /** Open the menu with focus on its first or last enabled entry. */
  export async function show(at: 'first' | 'last' = 'first') {
    open = true;
    above = false;
    await tick();
    place();
    const items = entries();
    const index = at === 'first' ? firstEnabled(describe(items)) : lastEnabled(describe(items));
    (index >= 0 ? items[index] : popup)?.focus();
  }

  export function close(returnFocus: boolean) {
    open = false;
    if (returnFocus) triggerButton?.focus();
  }

  function triggerKeydown(event: KeyboardEvent) {
    const at = menuTriggerKeyAction(event.key);
    if (!at) return;
    event.preventDefault();
    void show(at);
  }

  function menuKeydown(event: KeyboardEvent) {
    const items = entries();
    const current = items.indexOf(document.activeElement as HTMLButtonElement);
    const result = menuKeyAction(event.key, current, describe(items));
    if (result.kind === 'ignore') return;
    if (result.kind === 'close') {
      // Focus goes back to the trigger first, so Tab moves on from there.
      if (result.preventDefault) event.preventDefault();
      close(true);
      return;
    }
    event.preventDefault();
    items[result.index].focus();
  }

  // An entry's own click handler runs first; then the menu closes and focus
  // returns to the trigger, so a dialog the entry opened can return it there.
  function menuClick(event: MouseEvent) {
    const item = (event.target as Element | null)?.closest<HTMLButtonElement>('[role="menuitem"]');
    if (item && !item.disabled) close(true);
  }

  function focusOut(event: FocusEvent) {
    const next = event.relatedTarget as Node | null;
    if (open && (!next || !root?.contains(next))) open = false;
  }

  $effect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => {
      if (root && event.target instanceof Node && !root.contains(event.target)) open = false;
    };
    document.addEventListener('pointerdown', outside, true);
    return () => document.removeEventListener('pointerdown', outside, true);
  });
</script>

<div bind:this={root} class={['menu-root', variant, className, { open, above }]} onfocusout={focusOut}>
  <button
    bind:this={triggerButton}
    class="menu-trigger"
    type="button"
    aria-haspopup="menu"
    aria-expanded={open}
    aria-controls={open ? `${id}-menu` : undefined}
    aria-label={label}
    {title}
    onclick={() => (open ? close(false) : void show('first'))}
    onkeydown={triggerKeydown}
  >{@render trigger()}</button>
  {#if open}
    <!-- tabindex lets a click on a disabled entry keep focus inside the menu. -->
    <div
      bind:this={popup}
      id={`${id}-menu`}
      class="menu-popup"
      role="menu"
      tabindex="-1"
      aria-label={label}
      onkeydown={menuKeydown}
      onclick={menuClick}
    >
      {@render children()}
    </div>
  {/if}
</div>

<style>
  .menu-root { position: relative; }
  .menu-trigger { display: grid; width: 2rem; height: 2rem; place-items: center; padding: 0; border: 0; border-radius: 8px; color: var(--ink3); background: transparent; cursor: pointer; }
  .toolbar .menu-trigger { color: var(--ink); }
  .menu-trigger:hover, .open .menu-trigger { color: var(--ink); background: var(--sunk); }
  .menu-trigger:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .menu-popup { position: absolute; z-index: 15; top: calc(100% + 0.4rem); right: 0; display: grid; width: max-content; min-width: 16.75rem; max-width: 22rem; padding: 0.375rem; border-radius: 12px; background: var(--card); box-shadow: 0 0 0 1px var(--line), 0 16px 44px rgba(20, 22, 25, 0.2); }
  .menu-popup:focus { outline: none; }
  .toolbar .menu-popup { z-index: 20; top: calc(100% + 0.55rem); width: 15.75rem; min-width: 0; }
  .above .menu-popup { top: auto; bottom: calc(100% + 0.4rem); }
</style>
