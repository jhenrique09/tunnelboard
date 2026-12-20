<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import '@fontsource-variable/dm-sans/wght.css';
  import '@fontsource-variable/dm-sans/wght-italic.css';
  import '../styles.css';
  import { initializeLocale } from '#lib/i18n.ts';
  import { initializeTheme } from '#lib/theme.ts';

  let { children } = $props();
  initializeLocale();
  initializeTheme();

  function restrictContextMenu(event: MouseEvent) {
    const target = event.target;
    if (!(target instanceof HTMLElement) ||
        !(target.closest('input, textarea') || target.isContentEditable)) {
      event.preventDefault();
    }
  }
</script>

<svelte:document oncontextmenu={restrictContextMenu} />

{@render children()}
