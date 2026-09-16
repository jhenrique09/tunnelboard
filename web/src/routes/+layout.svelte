<script lang="ts">
  import '@fontsource-variable/dm-sans/wght.css';
  import '@fontsource-variable/dm-sans/wght-italic.css';
  import '../styles.css';
  import { initializeLocale } from '$lib/i18n';
  import { initializeTheme } from '$lib/theme';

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
