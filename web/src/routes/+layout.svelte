<script lang="ts">
  import '../styles.css';
  import { initializeLocale } from '$lib/i18n';
  import { initializeTheme } from '$lib/theme';

  let { children } = $props();
  initializeLocale();
  initializeTheme();
</script>

{@render children()}
