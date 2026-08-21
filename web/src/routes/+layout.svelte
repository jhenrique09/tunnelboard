<script lang="ts">
  import '../styles.css';
  import { initializeLocale } from '$lib/i18n';

  let { children } = $props();
  initializeLocale();
</script>

{@render children()}
