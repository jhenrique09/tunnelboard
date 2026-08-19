<script lang="ts">
  let {
    status,
    label = status.replace('_', ' ')
  }: { status: string; label?: string } = $props();
</script>

<span class:positive={status === 'ready' || status === 'connected'} class:negative={status === 'missing' || status === 'incompatible' || status === 'failed' || status === 'unsupported' || status === 'untrusted'} class:warning={status === 'stopped' || status === 'warning' || status === 'degraded' || status === 'not_checked' || status === 'auth_required' || status === 'outdated'}>
  <i></i>{label}
</span>

<style>
  span {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    width: fit-content;
    color: var(--muted);
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }

  i {
    width: 0.48rem;
    height: 0.48rem;
    border-radius: 50%;
    background: currentColor;
    box-shadow: 0 0 0.6rem currentColor;
  }

  .positive { color: var(--mint); }
  .negative { color: var(--coral); }
  .warning { color: var(--amber); }
</style>
