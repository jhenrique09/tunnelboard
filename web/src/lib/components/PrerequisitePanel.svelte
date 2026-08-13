<script lang="ts">
  import type { PrerequisiteReport } from '$lib/api/types';
  import StatusBadge from './StatusBadge.svelte';

  let {
    report,
    busy,
    oncheck,
    oninstall
  }: {
    report: PrerequisiteReport;
    busy: boolean;
    oncheck: (deep: boolean) => void;
    oninstall: (version: string) => void;
  } = $props();

  const singBox = $derived(report.checks.find((check) => check.id === 'sing_box_binary'));
</script>

<section class="prerequisites" aria-labelledby="prerequisite-title">
  <div class="section-heading">
    <div>
      <p class="eyebrow">Host readiness</p>
      <h2 id="prerequisite-title">Prerequisites</h2>
      <p>{report.platform} · {report.architecture}</p>
    </div>
    <div class="actions">
      {#if singBox && singBox.status !== 'ready' && singBox.expected_version}
        <button class="button install" disabled={busy} onclick={() => oninstall(singBox.expected_version ?? '')}>
          Install sing-box {singBox.expected_version}
        </button>
      {/if}
      <button class="button secondary" disabled={busy} onclick={() => oncheck(false)}>Check again</button>
      <button class="button" disabled={busy} onclick={() => oncheck(true)}>Run deep probe</button>
    </div>
  </div>

  <div class="check-grid">
    {#each report.checks as check (check.id)}
      <article>
        <StatusBadge status={check.status} />
        <h3>{check.id.replaceAll('_', ' ')}</h3>
        <p>{check.message}</p>
        {#if check.remediation && check.status !== 'ready'}
          <small>{check.remediation}</small>
        {/if}
      </article>
    {/each}
  </div>
</section>

<style>
  .prerequisites { display: grid; gap: 1.25rem; }
  .section-heading { display: flex; align-items: end; justify-content: space-between; gap: 1rem; }
  .section-heading p:not(.eyebrow) { margin: 0.4rem 0 0; color: var(--muted); }
  .actions { display: flex; gap: 0.65rem; flex-wrap: wrap; }
  .actions .install { border-color: var(--blue); color: #03101c; background: var(--blue); }
  .check-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border: 1px solid var(--line); }
  article { min-height: 9.5rem; padding: 1.1rem; border-right: 1px solid var(--line); border-bottom: 1px solid var(--line); background: rgba(11, 19, 27, 0.6); }
  article:nth-child(3n) { border-right: 0; }
  h3 { margin: 1rem 0 0.35rem; font-size: 0.92rem; text-transform: capitalize; }
  article p { margin: 0; color: var(--text); font-size: 0.82rem; line-height: 1.45; }
  small { display: block; margin-top: 0.65rem; color: var(--muted); line-height: 1.4; }
  @media (max-width: 850px) {
    .check-grid { grid-template-columns: 1fr; }
    article, article:nth-child(3n) { border-right: 0; }
    .section-heading { align-items: start; flex-direction: column; }
  }
</style>
