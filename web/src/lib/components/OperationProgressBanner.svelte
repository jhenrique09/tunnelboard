<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import type { OperationRecord } from '#lib/api/types.ts';
  import { formatMessage } from '#lib/i18n.ts';

  let {
    operation,
    connection = null
  }: {
    operation: OperationRecord;
    connection?: string | null;
  } = $props();

  // Some internal steps intentionally have no visible copy. Retain the preceding
  // label for this operation instead of briefly rendering an empty progress row.
  let label = $state('');
  let operationId = '';
  $effect(() => {
    if (operationId !== operation.id) label = '';
    operationId = operation.id;
    const next = formatMessage(operation.message_code, operation.message_arguments);
    if (next) label = next;
  });
</script>

{#if label}
  <div class="operation-banner" role="status">
    <span class="spinner" aria-hidden="true"></span>
    <strong>
      {#if connection}<span class="connection">{connection}</span>{' - '}{/if}{label}
    </strong>
  </div>
{/if}

<style>
  .operation-banner { display: flex; width: 100%; align-items: center; gap: 0.8rem; padding: 0.9rem; border-radius: 10px; color: var(--ink); background: var(--card); box-shadow: var(--dialog-shadow); }
  .spinner { width: 1.05rem; height: 1.05rem; flex: 0 0 auto; border: 2px solid var(--line2); border-top-color: var(--acc); border-radius: 50%; animation: spin 0.8s linear infinite; }
  strong { font-size: 0.78rem; font-weight: 500; line-height: 1.4; }
  .connection { font-weight: 650; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
</style>
