<script lang="ts">
  import { ApiError, VpnHubClient } from '$lib/api/client';
  import type { RouteConflict, RouteKind, RouteValue, VpnSummary } from '$lib/api/types';

  let {
    vpn,
    client,
    onclose,
    onsaved
  }: {
    vpn: VpnSummary;
    client: VpnHubClient;
    onclose: () => void;
    onsaved: () => void;
  } = $props();

  let kind = $state<RouteKind>('domain');
  let value = $state('');
  let end = $state('');
  let alias = $state('');
  let busy = $state(false);
  let error = $state('');
  let normalized = $state<RouteValue[]>([]);
  let conflicts = $state<RouteConflict[]>([]);

  async function preview() {
    busy = true;
    error = '';
    normalized = [];
    conflicts = [];
    try {
      const result = await client.previewRoute(vpn.id, {
        kind,
        value,
        end: kind === 'network' && end ? end : undefined,
        alias: kind === 'ip' && alias.trim() ? alias.trim() : undefined
      });
      normalized = result.routes;
      conflicts = result.conflicts;
    } catch (reason) {
      error = reason instanceof Error ? reason.message : 'Could not validate this route.';
    } finally {
      busy = false;
    }
  }

  async function save(transfer: boolean) {
    busy = true;
    error = '';
    try {
      await client.addRoute(vpn.id, {
        kind,
        value,
        end: kind === 'network' && end ? end : undefined,
        alias: kind === 'ip' && alias.trim() ? alias.trim() : undefined,
        transfer
      });
      onsaved();
    } catch (reason) {
      if (reason instanceof ApiError && reason.body.code === 'route_conflict') {
        conflicts = [reason.body as RouteConflict];
      } else {
        error = reason instanceof Error ? reason.message : 'Could not save this route.';
      }
    } finally {
      busy = false;
    }
  }
</script>

<div class="scrim" role="presentation" onclick={(event) => event.target === event.currentTarget && onclose()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="route-title">
    <header>
      <div>
        <p class="eyebrow">Traffic ownership</p>
        <h2 id="route-title">Add route to {vpn.name}</h2>
      </div>
      <button class="icon-button" aria-label="Close route dialog" onclick={onclose}>×</button>
    </header>

    <div class="body">
      <label>
        Route type
        <select bind:value={kind} onchange={() => { normalized = []; conflicts = []; }}>
          <option value="domain">Domain</option>
          <option value="ip">IP address</option>
          <option value="network">IP range / CIDR</option>
        </select>
      </label>
      <label>
        {kind === 'domain' ? 'Domain or wildcard' : kind === 'ip' ? 'IP address' : 'CIDR or first IP'}
        <input bind:value placeholder={kind === 'domain' ? '*.corp.example' : kind === 'ip' ? '10.20.0.8' : '10.20.0.0/24'} />
      </label>
      {#if kind === 'network'}
        <label>
          Last IP <span>(optional when CIDR is used)</span>
          <input bind:value={end} placeholder="10.20.0.255" />
        </label>
      {/if}
      {#if kind === 'ip'}
        <label>
          Local DNS name <span>(optional)</span>
          <input bind:value={alias} placeholder="servicename.internal" />
          <small>The sing-box DNS will resolve this exact name to the IP address.</small>
        </label>
      {/if}

      <button class="button secondary full" disabled={busy || !value.trim()} onclick={preview}>
        {busy ? 'Checking…' : 'Preview ownership'}
      </button>

      {#if normalized.length}
        <div class="preview">
          <span>Normalized destination</span>
          {#each normalized as route}
            <code>{route.alias ? `${route.alias} → ${route.value}` : route.value}</code>
          {/each}
        </div>
      {/if}

      {#if conflicts.length}
        <div class="conflict" role="alert">
          <strong>Route already owned</strong>
          {#each conflicts as conflict}
            <p><code>{conflict.existing}</code> belongs to <b>{conflict.owner}</b>.</p>
          {/each}
          <p>Transfer is explicit and can interrupt existing connections.</p>
        </div>
      {/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
    </div>

    <footer>
      <button class="button secondary" onclick={onclose}>Cancel</button>
      {#if conflicts.length}
        <button class="button danger" disabled={busy} onclick={() => save(true)}>Transfer route</button>
      {:else}
        <button class="button" disabled={busy || !normalized.length} onclick={() => save(false)}>Add route</button>
      {/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 20; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.82); backdrop-filter: blur(9px); }
  .dialog { width: min(34rem, 100%); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.5); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .body { display: grid; gap: 1rem; padding: 1.3rem; }
  label { display: grid; gap: 0.45rem; color: var(--muted); font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em; }
  label span { font-weight: 400; }
  label small { color: var(--muted); font-size: 0.68rem; font-weight: 400; letter-spacing: 0; line-height: 1.4; }
  .full { width: 100%; justify-content: center; }
  .preview, .conflict { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; padding: 0.8rem; border: 1px solid var(--line); color: var(--muted); font-size: 0.76rem; }
  .preview code { color: var(--blue); }
  .conflict { display: block; border-color: rgba(255, 183, 77, 0.35); background: rgba(255, 183, 77, 0.06); }
  .conflict strong { color: var(--amber); }
  .conflict p { margin: 0.45rem 0 0; }
  .conflict code { color: var(--text); }
  .error { margin: 0; color: var(--coral); font-size: 0.8rem; }
</style>
