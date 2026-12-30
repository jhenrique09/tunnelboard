<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  // "Find the VPN for an address": asks every connection's own DNS and offers to
  // route the name. What an answer means is decided in lib/nameLookup.ts.
  import { X } from '@lucide/svelte';
  import { ApiError, type TunnelBoardClient } from '#lib/api/client.ts';
  import type { NameLookup, RouteConflict, VpnSummary } from '#lib/api/types.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';
  import { t } from '#lib/i18n.ts';
  import { defaultScope, lookupRoute, presentLookup } from '#lib/nameLookup.ts';
  import { userFacingError } from '#lib/userError.ts';

  let { client, vpns, pendingRoutes, canApply, onclose, onsaved, onapply }: {
    client: TunnelBoardClient;
    vpns: VpnSummary[];
    /** Saved routes are waiting to be applied. */
    pendingRoutes: boolean;
    canApply: boolean;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
    onapply: () => void;
  } = $props();

  const id = $props.id();
  let address = $state('');
  let result = $state<NameLookup | null>(null);
  let connection = $state('');
  let scope = $state<'suffix' | 'exact'>('exact');
  let searching = $state(false);
  let saving = $state(false);
  let failure = $state('');
  let added = $state('');

  const shown = $derived(result ? presentLookup(result, vpns) : null);

  async function search(event: SubmitEvent) {
    event.preventDefault();
    if (!address.trim() || searching) return;
    searching = true;
    result = null;
    failure = '';
    added = '';
    try {
      const next = await client.lookupName(address.trim());
      const presented = presentLookup(next, vpns);
      connection = presented.choices[0] ?? '';
      scope = defaultScope(next, presented.outcome);
      result = next;
    } catch (reason) {
      failure = userFacingError(reason, t('name_lookup_failed'));
    } finally {
      searching = false;
    }
  }

  async function add() {
    if (!result || !connection) return;
    const route = lookupRoute(result, scope);
    saving = true;
    failure = '';
    try {
      await client.addRoute(connection, { kind: 'domain', value: route });
      added = t('name_lookup_added', { route, connection });
      result = null;
      await onsaved();
    } catch (reason) {
      if (reason instanceof ApiError && reason.body.code === 'error.route_conflict') {
        const { owner, existing } = reason.body as RouteConflict;
        failure = t('name_lookup_conflict', { owner, existing });
      } else {
        failure = userFacingError(reason, t('name_lookup_add_failed'));
      }
    } finally {
      saving = false;
    }
  }
</script>

<div class="scrim" role="presentation">
  <div class="dialog name-lookup" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !saving && onclose())} aria-modal="true" aria-labelledby={`${id}-title`}>
    <header>
      <div>
        <h2 id={`${id}-title`}>{t('name_lookup_title')}</h2>
        <p>{t('name_lookup_description')}</p>
      </div>
      <button class="icon-button" aria-label={t('confirmation_close')} disabled={saving} onclick={onclose}><X size={16} /></button>
    </header>
    <div class="body">
      <form onsubmit={search}>
        <label>
          {t('name_lookup_address')}
          <input bind:value={address} disabled={searching || saving} placeholder="intranet.example.com" autocapitalize="none" autocomplete="off" spellcheck="false" />
        </label>
        <button class="button secondary" type="submit" disabled={!address.trim() || searching || saving} aria-busy={searching}>{t('name_lookup_search')}</button>
      </form>
      <div class="answer" aria-live="polite">
        {#if searching}
          <p>{t('name_lookup_searching')}</p>
        {:else if added}
          <p class="done">{added}</p>
        {:else if shown}
          <p class={{ strong: shown.outcome !== 'public' }}>{shown.message}</p>
          {#each shown.notes as note (note)}<p class="note">{note}</p>{/each}
        {/if}
      </div>
      {#if result && shown?.choices.length}
        {#if shown.choices.length > 1}
          <label>
            {t('name_lookup_connection')}
            <select bind:value={connection} disabled={saving}>
              {#each shown.choices as name (name)}<option value={name}>{name}</option>{/each}
            </select>
          </label>
        {/if}
        {#if result.suffix}
          <fieldset disabled={saving}>
            <legend>{t('name_lookup_scope')}</legend>
            <label class="choice">
              <input type="radio" name={`${id}-scope`} value="suffix" bind:group={scope} />
              <span>{t('name_lookup_scope_suffix', { domain: result.suffix.slice(2) })}<small>{t('name_lookup_scope_suffix_help')}</small></span>
            </label>
            <label class="choice">
              <input type="radio" name={`${id}-scope`} value="exact" bind:group={scope} />
              <span>{t('name_lookup_scope_exact', { host: result.host })}</span>
            </label>
          </fieldset>
        {/if}
      {/if}
      {#if failure}<p class="failure" role="alert">{failure}</p>{/if}
    </div>
    <footer>
      <button class="button secondary" disabled={saving} onclick={onclose}>{t('common_close')}</button>
      {#if result && connection}
        <button class="button" disabled={saving} aria-busy={saving} onclick={add}>{t('name_lookup_add', { connection })}</button>
      {:else if pendingRoutes && (added || shown?.outcome === 'owned' || shown?.outcome === 'automatic')}
        <button class="button" disabled={!canApply} title={!canApply ? t('routing_must_run_apply') : undefined} onclick={onapply}>{t('name_lookup_apply')}</button>
      {/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 80; display: grid; place-items: center; padding: 1rem; }
  .name-lookup { width: min(36rem, 100%); }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.75rem; }
  header p { margin: 0.35rem 0 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.45; }
  .body { display: grid; align-content: start; gap: 0.9rem; }
  form { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: end; gap: 0.6rem; }
  label { display: grid; gap: 0.4rem; color: var(--ink2); font-size: 0.81rem; }
  .answer { display: grid; gap: 0.4rem; }
  .answer p { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; overflow-wrap: anywhere; }
  .answer .strong { color: var(--ink); }
  .answer .done { color: var(--ok); }
  .answer .note { color: var(--ink3); font-size: 0.78rem; }
  fieldset { display: grid; gap: 0.6rem; margin: 0; padding: 0; border: 0; }
  legend { margin-bottom: 0.4rem; padding: 0; color: var(--ink2); font-size: 0.81rem; }
  .choice { grid-template-columns: auto minmax(0, 1fr); align-items: start; gap: 0.55rem; color: var(--ink); font-size: 0.84rem; }
  .choice input { width: 1rem; min-height: 1rem; margin-top: 0.1rem; }
  .choice span { display: grid; gap: 0.15rem; overflow-wrap: anywhere; }
  .choice small { color: var(--ink3); font-size: 0.75rem; line-height: 1.4; }
  footer { display: flex; justify-content: flex-end; gap: 0.5rem; }
  .failure { margin: 0; color: var(--danger); font-size: 0.8rem; }
</style>
