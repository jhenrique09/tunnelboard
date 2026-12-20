<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { Check, ClipboardPaste, Copy, Download, Upload, X } from '@lucide/svelte';
  import { untrack } from 'svelte';
  import { ApiError, type TunnelBoardClient } from '#lib/api/client.ts';
  import type { ConnectionArchiveInspection, OperationRecord, VpnSummary } from '#lib/api/types.ts';
  import { t } from '#lib/i18n.ts';
  import { userFacingError } from '#lib/userError.ts';
  import { omittedCredentialsNotice } from '#lib/backendNotices.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';

  let {
    mode,
    vpns,
    client,
    onclose,
    onimported
  }: {
    mode: 'export' | 'import';
    vpns: VpnSummary[];
    client: TunnelBoardClient;
    onclose: () => void;
    onimported: (operation: OperationRecord) => void;
  } = $props();

  let selected = $state<string[]>(
    untrack(() => mode === 'export' ? vpns.map((vpn) => vpn.id) : [])
  );
  let includeCredentials = $state(false);
  let secretKey = $state('');
  let revealedKey = $state('');
  let omittedCredentials = $state<string | null>(null);
  let archive = $state<File | null>(null);
  let inspection = $state<ConnectionArchiveInspection | null>(null);
  let busy = $state(false);
  let error = $state('');
  let invalidKey = $state(false);
  let keyCopied = $state(false);

  function close() {
    revealedKey = '';
    omittedCredentials = null;
    secretKey = '';
    keyCopied = false;
    onclose();
  }

  function toggle(name: string, checked: boolean) {
    selected = checked
      ? [...selected, name]
      : selected.filter((item) => item !== name);
  }

  async function exportSelected() {
    if (busy) return;
    busy = true;
    error = '';
    try {
      const result = await client.exportConnections(selected, includeCredentials);
      if (!result) return;
      keyCopied = false;
      revealedKey = result.secret_key ?? '';
      // Only an export with credentials has a key, and only such an export can
      // leave one out; the key view is where that is reported.
      omittedCredentials = omittedCredentialsNotice(result.omitted_credentials);
      if (!revealedKey) close();
    } catch (reason) {
      error = userFacingError(reason, t('transfer_export_failed'));
    } finally {
      busy = false;
    }
  }

  async function copyRevealedKey() {
    if (!revealedKey) return;
    error = '';
    try {
      await client.writeClipboardText(revealedKey);
      keyCopied = true;
    } catch {
      keyCopied = false;
      error = t('transfer_key_copy_failed');
    }
  }

  async function chooseArchive(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    archive = input.files?.[0] ?? null;
    inspection = null;
    selected = [];
    secretKey = '';
    invalidKey = false;
    error = '';
    if (!archive) return;
    busy = true;
    try {
      inspection = await client.inspectConnectionArchive(archive);
      selected = inspection.connections.map((item) => item.name);
    } catch (reason) {
      error = userFacingError(reason, t('transfer_import_invalid'));
    } finally {
      busy = false;
    }
  }

  async function importSelected(restoreCredentials = true) {
    if (busy || !archive) return;
    busy = true;
    error = '';
    invalidKey = false;
    try {
      const operation = await client.importConnections(
        archive,
        selected,
        secretKey.trim(),
        restoreCredentials
      );
      secretKey = '';
      onimported(operation);
      close();
    } catch (reason) {
      if (reason instanceof ApiError && reason.body.code === 'error.archive_key_invalid') {
        invalidKey = true;
        error = t('transfer_key_invalid');
      } else {
        error = userFacingError(reason, t('transfer_import_failed'));
      }
    } finally {
      busy = false;
    }
  }

  async function pasteSecretKey() {
    if (busy) return;
    error = '';
    invalidKey = false;
    try {
      secretKey = (await client.readClipboardText()).trim();
    } catch {
      error = t('transfer_key_paste_failed');
    }
  }
</script>

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && !(revealedKey && !keyCopied) && close())} aria-modal="true" aria-labelledby="transfer-title">
    <header>
      <div>
        <p class="eyebrow">{t('transfer_eyebrow')}</p>
        <h2 id="transfer-title">{t(mode === 'export' ? 'transfer_export_title' : 'transfer_import_title')}</h2>
      </div>
      <button class="icon-button" disabled={busy} aria-label={t('common_close')} onclick={close}><X size={16} /></button>
    </header>

    <div class="body">
      {#if mode === 'export'}
        {#if revealedKey}
          <div class="key-warning" role="status">
            <strong>{t('transfer_key_title')}</strong>
            <p>{t('transfer_key_once')}</p>
            <div class="key-row">
              <output>{revealedKey}</output>
              <button class="button secondary copy-key" type="button" onclick={copyRevealedKey} aria-live="polite">
                {#if keyCopied}<Check size={15} /> {t('transfer_key_copied')}{:else}<Copy size={15} /> {t('transfer_key_copy')}{/if}
              </button>
            </div>
          </div>
          {#if omittedCredentials}<p class="warning-box" role="alert">{omittedCredentials}</p>{/if}
        {:else}
          <p>{t('transfer_export_description')}</p>
          <fieldset>
            <legend>{t('transfer_select_connections')}</legend>
            {#each vpns as vpn (vpn.id)}
              <label class="choice"><input type="checkbox" checked={selected.includes(vpn.id)} onchange={(event) => toggle(vpn.id, event.currentTarget.checked)} /> <span>{vpn.name}</span></label>
            {/each}
          </fieldset>
          <label class="choice credential"><input type="checkbox" bind:checked={includeCredentials} /> <span><strong>{t('transfer_include_credentials')}</strong><small>{t('transfer_credentials_help')}</small></span></label>
        {/if}
      {:else}
        <p>{t('transfer_import_description')}</p>
        <label class="file-field">
          <span>{t('transfer_json_file')}</span>
          <input type="file" accept="application/json,.json" disabled={busy} onchange={chooseArchive} />
          <span class="file-picker">
            <strong>{t('transfer_choose_json_file')}</strong>
            <small>{archive?.name ?? t('transfer_no_file_selected')}</small>
          </span>
        </label>
        {#if inspection}
          <fieldset>
            <legend>{t('transfer_select_connections')}</legend>
            {#each inspection.connections as item (item.name)}
              <label class="choice"><input type="checkbox" checked={selected.includes(item.name)} onchange={(event) => toggle(item.name, event.currentTarget.checked)} /> <span>{item.name}</span></label>
            {/each}
          </fieldset>
          {#if inspection.connections.some((item) => item.conflict && selected.includes(item.name))}
            <p role="status">{t('transfer_will_overwrite')}</p>
          {/if}
          {#if inspection.requires_key}
            <div class="secret-key-field">
              <label for="connection-archive-secret-key">{t('transfer_secret_key')}</label>
              <span class="secret-key-row">
                <input id="connection-archive-secret-key" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" bind:value={secretKey} disabled={busy} />
                <button class="button secondary paste-key" type="button" disabled={busy} onclick={pasteSecretKey}>
                  <ClipboardPaste size={15} /> {t('transfer_key_paste')}
                </button>
              </span>
            </div>
          {/if}
        {/if}
      {/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      {#if invalidKey}<p class="warning-box">{t('transfer_without_passwords_question')}</p>{/if}
    </div>

    <footer>
      {#if revealedKey}
        <button class="button" onclick={close}>{t('transfer_key_saved')}</button>
      {:else}
        <button class="button secondary" disabled={busy} onclick={close}>{t('common_cancel')}</button>
        {#if invalidKey}
          <button class="button secondary" disabled={busy} onclick={() => importSelected(false)}>{t('transfer_continue_without_passwords')}</button>
        {/if}
        <button class="button" disabled={busy || selected.length === 0 || (mode === 'import' && !inspection)} onclick={() => mode === 'export' ? exportSelected() : importSelected(true)}>
          {#if mode === 'export'}<Download size={15} />{:else}<Upload size={15} />{/if}
          {t(mode === 'export' ? 'transfer_export_action' : 'transfer_import_action')}
        </button>
      {/if}
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 70; display: grid; place-items: center; padding: 1rem; }
  .dialog { width: min(38rem, 100%); max-height: calc(100vh - 2rem); overflow: auto; }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { justify-content: flex-end; }
  .body { display: grid; gap: 1rem; }
  .body > p { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.5; }
  fieldset { display: grid; gap: 0.4rem; max-height: 17rem; margin: 0; padding: 0.75rem; overflow: auto; border: 1px solid var(--line); border-radius: 10px; }
  legend { padding: 0 0.35rem; color: var(--ink2); font-size: 0.8rem; }
  .choice { display: flex; align-items: flex-start; gap: 0.6rem; padding: 0.4rem; font-size: 0.84rem; }
  .choice input { width: 1rem; min-height: 1rem; margin: 0.15rem 0 0; }
  .choice span { display: grid; gap: 0.2rem; }
  .choice small { color: var(--ink3); font-size: 0.74rem; font-weight: 400; }
  .credential { padding: 0.7rem; border-radius: 10px; background: var(--sunk); }
  .file-field, .secret-key-field, .body > label:not(.choice) { display: grid; gap: 0.4rem; color: var(--ink2); font-size: 0.8rem; }
  .file-field input { position: absolute; width: 1px; height: 1px; opacity: 0; }
  .file-picker { display: grid; gap: 0.3rem; min-height: 4.5rem; place-items: center; align-content: center; padding: 0.8rem; border: 1px dashed var(--line2); border-radius: 10px; color: var(--acc); background: var(--sunk); text-align: center; cursor: pointer; }
  .file-picker small { max-width: 100%; overflow-wrap: anywhere; color: var(--ink3); font-weight: 400; }
  .file-field input:focus-visible + .file-picker { outline: 2px solid var(--acc); outline-offset: 2px; }
  .file-field input:disabled + .file-picker { cursor: not-allowed; opacity: 0.45; }
  .secret-key-row { display: flex; align-items: stretch; gap: 0.55rem; }
  .secret-key-row input { min-width: 0; flex: 1; }
  .paste-key { flex: 0 0 auto; }
  .error { color: var(--danger) !important; }
  .warning-box, .key-warning { padding: 0.8rem; border: 1px solid color-mix(in srgb, var(--warn) 35%, transparent); border-radius: 10px; background: color-mix(in srgb, var(--warn) 7%, var(--card)); }
  .key-warning { display: grid; gap: 0.65rem; }
  .key-warning p { margin: 0; color: var(--ink2); font-size: 0.82rem; line-height: 1.5; }
  .key-row { display: flex; align-items: flex-start; gap: 0.55rem; }
  output { min-width: 0; min-height: 2.25rem; flex: 1; padding: 0.4375rem 0.65rem; overflow-wrap: anywhere; border: 1px solid var(--line2); border-radius: 8px; background: var(--paper); font-family: ui-monospace, monospace; font-size: 0.8125rem; line-height: 1.25rem; user-select: all; }
  .copy-key { min-height: 2.25rem; flex: 0 0 auto; padding: 0.4375rem 0.75rem; font-size: 0.8125rem; line-height: 1.25rem; }
  @media (max-width: 520px) { .key-row, .secret-key-row { flex-direction: column; } .key-row { align-items: stretch; } .copy-key, .paste-key { justify-content: center; } }
</style>
