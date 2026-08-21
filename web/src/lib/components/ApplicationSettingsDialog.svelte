<script lang="ts">
  import { untrack } from 'svelte';
  import { X } from '@lucide/svelte';
  import type { ApplicationPreferences } from '$lib/api/types';
  import { t } from '$lib/i18n';

  let {
    preferences,
    busy = false,
    onclose,
    onsave
  }: {
    preferences: ApplicationPreferences;
    busy?: boolean;
    onclose: () => void;
    onsave: (preferences: ApplicationPreferences) => void;
  } = $props();

  let showInTray = $state(untrack(() => preferences.show_in_tray));
  let startAtLogin = $state(untrack(() => preferences.start_at_login));
  let locale = $state(untrack(() => preferences.locale));
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && !busy && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="settings-title">
    <header>
      <div>
        <p class="eyebrow">{t('settings_eyebrow')}</p>
        <h2 id="settings-title">{t('settings_title')}</h2>
      </div>
      <button class="icon-button" disabled={busy} aria-label={t('settings_close')} onclick={onclose}><X size={16} /></button>
    </header>

    <div class="body">
      <label class="setting">
        <span>
          <strong>{t('settings_tray_label')}</strong>
          <small>{t('settings_tray_help')}</small>
        </span>
        <input type="checkbox" role="switch" bind:checked={showInTray} />
      </label>
      <label class="setting">
        <span>
          <strong>{t('settings_login_label')}</strong>
          <small>{t('settings_login_help')}</small>
        </span>
        <input type="checkbox" role="switch" bind:checked={startAtLogin} />
      </label>
      <label class="setting">
        <span>
          <strong>{t('settings_language_label')}</strong>
          <small>{t('settings_language_help')}</small>
        </span>
        <select bind:value={locale}>
          <option value="system">{t('locale_system')}</option>
          <option value="en">{t('locale_en')}</option>
          <option value="pt-BR">{t('locale_pt_br')}</option>
        </select>
      </label>
    </div>

    <footer>
      <button class="button secondary" disabled={busy} onclick={onclose}>{t('common_cancel')}</button>
      <button
        class="button"
        disabled={busy}
        onclick={() => onsave({ show_in_tray: showInTray, start_at_login: startAtLogin, locale })}
      >{busy ? t('common_saving') : t('common_save_settings')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 1rem; background: rgba(2, 7, 12, 0.94); backdrop-filter: blur(9px); }
  .dialog { width: min(36rem, 100%); border: 1px solid var(--line-strong); background: var(--panel); box-shadow: 0 1.5rem 6rem rgba(0, 0, 0, 0.55); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.3rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.15rem; }
  .body { display: grid; }
  .setting { display: flex; align-items: center; justify-content: space-between; gap: 2rem; padding: 1.2rem 1.3rem; border-bottom: 1px solid var(--line); cursor: pointer; }
  .setting:last-child { border-bottom: 0; }
  .setting:hover { background: rgba(255, 255, 255, 0.018); }
  .setting span { display: grid; gap: 0.32rem; }
  .setting strong { font-size: 0.82rem; }
  .setting small { max-width: 27rem; color: var(--muted); font-size: 0.72rem; line-height: 1.45; }
  .setting input { appearance: none; position: relative; flex: 0 0 auto; width: 2.5rem; height: 1.4rem; min-height: 1.4rem; margin: 0; padding: 0; border: 1px solid var(--line-strong); border-radius: 1rem; background: #071019; transition: background 120ms ease, border-color 120ms ease; }
  .setting input::after { position: absolute; top: 0.18rem; left: 0.2rem; width: 0.92rem; height: 0.92rem; border-radius: 50%; background: var(--muted); content: ''; transition: transform 120ms ease, background 120ms ease; }
  .setting input:checked { border-color: var(--mint); background: rgba(73, 229, 180, 0.18); }
  .setting input:checked::after { background: var(--mint); transform: translateX(1.05rem); }
  .setting input:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  .setting select { width: auto; min-width: 12rem; }
</style>
