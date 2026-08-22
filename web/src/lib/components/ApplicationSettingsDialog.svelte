<script lang="ts">
  import { untrack } from 'svelte';
  import { X } from '@lucide/svelte';
  import type { ApplicationPreferences } from '$lib/api/types';
  import { t } from '$lib/i18n';
  import type { ThemePreference } from '$lib/theme';

  let {
    preferences,
    themePreference,
    busy = false,
    onclose,
    onsave
  }: {
    preferences: ApplicationPreferences;
    themePreference: ThemePreference;
    busy?: boolean;
    onclose: () => void;
    onsave: (preferences: ApplicationPreferences, theme: ThemePreference) => void;
  } = $props();

  let showInTray = $state(untrack(() => preferences.show_in_tray));
  let startAtLogin = $state(untrack(() => preferences.start_at_login));
  let locale = $state(untrack(() => preferences.locale));
  let theme = $state<ThemePreference>(untrack(() => themePreference));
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
      <label class="setting">
        <span>
          <strong>{t('settings_theme_label')}</strong>
          <small>{t('settings_theme_help')}</small>
        </span>
        <select bind:value={theme}>
          <option value="system">{t('theme_system')}</option>
          <option value="light">{t('theme_light')}</option>
          <option value="dark">{t('theme_dark')}</option>
        </select>
      </label>
    </div>

    <footer>
      <button class="button secondary" disabled={busy} onclick={onclose}>{t('common_cancel')}</button>
      <button
        class="button"
        disabled={busy}
        onclick={() => onsave({ show_in_tray: showInTray, start_at_login: startAtLogin, locale }, theme)}
      >{busy ? t('common_saving') : t('common_save_settings')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 1rem; background: rgba(24, 26, 29, 0.36); backdrop-filter: blur(4px); }
  .dialog { width: min(37.5rem, 100%); max-height: calc(100vh - 2rem); overflow: auto; border: 0; border-radius: 14px; background: var(--card); box-shadow: var(--dialog-shadow); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 1.2rem 1.75rem; }
  header { border-bottom: 1px solid var(--line); }
  footer { justify-content: flex-end; border-top: 1px solid var(--line); }
  h2 { font-size: 1.5rem; font-weight: 500; }
  .body { display: grid; }
  .setting { display: flex; align-items: center; justify-content: space-between; gap: 2rem; padding: 1.125rem 1.75rem; border-bottom: 1px solid var(--line); cursor: pointer; }
  .setting:last-child { border-bottom: 0; }
  .setting:hover { background: var(--sunk); }
  .setting span { display: grid; gap: 0.32rem; }
  .setting strong { font-size: 0.9rem; font-weight: 500; }
  .setting small { max-width: 27rem; color: var(--ink2); font-size: 0.8rem; line-height: 1.5; }
  .setting input { appearance: none; position: relative; flex: 0 0 auto; width: 2.75rem; height: 1.625rem; min-height: 1.625rem; margin: 0; padding: 0; border: 0; border-radius: 1rem; background: var(--line2); transition: background 120ms ease; }
  .setting input::after { position: absolute; top: 0.19rem; left: 0.2rem; width: 1.22rem; height: 1.22rem; border-radius: 50%; background: var(--card); box-shadow: 0 1px 3px rgba(0, 0, 0, .25); content: ''; transition: transform 120ms ease; }
  .setting input:checked { background: var(--acc); }
  .setting input:checked::after { transform: translateX(1.13rem); }
  .setting input:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  .setting select { width: auto; min-width: 12.25rem; }
  @media (max-width: 560px) { .setting { align-items: flex-start; flex-direction: column; gap: 0.85rem; } .setting select { width: 100%; } }
</style>
