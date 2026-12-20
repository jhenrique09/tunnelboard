<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { untrack } from 'svelte';
  import { X } from '@lucide/svelte';
  import type { ApplicationPreferences, UnavailablePageInfo } from '#lib/api/types.ts';
  import { t } from '#lib/i18n.ts';
  import type { ThemePreference } from '#lib/theme.ts';
  import { dialogEscape, dialogFocus } from '#lib/dialogFocus.ts';
  import { unavailablePageCertificateView, type UnavailablePageLoad } from '#lib/unavailablePage.ts';

  let {
    preferences,
    themePreference,
    busy = false,
    blocked = false,
    error = '',
    unavailablePage = null,
    unavailablePageLoad = 'loading',
    routingServiceOutdated = false,
    certificateBusy = false,
    onclose,
    onsave,
    onprepareuninstall,
    oninstallcertificate,
    onremovecertificate,
    onretrycertificate
  }: {
    preferences: ApplicationPreferences;
    themePreference: ThemePreference;
    busy?: boolean;
    blocked?: boolean;
    error?: string;
    unavailablePage?: UnavailablePageInfo | null;
    unavailablePageLoad?: UnavailablePageLoad;
    routingServiceOutdated?: boolean;
    certificateBusy?: boolean;
    onclose: () => void;
    onsave: (preferences: ApplicationPreferences, theme: ThemePreference) => void;
    onprepareuninstall: () => void;
    oninstallcertificate: () => void;
    onremovecertificate: () => void;
    onretrycertificate: () => void;
  } = $props();

  let showInTray = $state(untrack(() => preferences.show_in_tray));
  let startAtLogin = $state(untrack(() => preferences.start_at_login));
  let locale = $state(untrack(() => preferences.locale));
  let theme = $state<ThemePreference>(untrack(() => themePreference));
  let showUnavailablePage = $state(untrack(() => preferences.unavailable_page));
  const certificate = $derived(
    unavailablePageCertificateView(unavailablePage, unavailablePageLoad, routingServiceOutdated)
  );
  const controlsLocked = $derived(busy || blocked || certificateBusy);
</script>

<div class="scrim" role="presentation" inert={blocked} aria-hidden={blocked}>
  <div class="dialog" role="dialog" {@attach dialogFocus} {@attach dialogEscape(() => !busy && !blocked && onclose())} aria-modal="true" aria-labelledby="settings-title">
    <header>
      <div>
        <h2 id="settings-title">{t('settings_title')}</h2>
        <p>{t('settings_description')}</p>
      </div>
      <button class="icon-button" disabled={busy || blocked} aria-label={t('settings_close')} onclick={onclose}><X size={16} /></button>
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
      <div class="setting-group">
        <label class="setting">
          <span>
            <strong>{t('settings_unavailable_page_label')}</strong>
            <small>{t('settings_unavailable_page_help')}</small>
          </span>
          <input type="checkbox" role="switch" bind:checked={showUnavailablePage} />
        </label>
        {#if showUnavailablePage}
          <div class="certificate" aria-live="polite">
            <span>
              <strong>{t('settings_unavailable_page_https_label')}</strong>
              <small>{t(certificate.message)}</small>
            </span>
            {#each certificate.actions as action (action)}
              {#if action === 'install'}
                <button class="button secondary" disabled={controlsLocked} onclick={oninstallcertificate}>
                  {t('settings_unavailable_page_install')}
                </button>
              {:else if action === 'remove'}
                <button class="button secondary" disabled={controlsLocked} onclick={onremovecertificate}>
                  {t('settings_unavailable_page_remove')}
                </button>
              {:else}
                <button class="button secondary" disabled={controlsLocked} onclick={onretrycertificate}>
                  {t('common_retry')}
                </button>
              {/if}
            {/each}
          </div>
        {/if}
      </div>
      <div class="uninstall-note">
        <strong>{t('settings_uninstall_title')}</strong>
        <small>{t('settings_uninstall_help')}</small>
        <button class="button danger uninstall-action" disabled={busy || blocked} onclick={onprepareuninstall}>
          {t('settings_uninstall_action')}
        </button>
      </div>
    </div>

    <footer>
      {#if error}<p class="settings-error" role="alert">{error}</p>{/if}
      <button class="button secondary" disabled={busy || blocked} onclick={onclose}>{t('common_cancel')}</button>
      <button
        class="button"
        disabled={controlsLocked}
        onclick={() => onsave({ show_in_tray: showInTray, start_at_login: startAtLogin, locale, unavailable_page: showUnavailablePage }, theme)}
      >{busy ? t('common_saving') : t('common_save_settings')}</button>
    </footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; padding: 1.75rem; background: rgba(24, 26, 29, 0.36); backdrop-filter: blur(4px); }
  .dialog { width: min(37.5rem, 100%); max-height: calc(100vh - 3.5rem); overflow: auto; border: 0; border-radius: 14px; background: var(--card); box-shadow: var(--dialog-shadow); }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; padding: 1.625rem 1.75rem 1.25rem; }
  header p { max-width: 31rem; margin: 0.375rem 0 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.45; }
  footer { display: flex; align-items: center; justify-content: flex-end; gap: 0.625rem; padding: 1rem 1.75rem; border-top: 1px solid var(--line); }
  h2 { font-size: 1.5rem; line-height: 2rem; font-weight: 500; }
  .body { display: grid; padding: 0 1.75rem; }
  .setting { display: flex; align-items: flex-start; justify-content: space-between; gap: 1.5rem; padding: 1.125rem 0; border-top: 1px solid var(--line); cursor: pointer; }
  .setting:hover { background: transparent; }
  .setting span { display: grid; gap: 0.32rem; }
  .setting strong { font-size: 0.9rem; font-weight: 500; }
  .setting small { max-width: 27rem; color: var(--ink2); font-size: 0.8rem; line-height: 1.5; }
  .setting input { appearance: none; position: relative; flex: 0 0 auto; width: 2.75rem; height: 1.625rem; min-height: 1.625rem; margin: 0; padding: 0; border: 0; border-radius: 1rem; background: var(--line2); transition: background 120ms ease; }
  .setting input::after { position: absolute; top: 0.19rem; left: 0.2rem; width: 1.22rem; height: 1.22rem; border-radius: 50%; background: var(--card); box-shadow: 0 1px 3px rgba(0, 0, 0, .25); content: ''; transition: transform 120ms ease; }
  .setting input:checked { background: var(--acc); }
  .setting input:checked::after { transform: translateX(1.13rem); }
  .setting input:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  .setting select { width: auto; min-width: 12.25rem; }
  .setting-group { border-top: 1px solid var(--line); }
  .setting-group > .setting { border-top: 0; }
  .certificate { display: flex; align-items: center; justify-content: space-between; gap: 1.5rem; margin: -0.35rem 0 1.125rem; padding: 0.8rem 0.9rem; border-radius: 10px; background: var(--sunk); }
  .certificate span { display: grid; gap: 0.28rem; }
  .certificate strong { font-size: 0.82rem; font-weight: 500; }
  .certificate small { max-width: 25rem; color: var(--ink2); font-size: 0.78rem; line-height: 1.45; }
  .certificate button { flex: 0 0 auto; white-space: nowrap; }
  .uninstall-note { display: grid; gap: 0.32rem; padding: 1.125rem 0; border-top: 1px solid var(--line); }
  .uninstall-note strong { font-size: 0.9rem; font-weight: 500; }
  .uninstall-note small { max-width: 31rem; color: var(--ink2); font-size: 0.8rem; line-height: 1.5; }
  .uninstall-action { justify-self: start; margin-top: 0.45rem; }
  .settings-error { flex-basis: 100%; margin: 0; padding: 0.75rem; border-radius: 8px; color: var(--danger); background: color-mix(in srgb, var(--danger) 8%, transparent); font-size: 0.8rem; line-height: 1.45; }
  @media (max-width: 560px) { .scrim { padding: 0.75rem; } .dialog { max-height: calc(100vh - 1.5rem); } .setting { flex-direction: column; gap: 0.85rem; } .setting select { width: 100%; } .certificate { flex-direction: column; align-items: stretch; } }
</style>
