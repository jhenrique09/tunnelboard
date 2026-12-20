<script lang="ts">
  // SPDX-FileCopyrightText: 2026 José Henrique
  // SPDX-License-Identifier: GPL-3.0-or-later

  import { X } from '@lucide/svelte';
  import { t } from '#lib/i18n.ts';
  import { dialogFocus } from '#lib/dialogFocus.ts';

  let {
    applicationVersion,
    apiVersion,
    buildChannel,
    sourceCommit,
    buildTarget,
    packageFormat,
    onclose
  }: {
    applicationVersion: string;
    apiVersion: string;
    buildChannel: 'development' | 'release';
    sourceCommit: string | null;
    buildTarget: string | null;
    packageFormat: 'checkout' | 'portable' | 'msi' | 'deb' | 'rpm';
    onclose: () => void;
  } = $props();
</script>

<svelte:window onkeydown={(event) => event.key === 'Escape' && onclose()} />

<div class="scrim" role="presentation">
  <div class="dialog" role="dialog" {@attach dialogFocus} aria-modal="true" aria-labelledby="about-title">
    <header>
      <div>
        <p class="eyebrow">{t('about_eyebrow')}</p>
        <h2 id="about-title">{t('about_title')}</h2>
      </div>
      <button class="icon-button" aria-label={t('about_close')} onclick={onclose}><X size={16} /></button>
    </header>
    <div class="body">
      <p>{t('about_description')}</p>
      <dl>
        <div><dt>{t('about_application_version')}</dt><dd>{applicationVersion}</dd></div>
        <div><dt>{t('about_build_channel')}</dt><dd>{t(buildChannel === 'release' ? 'about_channel_release' : 'about_channel_development')}</dd></div>
        <div><dt>{t('about_source_commit')}</dt><dd>{sourceCommit ?? '—'}</dd></div>
        <div><dt>{t('about_build_target')}</dt><dd>{buildTarget ?? '—'}</dd></div>
        <div><dt>{t('about_package_format')}</dt><dd>{packageFormat}</dd></div>
        <div><dt>{t('about_api_contract')}</dt><dd>{apiVersion}</dd></div>
      </dl>
    </div>
    <footer><button class="button" onclick={onclose}>{t('common_close')}</button></footer>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 60; display: grid; place-items: center; }
  .dialog { width: min(34rem, 100%); }
  header, footer { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
  footer { justify-content: flex-end; }
  .body { display: grid; gap: 1rem; }
  .body > p { margin: 0; color: var(--ink2); font-size: 0.84rem; line-height: 1.55; }
  dl { display: grid; margin: 0; border-radius: 10px; background: var(--sunk); }
  dl div { display: flex; justify-content: space-between; gap: 1rem; padding: 0.8rem; border-bottom: 1px solid var(--line); }
  dl div:last-child { border-bottom: 0; }
  dt { color: var(--ink3); font-size: 0.78rem; }
  dd { margin: 0; color: var(--ink); overflow-wrap: anywhere; text-align: right; font: 0.78rem ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
</style>
