// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  applyLocale,
  formatClockDuration,
  formatDate,
  formatList,
  formatMessage,
  formatNumber,
  formatPlural,
  formatRelativeDuration,
  formatTime,
  initializeLocale,
  isSilentOperationStep,
  t
} from './i18n';


function browserGlobals() {
  const values = new Map<string, string>();
  vi.stubGlobal('navigator', { languages: ['en-US'] });
  vi.stubGlobal('document', {
    documentElement: { lang: '', dir: '' }
  });
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value)
  });
}


afterEach(() => vi.unstubAllGlobals());


describe('localized presentation helpers', () => {
  it('explains unavailable connections when a routing revision cannot be restored', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect(formatMessage('error.route_restore_connection_unavailable')).toContain(
      'conexões removidas, renomeadas ou desativadas'
    );

    applyLocale('en');
    expect(formatMessage('error.route_restore_connection_unavailable')).toContain(
      'connections that were removed, renamed, or disabled'
    );
  });

  it('explains route synchronization refusals in both locales', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect(formatMessage('error.route_sync_stale')).toContain('mudaram enquanto você revisava');
    expect(formatMessage('error.route_sync_not_running')).toContain('Inicie a conexão');
    expect(formatMessage('error.route_sync_rejected')).toContain('nunca são alteradas');
    expect(formatMessage('error.route_sync_fetch_failed')).toContain('Não foi possível ler as redes da VPN');

    applyLocale('en');
    expect(formatMessage('error.route_sync_stale')).toBe(
      'The VPN networks or your routes changed while you were reviewing. The review was reloaded.'
    );
    expect(formatMessage('error.route_sync_not_running')).toContain('Start the connection');
    expect(formatMessage('error.route_sync_rejected')).toContain('never changed');
    expect(formatMessage('error.route_sync_fetch_failed')).toContain('could not be read');
  });

  it('names route groups and origin changes without implementation terms', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect([t('route_group_manual'), t('route_group_vpn'), t('route_keep_action')]).toEqual([
      'Adicionadas por você', 'Da VPN', 'Manter esta rota'
    ]);
    expect(t('route_review_now_vpn')).toBe('Agora gerenciada pela VPN');
    expect(formatPlural(3, { one: 'route_origins_cleared_one', other: 'route_origins_cleared_other' })).toBe(
      '3 rotas agora são adicionadas por você.'
    );

    applyLocale('en');
    expect([t('route_group_manual'), t('route_group_vpn'), t('route_allow_suggest_again')]).toEqual([
      'Added by you', 'From VPN', 'Allow the VPN to suggest it again'
    ]);
    expect([t('route_review_now_vpn'), t('route_review_now_manual')]).toEqual([
      'Now managed by the VPN', 'Now added by you'
    ]);
    expect(formatPlural(1, { one: 'route_origins_cleared_one', other: 'route_origins_cleared_other' })).toBe(
      '1 route is now added by you.'
    );
  });

  it('switches messages immediately and preserves named interpolation', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect(t('wizard_driver_profile', { driver: 'OpenVPN' })).toBe('Perfil do OpenVPN');
    expect(document.documentElement.lang).toBe('pt-BR');

    applyLocale('en');
    expect(t('wizard_driver_profile', { driver: 'OpenVPN' })).toBe('OpenVPN profile');
    expect(document.documentElement.lang).toBe('en');
  });

  it('identifies the connection in lifecycle failure titles', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect(t('page_start_failed', { name: 'customer-a' })).toBe(
      'Falha ao iniciar a VPN “customer-a”'
    );

    applyLocale('en');
    expect(t('page_start_failed', { name: 'customer-a' })).toBe(
      'VPN “customer-a” start failed'
    );
  });

  it('presents the implementation as a connection type in both locales', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect(t('connection_settings_driver_help')).toBe(
      'O tipo de conexão não pode ser alterado porque determina o formato do perfil e a imagem do contêiner.'
    );

    applyLocale('en');
    expect(t('connection_settings_driver_help')).toBe(
      'The connection type cannot be changed because it determines the profile format and container image.'
    );
  });

  it('preserves the resolved system locale across a webview reload', () => {
    const values = new Map<string, string>();
    vi.stubGlobal('navigator', { languages: ['pt-BR'] });
    vi.stubGlobal('document', { documentElement: { lang: '', dir: '' } });
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value)
    });

    applyLocale('system', 'en');
    document.documentElement.lang = '';

    expect(initializeLocale()).toBe('en');
    expect(document.documentElement.lang).toBe('en');
  });

  it('uses Intl for number, date, duration, and list presentation', () => {
    browserGlobals();
    applyLocale('pt-BR');

    expect(formatNumber(1234.5)).toMatch(/1\.234,5/);
    expect(formatDate('2026-08-20T12:30:00Z')).toContain('2026');
    expect(formatTime('2026-08-20T12:30:00Z')).toMatch(/\d{2}:\d{2}/);
    expect(formatRelativeDuration(120)).toMatch(/2 min/);
    expect(formatList(['OpenVPN', 'Pangolin'])).toContain(' e ');
    expect(
      formatPlural(
        2,
        {
          one: 'page_one_connection_restarted_notice',
          other: 'page_connections_restarted_notice'
        },
        { summary: 'Rotas ativadas.' }
      )
    ).toContain('2 conexões VPN ativas foram reiniciadas');

    applyLocale('en');
    expect(
      formatPlural(
        1,
        {
          one: 'page_one_connection_restarted_notice',
          other: 'page_connections_restarted_notice'
        },
        { summary: 'Routes activated.' }
      )
    ).toContain('One active VPN connection was restarted');
  });

  it('selects the empty, singular, and plural import wording per locale', () => {
    browserGlobals();
    const importMessages = {
      zero: 'transfer_import_complete_none',
      one: 'transfer_import_complete_one',
      other: 'transfer_import_complete'
    } as const;

    applyLocale('en');
    expect(formatPlural(0, importMessages)).toBe('No connections were imported.');
    expect(formatPlural(1, importMessages)).toBe('Imported one connection.');
    expect(formatPlural(3, importMessages)).toBe('Imported 3 connections.');

    // pt-BR puts zero in the CLDR "one" category, so the empty case must not
    // fall through to the singular wording.
    applyLocale('pt-BR');
    expect(formatPlural(0, importMessages)).toBe('Nenhuma conexão foi importada.');
    expect(formatPlural(1, importMessages)).toBe('Foi importada uma conexão.');
    expect(formatPlural(3, importMessages)).toBe('Foram importadas 3 conexões.');
  });

  it('falls back to the plural category when no empty wording exists', () => {
    browserGlobals();
    applyLocale('en');

    expect(
      formatPlural(0, {
        one: 'page_one_connection_restarted_notice',
        other: 'page_connections_restarted_notice'
      }, { summary: 'Routes activated.' })
    ).toContain('0 active VPN connections were restarted');
  });

  it('formats a suppressed step as empty instead of the generic error', () => {
    browserGlobals();

    applyLocale('en');
    expect(isSilentOperationStep('operation.auth.stored_credentials')).toBe(true);
    expect(formatMessage('operation.auth.stored_credentials', {})).toBe('');
    expect(isSilentOperationStep('operation.container.starting')).toBe(false);
    expect(formatMessage('operation.container.starting', {})).toBe('Starting connection');
    expect(formatMessage('an.unmapped.code', {})).not.toBe('');
  });

  it('formats connection uptime as a stable clock', () => {
    expect(formatClockDuration(0)).toBe('00:00:00');
    expect(formatClockDuration(3723.9)).toBe('01:02:03');
    expect(formatClockDuration(-10)).toBe('00:00:00');
  });

  it('localizes installation and route activation operation codes', () => {
    browserGlobals();
    applyLocale('pt-BR');

    expect(
      formatMessage('operation.sing_box.downloading', { version: '1.14.10' })
    ).toBe('Baixando o sing-box 1.14.10');
    expect(formatMessage('operation.routes.activating')).toBe(
      'Ativando o roteamento protegido'
    );
    expect(formatMessage('operation.completed')).toBe('Operação concluída');
  });

  it('words a route activation step for one connection', () => {
    browserGlobals();
    applyLocale('pt-BR');
    const stopping = 'operation.routes.stopping_connections';
    expect(formatMessage(stopping, { count: 1 })).toBe('Parando 1 conexão VPN ativa antes de ativar as rotas');
    expect(formatMessage(stopping, { count: 2 })).toBe('Parando 2 conexões VPN ativas antes de ativar as rotas');
    expect(formatMessage('operation.routes.keeping_connections', {
      kept: 1, kept_names: 'customer-a', restarting: 2, restarting_names: 'customer-b, customer-c'
    })).toBe('Mantendo 1 conexão VPN ativa (customer-a); reiniciando 2 (customer-b, customer-c)');
  });

  it('explains why a driver cannot start on a rootless container engine', () => {
    browserGlobals();
    applyLocale('en');
    expect(formatMessage('error.runtime_rootless_machine', { driver: 'Fortinet SSL VPN' }))
      .toBe('Fortinet SSL VPN does not work with Podman in rootless mode. Enable rootful mode to start this connection.');
    expect(formatMessage('error.runtime_rootless_system', { driver: 'Fortinet SSL VPN' }))
      .toBe('Fortinet SSL VPN does not work with Podman in rootless mode. Enable rootful mode to start this connection.');
    expect(formatMessage('error.podman_rootful_declined'))
      .toBe('Rootful mode was not enabled, because the administrator authorization was not given.');
  });

  it('localizes every uninstall preparation phase', () => {
    browserGlobals();
    applyLocale('pt-BR');

    expect(formatMessage('operation.uninstall.disabling_autostart')).toBe(
      'Desativando a inicialização com a sessão'
    );
    expect(formatMessage('operation.uninstall.removing_runtime')).toBe(
      'Parando e removendo contêineres configurados e imagens registradas pelo TunnelBoard'
    );
    expect(formatMessage('operation.uninstall.removing_service')).toContain(
      'Removendo o serviço de roteamento'
    );
  });
});
