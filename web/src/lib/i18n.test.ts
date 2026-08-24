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
  it('switches messages immediately and preserves named interpolation', () => {
    browserGlobals();

    applyLocale('pt-BR');
    expect(t('wizard_driver_profile', { driver: 'OpenVPN' })).toBe('Perfil do OpenVPN');
    expect(document.documentElement.lang).toBe('pt-BR');

    applyLocale('en');
    expect(t('wizard_driver_profile', { driver: 'OpenVPN' })).toBe('OpenVPN profile');
    expect(document.documentElement.lang).toBe('en');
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
        'page_one_connection_restarted_notice',
        'page_connections_restarted_notice',
        { summary: 'Rotas ativadas.' }
      )
    ).toContain('2 conexões VPN ativas foram reiniciadas');

    applyLocale('en');
    expect(
      formatPlural(
        1,
        'page_one_connection_restarted_notice',
        'page_connections_restarted_notice',
        { summary: 'Routes activated.' }
      )
    ).toContain('One active VPN connection was restarted');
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
      formatMessage('operation.sing_box.downloading', { version: '1.13.14' })
    ).toBe('Baixando o sing-box 1.13.14');
    expect(formatMessage('operation.routes.activating')).toContain(
      'Ativando o serviço nativo do sing-box'
    );
    expect(formatMessage('operation.completed')).toBe('Operação concluída');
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
