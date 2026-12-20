import { describe, expect, it } from 'vitest';
import type { RouteChangeReview } from './api/types';
import { canApplyResource, canSaveResource, initialResourceSetupStep, needsResourceSetup, portInput, resourceSetupRequest } from './resourceSetup';
import { OperatorError } from './userError';
import { httpRequest } from './api/httpTransport';

const destination = {
  input_kind: 'domain' as const,
  host: 'app.example.com',
  port: 443,
  scheme: null,
  display_target: 'app.example.com'
};

describe('first resource setup state', () => {
  it('resumes from durable route and verification facts', () => {
    expect(initialResourceSetupStep('needs_destination', null)).toBe(1);
    expect(initialResourceSetupStep('routes_pending', destination)).toBe(4);
    expect(initialResourceSetupStep('ready_to_test', destination)).toBe(5);
    expect(initialResourceSetupStep('configured_unverified', null)).toBe(5);
    expect(initialResourceSetupStep('verified', destination)).toBe(5);
    expect(needsResourceSetup('needs_destination')).toBe(true);
    expect(needsResourceSetup('routes_pending')).toBe(true);
    expect(needsResourceSetup('ready_to_test')).toBe(true);
    expect(needsResourceSetup('configured_unverified')).toBe(false);
    expect(needsResourceSetup('verified')).toBe(false);
  });

  it('keeps a named service and its proposed route explicit', () => {
    expect(resourceSetupRequest({
      choice: 'service', value: '', serviceRouteKind: 'domain',
      serviceRouteValue: 'portal.example.com',
      service: {
        name: 'Operations portal', protocol: 'https', host: 'portal.example.com',
        port: 443, path: '/status', action: 'open', probe_interval_seconds: null,
        routing_pending: false
      }
    })).toEqual({
      route: { kind: 'domain', value: 'portal.example.com', transfer: false },
      destination: 'portal.example.com', destination_port: 443, internal_dns: null,
      service: {
        name: 'Operations portal', protocol: 'https', host: 'portal.example.com',
        port: 443, path: '/status', action: 'open', probe_interval_seconds: null,
        routing_pending: false
      }
    });
  });

  it('keeps wildcard and range routes explicit and non-testable', () => {
    expect(resourceSetupRequest({ choice: 'wildcard_domain', value: 'Apps.Example.com' })).toMatchObject({
      route: { kind: 'domain', value: '*.Apps.Example.com' }, destination: null
    });
    expect(resourceSetupRequest({ choice: 'range', value: '192.0.2.1', end: '192.0.2.9' })).toMatchObject({
      route: { kind: 'network', value: '192.0.2.1', end: '192.0.2.9' }, destination: null
    });
  });

  it('leaves, clears or sets internal DNS explicitly', () => {
    const request = (internalDns: string, currentInternalDns?: string | null) =>
      resourceSetupRequest({ choice: 'exact_domain', value: 'app.example.com', internalDns, currentInternalDns }).internal_dns;

    // null leaves the saved server alone; an empty string removes it.
    expect(request('192.0.2.53', '192.0.2.53')).toBeNull();
    expect(request(' 192.0.2.53 ', '192.0.2.53')).toBeNull();
    expect(request('', '192.0.2.53')).toBe('');
    expect(request('198.51.100.53', '192.0.2.53')).toBe('198.51.100.53');
    expect(request('', null)).toBeNull();
    expect(request('', undefined)).toBeNull();
    expect(request('192.0.2.53', null)).toBe('192.0.2.53');
  });

  it('requires explicit conflict and interruption acknowledgements', () => {
    expect(canSaveResource(1, false)).toBe(false);
    expect(canSaveResource(1, true)).toBe(true);
    const review = {
      provider_ready: true,
      interruptions: [{ connection: 'customer-a', authentication: 'saml', risk: 'may_need_sign_in' }]
    } as RouteChangeReview;
    expect(canApplyResource(review, false)).toBe(false);
    expect(canApplyResource(review, true)).toBe(true);
    expect(canApplyResource({ ...review, provider_ready: false }, true)).toBe(false);
  });

  it('maps preview, save, and test to the typed HTTP endpoints', () => {
    const payload = {
      client: 'customer-a',
      route: { kind: 'domain', value: 'app.example.com' },
      destination: 'app.example.com',
      destination_port: 443
    };
    expect(httpRequest('preview_first_resource', payload).path).toBe(
      '/api/v1/vpns/customer-a/resource-setup/preview'
    );
    expect(httpRequest('save_first_resource', payload).path).toBe(
      '/api/v1/vpns/customer-a/resource-setup'
    );
    expect(httpRequest('test_first_resource', {
      client: 'customer-a', destination: 'app.example.com', port: 443
    }).path).toBe('/api/v1/vpns/customer-a/resource-setup/test');
  });
});

describe('destination port', () => {
  it('accepts an empty or valid port and rejects anything else', () => {
    expect(portInput('')).toBeNull();
    expect(portInput(null)).toBeNull();
    expect(portInput(undefined)).toBeNull();
    expect(portInput(443)).toBe(443);
    expect(portInput('8443')).toBe(8443);
    expect(portInput(0)).toBeUndefined();
    expect(portInput(70000)).toBeUndefined();
    expect(portInput(1.5)).toBeUndefined();
    expect(portInput(Number.NaN)).toBeUndefined();
    expect(portInput('abc')).toBeUndefined();
  });

  it('refuses to drop an invalid port silently', () => {
    expect(() => resourceSetupRequest({ choice: 'exact_domain', value: 'app.example.com', port: '70000' }))
      .toThrow(OperatorError);
    expect(resourceSetupRequest({ choice: 'ip', value: '192.0.2.10', port: '' }).destination_port).toBeNull();
    expect(resourceSetupRequest({ choice: 'ip', value: '192.0.2.10', port: '22' }).destination_port).toBe(22);
    expect(() => resourceSetupRequest({
      choice: 'service', value: '', serviceRouteValue: 'portal.example.com',
      service: {
        name: 'Portal', protocol: 'https', host: 'portal.example.com', port: Number.NaN,
        path: null, action: 'open', probe_interval_seconds: null, routing_pending: false
      }
    })).toThrow(OperatorError);
  });
});
