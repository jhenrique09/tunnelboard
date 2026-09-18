// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  canonicalGroupName,
  duplicatesExistingGroup,
  groupNamesEqual,
  normalizeGroupName
} from './connectionGroups';

describe('connection group input', () => {
  it('trims and normalizes a new name', () => {
    expect(normalizeGroupName('  De\u0301velopment  ')).toBe('Dévelopment');
  });

  it('reuses the saved spelling instead of creating a case duplicate', () => {
    expect(canonicalGroupName('  development ', ['Development', 'Support']))
      .toBe('Development');
    expect(groupNamesEqual('Straße', 'STRASSE')).toBe(true);
  });

  it('detects rename collisions while excluding the group being edited', () => {
    const groups = ['Development', 'Support'];
    expect(duplicatesExistingGroup(' support ', groups, 'Development')).toBe(true);
    expect(duplicatesExistingGroup(' development ', groups, 'Development')).toBe(false);
  });
});
