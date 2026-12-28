// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { challengeDeadline, secondsLeft, type ChallengeDeadline } from './challengeDeadline';

describe('the time left to sign in', () => {
  it('never goes back up while reports of the same request arrive', () => {
    let deadline: ChallengeDeadline | null = null;
    const shown: number[] = [];
    // The driver truncates its remaining time; each report arrives with its own delay.
    const end = 147_600;
    for (let now = 0; now < 20_000; now += 250) {
      const delay = [0, 700, 150, 900, 400][(now / 250) % 5];
      deadline = challengeDeadline(deadline, 'a', Math.floor((end - (now - delay)) / 1000), now);
      shown.push(secondsLeft(deadline, now));
    }
    expect(shown).toEqual([...shown].sort((left, right) => right - left));
    expect(shown[0] - shown[shown.length - 1]).toBeGreaterThanOrEqual(19);
  });

  it('follows a shorter report and starts over for a new request', () => {
    const first = challengeDeadline(null, 'a', 180, 0);
    expect(secondsLeft(challengeDeadline(first, 'a', 100, 0), 0)).toBe(100);
    expect(secondsLeft(challengeDeadline(first, 'b', 300, 0), 0)).toBe(300);
    expect(secondsLeft(first, 999_000)).toBe(0);
  });
});
