// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

import type { AuthChallenge } from '#lib/api/types.ts';
import { challengeDeadline, secondsLeft, type ChallengeDeadline } from '#lib/challengeDeadline.ts';

/** The seconds left to answer a sign-in request, for the dialog that shows it. */
export function createChallengeCountdown(challenge: () => AuthChallenge) {
  let now = $state(Date.now());
  let deadline: ChallengeDeadline | null = null;
  const remaining = $derived.by(() => {
    const { id, expires_in } = challenge();
    deadline = challengeDeadline(deadline, id, expires_in, now);
    return secondsLeft(deadline, now);
  });
  $effect(() => {
    const tick = setInterval(() => (now = Date.now()), 250);
    return () => clearInterval(tick);
  });
  return {
    get remaining() {
      return remaining;
    }
  };
}
