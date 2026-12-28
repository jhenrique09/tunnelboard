// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

/** When a sign-in request ends, as far as the reports received so far can tell. */
export interface ChallengeDeadline {
  id: string;
  at: number;
}

/**
 * The deadline after one more report. The driver sends whole seconds, and a report
 * takes a varying time to arrive, so each one places the same deadline up to a second
 * or two away from the last. A request keeps its deadline while it is pending: the
 * earliest one stands, and the countdown never moves back up.
 */
export function challengeDeadline(
  previous: ChallengeDeadline | null,
  id: string,
  expiresIn: number,
  now: number
): ChallengeDeadline {
  const at = now + expiresIn * 1000;
  return previous?.id === id && previous.at <= at ? previous : { id, at };
}

export function secondsLeft(deadline: ChallengeDeadline, now: number): number {
  return Math.max(0, Math.ceil((deadline.at - now) / 1000));
}
