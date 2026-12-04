/**
 * Throttle keys of TOTP and recovery codes. A module without imports, so that the account calls
 * and the factor modules can all use them without importing each other.
 */
export const totpThrottleKey = (accountId: string) => `totp:${accountId}`;
export const totpEnrolmentThrottleKey = (accountId: string) => `totp-enrolment:${accountId}`;
export const recoveryCodeThrottleKey = (accountId: string) => `recovery:${accountId}`;
