import type {
  UseEmailSignIn,
  UseLinkSignIn,
  UsePasskeyEnrollment,
  UsePasskeySignIn,
  UseSecondFactor,
  UseStepUp,
} from "@identkit/react";
import { vi } from "vitest";

// The hook results that the screens render, with spies for every action. The hooks themselves
// are tested in @identkit/react; these tests check what the markup does with each state.

const action = () => vi.fn(async () => {});

export const SESSION = {
  accountId: "acc_1",
  authMethods: ["email_otp" as const],
  createdAt: "2026-12-04T10:00:00.000Z",
  expiresAt: "2026-12-04T22:00:00.000Z",
  stepUp: null,
};

export function emailHook(over: Partial<UseEmailSignIn> = {}): UseEmailSignIn {
  return {
    state: { status: "idle" },
    error: null,
    retryAfter: 0,
    cooldown: 0,
    requestCode: action(),
    resend: action(),
    verifyCode: action(),
    reset: vi.fn(),
    ...over,
  };
}

export const codeSent = (email = "person@example.com") =>
  ({
    status: "code_sent",
    email,
    expiresAt: "2026-12-04T10:10:00.000Z",
    resendAfter: "2026-12-04T10:00:30.000Z",
  }) as const;

export function linkHook(over: Partial<UseLinkSignIn> = {}): UseLinkSignIn {
  return {
    state: { status: "inspecting" },
    error: null,
    retryAfter: 0,
    confirm: action(),
    inspect: vi.fn(),
    ...over,
  };
}

export function passkeyHook(over: Partial<UsePasskeySignIn> = {}): UsePasskeySignIn {
  return {
    state: { status: "idle" },
    autofill: "off",
    error: null,
    retryAfter: 0,
    signIn: action(),
    ...over,
  };
}

export function secondFactorHook(over: Partial<UseSecondFactor> = {}): UseSecondFactor {
  return {
    state: { status: "idle" },
    error: null,
    retryAfter: 0,
    verifyTotp: action(),
    verifyPasskey: action(),
    ...over,
  };
}

export function enrollmentHook(over: Partial<UsePasskeyEnrollment> = {}): UsePasskeyEnrollment {
  return {
    state: { status: "idle" },
    error: null,
    retryAfter: 0,
    register: action(),
    reset: vi.fn(),
    ...over,
  };
}

export function stepUpHook(over: Partial<UseStepUp> = {}): UseStepUp {
  return {
    state: { status: "idle" },
    error: null,
    retryAfter: 0,
    cooldown: 0,
    requestEmailCode: action(),
    verifyEmailCode: action(),
    verifyPasskey: action(),
    verifyTotp: action(),
    reset: vi.fn(),
    ...over,
  };
}
