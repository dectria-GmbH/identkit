import type { AccountRecord } from "./storage/types.js";

// The account as the services return it. A module of its own, so that a service can return an
// account without importing the administrative account operations.

export interface AccountView {
  id: string;
  email: string;
  status: AccountRecord["status"];
  createdAt: Date;
  identityVerified: boolean;
  assuranceLevel: AccountRecord["assuranceLevel"];
}

export function toAccountView(record: AccountRecord): AccountView {
  return {
    id: record.id,
    email: record.email,
    status: record.status,
    createdAt: record.createdAt,
    identityVerified: record.personKeyDigest !== null,
    assuranceLevel: record.assuranceLevel,
  };
}
