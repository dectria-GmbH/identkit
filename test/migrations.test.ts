import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MIGRATIONS_DIR, splitStatements } from "../src/postgres/index.js";

describe("migrations", () => {
  it("splits the initial migration into its CREATE statements", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0001_initial.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements).toHaveLength(14);
    expect(statements.every((s) => s.startsWith("CREATE "))).toBe(true);
    expect(statements.filter((s) => s.startsWith("CREATE TABLE"))).toHaveLength(9);
  });

  it("splits the TOTP migration into its statements, without editing the first one", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0002_totp.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "ALTER TABLE identkit_sessions",
      "ALTER TABLE identkit_sessions",
      "ALTER TABLE identkit_challenges",
      "ALTER TABLE identkit_challenges",
      "CREATE TABLE identkit_totp_factors",
      "CREATE UNIQUE INDEX",
      "CREATE INDEX identkit_totp_factors_account_idx",
    ]);
  });

  it("splits the lockout and enrollment migration into its statements", () => {
    const text = readFileSync(
      join(MIGRATIONS_DIR, "0003_lockout_and_enrollment_revocation.sql"),
      "utf8",
    );
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "ALTER TABLE identkit_throttles",
      "ALTER TABLE identkit_enrollment_tokens",
      "CREATE INDEX identkit_enrollment_tokens_account_idx",
    ]);
  });

  it("splits the OIDC link migration into its statements, a new table only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0004_oidc_links.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_oidc_links",
      "CREATE INDEX identkit_oidc_links_account_idx",
    ]);
    expect(text).not.toMatch(/\b(DROP|RENAME|ALTER)\b/i);
  });

  it("splits the API token migration into its statements, a new table only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0005_api_tokens.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_api_tokens",
      "CREATE INDEX identkit_api_tokens_account_idx",
    ]);
    expect(text).not.toMatch(/\b(DROP|RENAME|ALTER)\b/i);
  });

  it("splits the OAuth migration into its statements, new tables only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0006_oauth.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_oauth_clients",
      "CREATE TABLE identkit_oauth_grants",
      "CREATE UNIQUE INDEX",
      "CREATE INDEX identkit_oauth_grants_client_idx",
      "CREATE TABLE identkit_oauth_access_tokens",
      "CREATE INDEX identkit_oauth_access_tokens_grant_idx",
      "CREATE TABLE identkit_oauth_codes",
      "CREATE INDEX identkit_oauth_codes_account_idx",
      "CREATE INDEX identkit_oauth_codes_client_idx",
      "CREATE INDEX identkit_oauth_codes_expires_idx",
      "CREATE TABLE identkit_oauth_registration_counts",
      "CREATE TABLE identkit_oauth_import_tombstones",
    ]);
    expect(text).not.toMatch(/\b(DROP|RENAME|ALTER)\b/i);
    // Every unique index is on a table that this migration creates.
    expect(statements.filter((s) => /UNIQUE INDEX/.test(s))).toEqual([
      expect.stringMatching(/ON identkit_oauth_grants \(account_id, client_id\)$/),
    ]);
  });

  it("splits the device session migration; it only adds, and widens the challenge check", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0007_device_sessions.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "ALTER TABLE identkit_sessions",
      "CREATE UNIQUE INDEX",
      "CREATE INDEX identkit_sessions_device_id_idx",
      "CREATE UNIQUE INDEX",
      "CREATE TABLE identkit_device_retired_digests",
      "CREATE INDEX identkit_device_retired_digests_session_idx",
      "ALTER TABLE identkit_challenges",
      "ALTER TABLE identkit_challenges",
    ]);
    // The retired digest table: one row per digest, deleted with its session.
    expect(statements[4]).toMatch(/digest text PRIMARY KEY/);
    expect(statements[4]).toMatch(/REFERENCES identkit_sessions \(id\) ON DELETE CASCADE/);
    // Every added session column is nullable or has a default; nothing is dropped but the
    // challenge check, which comes back wider.
    const added = (statements[0] ?? "").split(/,\s*/).map((part) => part.trim());
    expect(added).toHaveLength(10);
    for (const column of added) {
      expect(column).toMatch(/ADD COLUMN \w+ \w+/);
      if (/NOT NULL/.test(column)) expect(column).toMatch(/DEFAULT 'interactive'$/);
    }
    expect(text.match(/\bDROP\b/g)).toHaveLength(1);
    expect(statements[6]).toBe(
      "ALTER TABLE identkit_challenges DROP CONSTRAINT identkit_challenges_purpose_check",
    );
    expect(statements[7]).toMatch(/'approval_code', 'device_proof'\)\)$/);
    expect(text).not.toMatch(/\bRENAME\b/i);
    // The unique indexes are partial and match no row that an earlier release writes.
    expect(statements.filter((s) => /UNIQUE INDEX/.test(s))).toEqual([
      expect.stringMatching(/WHERE revoked_at IS NULL AND kind = 'device'$/),
      expect.stringMatching(/WHERE previous_token_digest IS NOT NULL$/),
    ]);
  });

  it("splits the agent migration into its statements, a new table only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0008_agents.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_agents",
      "CREATE INDEX identkit_agents_account_idx",
      "CREATE INDEX identkit_agents_account_live_idx",
    ]);
    expect(text).not.toMatch(/\b(DROP|RENAME|ALTER)\b/i);
  });

  it("splits the window count migration into its statements, a new table only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0009_window_counts.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_window_counts",
      "CREATE INDEX identkit_window_counts_window_idx",
    ]);
    expect(text).not.toMatch(/\b(DROP|RENAME|ALTER)\b/i);
  });

  it("splits the invitation migration, with the purpose check added NOT VALID", () => {
    const text = readFileSync(
      join(MIGRATIONS_DIR, "0010_invitations_and_sign_in_links.sql"),
      "utf8",
    );
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_invitations",
      "CREATE UNIQUE INDEX",
      "CREATE INDEX identkit_invitations_email_idx",
      "CREATE INDEX identkit_invitations_ref_idx",
      "CREATE INDEX identkit_invitations_accepted_idx",
      "CREATE INDEX identkit_invitations_ended_idx",
      "CREATE INDEX identkit_invitations_expires_idx",
      "ALTER TABLE identkit_otp_flows",
      "ALTER TABLE identkit_otp_flows",
    ]);
    expect(statements[1]).toMatch(
      /ON identkit_invitations \(address_digest, coalesce\(ref, ''\)\)/,
    );
    expect(statements[1]).toMatch(/WHERE accepted_at IS NULL AND ended_at IS NULL$/);
    expect(text.match(/\bDROP\b/g)).toHaveLength(1);
    expect(statements[7]).toBe(
      "ALTER TABLE identkit_otp_flows DROP CONSTRAINT identkit_otp_flows_purpose_check",
    );
    expect(statements[8]).toMatch(/'step_up', 'sign_in_link'\)\) NOT VALID$/);
    expect(text).not.toMatch(/\b(RENAME|VALIDATE)\b/i);
  });

  it("validates the purpose check in a migration of its own", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0011_validate_otp_purpose.sql"), "utf8");
    expect(splitStatements(text)).toEqual([
      "ALTER TABLE identkit_otp_flows VALIDATE CONSTRAINT identkit_otp_flows_purpose_check",
    ]);
  });

  it("builds the purge indexes before it locks the flows for the client digest column", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0012_otp_client.sql"), "utf8");
    // The ALTER holds an exclusive lock on the flows until the commit, so it comes last.
    expect(splitStatements(text)).toEqual([
      "CREATE INDEX identkit_otp_send_gates_last_sent_idx ON identkit_otp_send_gates " +
        "(last_sent_at)",
      "CREATE INDEX identkit_throttles_window_start_idx ON identkit_throttles (window_start)",
      "ALTER TABLE identkit_otp_flows ADD COLUMN client_digest text",
    ]);
  });

  it("splits the recovery code migration into its statements, a new table only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0013_recovery_codes.sql"), "utf8");
    const statements = splitStatements(text);
    expect(statements.map((s) => s.split(/\s+/).slice(0, 3).join(" "))).toEqual([
      "CREATE TABLE identkit_recovery_codes",
      "CREATE INDEX identkit_recovery_codes_account_idx",
    ]);
    expect(statements[0]).toMatch(/code_digest text NOT NULL UNIQUE/);
    expect(statements[0]).toMatch(/REFERENCES identkit_accounts \(id\) ON DELETE CASCADE/);
    expect(text).not.toMatch(/\b(DROP|RENAME|ALTER)\b/i);
  });

  it("adds the pending TOTP purge index only", () => {
    const text = readFileSync(join(MIGRATIONS_DIR, "0014_totp_pending_purge.sql"), "utf8");
    expect(splitStatements(text)).toEqual([
      "CREATE INDEX identkit_totp_factors_pending_idx ON identkit_totp_factors (created_at)\n" +
        "  WHERE activated_at IS NULL",
    ]);
  });
});
