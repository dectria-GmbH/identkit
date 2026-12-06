import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

// One screenshot per screen, locale and viewport, each with an axe check. The screenshots go
// to test-results as an artifact of the CI job; they are not compared against a baseline.

const LOCALES = {
  de: {
    email: "E-Mail-Adresse",
    sendCode: "Code senden",
    code: "Code",
    requestNew: "Neuen Link anfordern",
  },
  en: {
    email: "E-mail address",
    sendCode: "Send code",
    code: "Code",
    requestNew: "Request a new link",
  },
} as const;

const RUN = Date.now().toString(36);

async function check(page: Page, name: string) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
  await page.screenshot({ path: test.info().outputPath(`${name}.png`), fullPage: true });
}

/** Holds each request to `route` of the auth API until `release()` runs, then fails it. */
async function holdThenFail(page: Page, route: string): Promise<() => void> {
  let release = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(`**/api/auth${route}`, async (request) => {
    await held;
    await request.abort();
  });
  return release;
}

// A pressed button only looks disabled while its request runs. Chromium moves the focus of a
// button that turns `disabled` to the page, which jsdom does not do, so this runs here.
test("a pressed button keeps the focus through a failed request", async ({ page }) => {
  await page.goto("/en/sign-in");
  await page.waitForLoadState("networkidle");
  const { project, retry } = test.info();
  await page.getByLabel(LOCALES.en.email).fill(`focus-${project.name}-${RUN}-${retry}@example.com`);
  const failed = page.getByRole("alert").filter({ hasText: /\S/ });

  const submit = page.getByRole("button", { name: LOCALES.en.sendCode });
  const releaseEmail = await holdThenFail(page, "/email/request");
  await submit.click();
  await expect(submit).toHaveAttribute("aria-busy", "true");
  await expect(submit).toBeFocused();
  releaseEmail();
  await expect(failed).toBeVisible();
  await expect(submit).not.toHaveAttribute("aria-busy");
  await expect(submit).toBeFocused();

  const passkey = page.getByRole("button", { name: "Sign in with a passkey" });
  const releasePasskey = await holdThenFail(page, "/passkey/sign-in/options");
  await passkey.click();
  await expect(passkey).toHaveAttribute("aria-busy", "true");
  await expect(passkey).toBeFocused();
  releasePasskey();
  await expect(passkey).not.toHaveAttribute("aria-busy");
  await expect(passkey).toBeFocused();
});

for (const [locale, t] of Object.entries(LOCALES)) {
  test.describe(locale, () => {
    test("email code sign-in", async ({ page }) => {
      await page.goto(`/${locale}/sign-in`);
      await expect(page.locator("html")).toHaveAttribute("lang", locale);
      await check(page, "sign-in-email");
      // One address per test: identkit limits mails per address, the tests share a server, and
      // a local rerun may reuse it.
      const { project, retry } = test.info();
      const address = `${locale}-${project.name}-${RUN}-${retry}@example.com`;
      await page.getByLabel(t.email).fill(address);
      await page.getByRole("button", { name: t.sendCode }).click();
      await expect(page.getByLabel(t.code, { exact: true })).toBeFocused();
      // The code request sets the `__Host-` flow cookie, over plain http on localhost.
      const cookies = await page.context().cookies();
      expect(cookies.map((cookie) => cookie.name)).toContain("__Host-identkit-flow");
      await check(page, "sign-in-code");
    });

    test("link landing asks before it signs in", async ({ page }) => {
      const response = await page.goto(`/${locale}/link?token=not-a-real-token`);
      // The page holds the token in its address until it removes it: no redirect may repeat
      // it, and no request may send it on as a referrer.
      expect(response?.request().redirectedFrom()).toBeNull();
      expect(response?.headers()["referrer-policy"]).toBe("no-referrer");
      await expect(page).toHaveURL(new RegExp(`/${locale}/link$`));
      await expect(page.getByRole("heading", { level: 2 }).first()).toBeFocused();
      await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
      await check(page, "link-invalid");
      await page.getByRole("button", { name: t.requestNew }).click();
      await expect(page.getByLabel(t.email)).toBeVisible();
      await check(page, "link-request");
    });

    test("second factor", async ({ page }) => {
      await page.goto(`/${locale}/second-factor?methods=passkey,totp`);
      await check(page, "second-factor");
    });

    test("passkey enrollment", async ({ page }) => {
      await page.goto(`/${locale}/passkeys`);
      await check(page, "passkeys");
    });

    test("step-up dialog", async ({ page }) => {
      await page.goto(`/${locale}/step-up`);
      await page.getByRole("main").getByRole("button").first().click();
      await expect(page.getByRole("dialog")).toBeVisible();
      await check(page, "step-up");
    });
  });
}
