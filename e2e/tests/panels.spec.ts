import { CONSOLE, DETECTORS, api, expect, probe, test, uniqueIp, unlock } from './helpers';

/* The read-out panels: rankings, detectors, configuration, compiled ruleset,
 * header and footer. Against the harness configuration (examples/dynamic/scanguard.yml). */

test('most probed paths and top sources rank what was requested', async ({ page, request }) => {
  const ip = uniqueIp();
  const path = `/e2e-popular-${ip.replace(/\./g, '-')}`;
  // One failing path, over and over: tolerated (no ban), but counted.
  for (let i = 0; i < 40; i++) expect(await probe(request, ip, path)).toBe(404);
  await unlock(page);
  await expect(page.locator('#top-paths tbody tr').filter({ hasText: path }).locator('td')).toHaveText([path, '40']);
  await expect(
    page
      .locator('#top-sources tbody tr')
      .filter({ hasText: `${ip}/32` })
      .locator('td'),
  ).toHaveText([`${ip}/32`, '40']);
});

test('rules that fired names the detector and the pattern, and counts each firing', async ({ page, request }) => {
  // Earlier tests fired it too: the count has to move by this test's one probe.
  const fired = async () =>
    ((await api(request, '/api/state')).topRules.find(
      (r: { key: string }) => r.key.startsWith('signature: ') && r.key.includes('wp-login'),
    )?.count ?? 0) as number;
  const before = await fired();
  expect(await probe(request, uniqueIp(), '/wp-login.php')).toBe(403);
  await unlock(page);
  const row = page.locator('#top-rules tbody tr').filter({ hasText: 'signature: ' }).filter({ hasText: 'wp-login' });
  await expect(row.locator('td').nth(1)).toHaveText(String(before + 1));
  await expect(page.locator('#top-rules-empty')).toBeHidden();
});

test('detectors show which are on and how often each fired', async ({ page, request }) => {
  expect(await probe(request, uniqueIp(), '/admin.php')).toBe(403);
  await unlock(page);
  const chips = page.locator('#detectors .dchip');
  await expect(chips).toHaveCount(DETECTORS);
  await expect(chips.filter({ hasText: /^rate-abuse$/ })).toHaveAttribute('title', 'disabled');
  // The two the panel used to leave out: the crawler policy (ignore in the
  // harness) and the AbuseIPDB reputation check (off).
  await expect(chips.filter({ hasText: /^crawler( · \d+)?$/ })).toHaveAttribute('title', 'disabled');
  await expect(chips.filter({ hasText: /^reputation$/ })).toHaveAttribute('title', 'disabled');
  // Opt-in, and off in the harness. A count is possible: the rule-editor test turns subnet on for a while.
  await expect(chips.filter({ hasText: /^ua-rotation( · \d+)?$/ })).toHaveAttribute('title', 'disabled');
  await expect(chips.filter({ hasText: /^subnet( · \d+)?$/ })).toHaveAttribute('title', 'disabled');
  await expect(chips.filter({ hasText: /^honeypot · \d+$/ })).toHaveAttribute('title', 'enabled');
});

test('configuration and compiled ruleset show what is in force', async ({ page }) => {
  await unlock(page);
  const kv = (term: string) =>
    page
      .locator('#config dt')
      .filter({ hasText: new RegExp(`^${term}$`) })
      .locator('xpath=following-sibling::dd[1]');
  await expect(kv('state backend')).toHaveText('file');
  await expect(kv('observe responses')).toHaveText('yes');
  await expect(kv('ban key width')).toHaveText('IPv4 /32 · IPv6 /64');
  await expect(kv('trusted proxies')).toHaveText('2 · X-Real-Ip');
  await expect(kv('reject status')).toHaveText('403');
  await expect(kv('escalation')).toHaveText('1h → 1d → 7d → permanent');
  await expect(kv('tarpit')).toHaveText('off');
  await expect(kv('crawler policy')).toHaveText('ignore');
  await expect(kv('console on detection routes')).toHaveText('no — this router only');
  await expect(kv('notifications')).toHaveText('chat, webhooks');
  await expect(kv('country lookup')).toHaveText('off');

  const group = (name: string) =>
    page
      .locator('#rules > div')
      .filter({ has: page.getByRole('heading', { name: new RegExp(`^${name} \\(\\d+\\)$`) }) });
  await expect(group('Honeypots').locator('li')).toHaveText([
    '/.env.backup',
    '/admin.php',
    '/wp-content/uploads/shell.php',
  ]);
  await expect(group('Trusted proxies').locator('li')).toHaveText(['127.0.0.1/32', '172.16.0.0/12']);
  await expect(group('Allowlisted CIDRs').locator('li')).toHaveText(['127.0.0.1/32']);
  await expect(group('Signatures').locator('li').first()).toBeVisible();
});

test('health shows the counters that used to be sent and never shown', async ({ page, request }) => {
  // One failed login more than before, so the row has something of this test's to show.
  const before = (await api(request, '/api/state')).stats.authFailures as number;
  await request.get(CONSOLE + '/api/health', { headers: { 'X-Scanguard-Token': 'not-the-token-0123456789' } });
  await unlock(page);
  const kv = (term: string) =>
    page
      .locator('#health dt')
      .filter({ hasText: new RegExp(`^${term}$`) })
      .locator('xpath=following-sibling::dd[1]');
  await expect(kv('failed logins')).toHaveText(String(before + 1));
  await expect(kv('failed logins')).toHaveClass(/alert/);
  await expect(kv('evicted sources')).toHaveText('0');
  await expect(kv('dropped notifications')).toHaveText('0');
  await expect(kv('expired bans')).toHaveText(/^\d+$/);
});

test('a lost connection is shown, polling backs off, and it recovers by itself', async ({ page }) => {
  await unlock(page);
  await expect(page.locator('#offline')).toBeHidden();
  await page.route('**/api/state', (route) => route.abort());
  await expect(page.locator('#offline')).toContainText('disconnected', { timeout: 15_000 });
  await expect(page.locator('#pulse')).toHaveClass(/down/);
  await page.unroute('**/api/state');
  await expect(page.locator('#offline')).toBeHidden({ timeout: 40_000 });
  await expect(page.locator('#pulse')).not.toHaveClass(/down/);
});

test('header and footer name the instance and its state backend', async ({ page }) => {
  await unlock(page);
  await expect(page.locator('#subtitle')).toHaveText(/^default · up \S+$/);
  await expect(page.getByRole('contentinfo')).toHaveText('scanguard · default · state: file');
  await expect(page.getByText('DRY RUN — nothing is blocked')).toBeHidden();
  await expect(page.locator('#readonly')).toBeHidden();
});
