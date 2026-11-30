import { TILES, TILE_LABELS, api, expect, polls, probe, test, tile, uniqueIp, unlock } from './helpers';

/* The six counter tiles and the drill-down each one opens beneath the row. */

const detail = (page: import('@playwright/test').Page) => page.locator('#tile-detail');

test.beforeAll(async ({ playwright }) => {
  // Something behind every tile: a detection (ban), a reject, an exempt request.
  const request = await playwright.request.newContext();
  const ip = uniqueIp();
  await probe(request, ip, '/wp-login.php');
  await probe(request, ip, '/');
  await probe(request, null, '/');
  await request.dispose();
});

test('TILES says what every tile in TILE_ORDER shows', () => {
  expect(TILES.map((t) => t.label)).toEqual(TILE_LABELS);
});

for (const t of TILES) {
  test(`the ${t.label} tile opens its list and closes again`, async ({ page }) => {
    await unlock(page);
    const button = tile(page, t.label);
    await expect(button).toHaveAttribute('aria-expanded', 'false');
    await button.click();
    await expect(button).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#tile-detail-title')).toHaveText(t.title);
    await expect(detail(page).locator('th')).toHaveText(t.cols);
    await expect(detail(page).locator('tbody tr').first()).toBeVisible();
    await button.click();
    await expect(detail(page)).toBeHidden();
    await expect(button).toHaveAttribute('aria-expanded', 'false');
  });
}

test('the close button and Escape close the list; another tile replaces it', async ({ page }) => {
  await unlock(page);
  await tile(page, 'blocked').click();
  await expect(detail(page)).toBeVisible();
  await page.getByRole('button', { name: 'Close' }).click();
  await expect(detail(page)).toBeHidden();

  await tile(page, 'blocked').click();
  await tile(page, 'exempt').click();
  await expect(page.locator('#tile-detail-title')).toHaveText('Exempt requests');
  await expect(tile(page, 'blocked')).toHaveAttribute('aria-expanded', 'false');
  await page.keyboard.press('Escape');
  await expect(detail(page)).toBeHidden();
});

test('each list says what it holds', async ({ page, request }) => {
  await unlock(page);
  await tile(page, 'requests seen').click();
  await expect(
    detail(page)
      .locator('tbody tr')
      .filter({ hasText: new URL(process.env.E2E_SITE_URL ?? 'http://localhost:8800').host }),
  ).toHaveCount(1);

  // Event-backed lists are a recent window of an all-time counter, and say
  // which — and which window: Blocked is drawn from the state payload's hundred
  // events, Detections from the ban ring.
  await tile(page, 'blocked').click();
  await expect(page.locator('#tile-detail-note')).toHaveText(
    /^(All \d+ so far\.|The \d+ most recent of \d+\. Older entries are not in this view\.)$/,
  );
  await expect(tile(page, 'blocked')).toHaveClass(/alert/);
  await tile(page, 'detections').click();
  await expect(page.locator('#tile-detail-note')).toHaveText(
    /^(All \d+ so far\.|The \d+ most recent of \d+\. Older entries have left the event log\.)$/,
  );

  await tile(page, 'active bans').click();
  const { bans, bansTotal } = await api(request, '/api/state');
  // The page has drawn that state before it is compared with it.
  await expect(page.locator('#ban-count')).toContainText(String(bansTotal));
  await expect(detail(page).locator('tbody tr')).toHaveCount(bans.length);
  await expect(page.locator('#tile-detail-note')).toHaveText(
    bansTotal > bans.length
      ? `The newest ${bans.length} of ${bansTotal} active bans — the same rows as the Active bans panel below.`
      : 'The complete ban list — the same rows as the Active bans panel below.',
  );

  // The host's own requests reach scanguard from the Docker bridge, a trusted proxy.
  await tile(page, 'exempt').click();
  await expect(detail(page).locator('tbody tr').filter({ hasText: 'trusted-proxy' })).toHaveCount(1);
});

test('the blocked list is newest first, like the feed', async ({ page, request }) => {
  const ip = uniqueIp();
  expect(await probe(request, ip, '/wp-login.php')).toBe(403);
  expect(await probe(request, ip, '/first-reject')).toBe(403);
  expect(await probe(request, ip, '/second-reject')).toBe(403);
  await unlock(page);
  await tile(page, 'blocked').click();
  const mine = detail(page).locator('tbody tr').filter({ hasText: ip });
  await expect(mine).toHaveCount(2);
  await expect(mine.first().locator('td').nth(2)).toHaveText('/second-reject');
  await expect(mine.last().locator('td').nth(2)).toHaveText('/first-reject');
});

test('an open tile and its list survive the poll without losing focus', async ({ page }) => {
  await unlock(page);
  const button = tile(page, 'exempt');
  await button.focus();
  await button.press('Enter');
  await expect(detail(page)).toBeVisible();
  // Two polls later the same element is still the focused, expanded tile.
  await polls(page, '/api/state');
  await expect(button).toBeFocused();
  await expect(button).toHaveAttribute('aria-expanded', 'true');
});

test('tracked sources are fetched while the list is open, newest first', async ({ page, request }) => {
  const ip = uniqueIp();
  for (const p of ['/missing-a', '/missing-b', '/missing-c']) expect(await probe(request, ip, p)).toBe(404);
  await unlock(page);
  await tile(page, 'tracked sources').click();
  const row = (src: string) =>
    detail(page)
      .locator('tbody tr')
      .filter({ hasText: `${src}/32` });
  await expect(row(ip).locator('td').nth(3)).toHaveText(/^[1-3]$/);

  // A new source shows up on the next poll, at the top, without reopening.
  const next = uniqueIp();
  expect(await probe(request, next, '/missing-d')).toBe(404);
  await expect(detail(page).locator('tbody tr').first()).toContainText(`${next}/32`);
});
