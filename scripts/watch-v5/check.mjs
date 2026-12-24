// A successful private read can have no events, or no mappable bot matches.
export async function checkDashboard(page) {
  const options = { timeout: 5000 };
  await page.locator('#mode').filter({ hasText: 'PRIVATE' }).waitFor(options);
  await page.locator('#status').filter({ hasText: /RECENT|STALE|NO EVENTS/ }).waitFor(options);
  await page.locator('#metrics button.on').filter({ hasText: 'Malicious bot' }).waitFor(options);

  // The last marker is drawn on top when several countries overlap.
  const markers = page.locator('svg circle');
  if (await markers.count()) {
    await markers.last().click(options);
    if (!await page.locator('#country').inputValue()) throw Error('Marker did not select a country');
  }

  await page.locator('#metrics button').filter({ hasText: 'AI markers' }).click(options);
  await page.locator('#title').filter({ hasText: 'AI markers' }).waitFor(options);
}
