import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('Relay readback exposes exact UTF-8 bytes and retires them on edit', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const message = page.getByRole('textbox', { name: 'Message Alice is encrypting' });
  const result = page.getByRole('region', { name: 'Relay result' });
  const evidence = result.locator('details').filter({ hasText: 'Compare the UTF-8 bytes' });
  const read = page.getByRole('button', { name: /Bob decrypts/ });
  await message.fill('\uFEFFAé\n🧪');
  await expect(read).toBeDisabled();
  for (const step of [/Alice encrypts/, /Alice issues rk/, /Proxy transforms/, /Bob decrypts/]) {
    const button = page.getByRole('button', { name: step });
    await expect(button).toBeEnabled();
    await button.press('Enter');
  }
  await expect(result).toContainText('11 UTF-8 bytes in, 11 UTF-8 bytes out');
  await evidence.locator('summary').press('Enter');
  await expect(evidence.locator('.bytes')).toHaveText([
    'efbbbf41c3a90af09fa7aa',
    'efbbbf41c3a90af09fa7aa',
  ]);
  const scan = await new AxeBuilder({ page }).include('#panel-relay')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await message.fill('');
  await expect(result).toBeEmpty();
  await expect(read).toBeDisabled();
  for (const step of [/Alice encrypts/, /Alice issues rk/, /Proxy transforms/, /Bob decrypts/]) {
    const button = page.getByRole('button', { name: step });
    await expect(button).toBeEnabled();
    await button.press('Enter');
  }
  await expect(result).toContainText('0 UTF-8 bytes in, 0 UTF-8 bytes out');
  await evidence.locator('summary').press('Enter');
  await expect(evidence.locator('.bytes')).toHaveText(['(empty)', '(empty)']);
});

test('The scheme switch states which exhibits it controls', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const bbs = page.getByRole('button', { name: 'BBS98 (1998)' });
  const afgh = page.getByRole('button', { name: 'AFGH (2005)' });
  const scope = page.locator('#scheme-scope');
  const expected = 'This choice applies to the relay exhibits. Vectors checks both schemes, and Challenge has its own exercise selector.';
  await expect(bbs).toHaveAttribute('aria-pressed', 'true');
  await expect(scope).toHaveText(expected);
  await afgh.press('Enter');
  await expect(afgh).toHaveAttribute('aria-pressed', 'true');
  await expect(afgh).toBeFocused();
  await expect(scope).toHaveText(expected);
  await expect(page.getByRole('tab', { name: 'The Relay' })).toHaveAttribute('aria-selected', 'true');
  const scan = await new AxeBuilder({ page }).include('#scheme-switcher')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('The AFGH ledger groups exponent products and reads back an ordinary message', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  await page.getByRole('button', { name: 'AFGH (2005)' }).press('Enter');
  const panel = page.locator('#panel-relay');
  const result = panel.getByRole('region', { name: 'Relay result' });
  const expression = (label: string) => panel.getByText(label, { exact: true })
    .locator('xpath=following-sibling::*[1]');
  await panel.getByRole('textbox', { name: 'Message Alice is encrypting' }).fill('Café 🧪');
  await panel.getByRole('button', { name: /Alice encrypts/ }).press('Enter');
  await expect(expression('beta — message')).toContainText('M·Z^(a1·k)');
  await expect(panel.getByText(/M is a random group element/)).toBeVisible();
  await panel.getByRole('button', { name: /Alice issues rk/ }).press('Enter');
  await panel.getByRole('button', { name: /Proxy transforms/ }).press('Enter');
  await expect(expression('pairing')).toContainText('e(g1^k,g2^(a1·b2))');
  await expect(expression('alpha — key')).toContainText('Z^(a1·b2·k)');
  await expect(result).toContainText('the message half did not move');
  await panel.getByRole('button', { name: /Bob decrypts/ }).press('Enter');
  await expect(expression('Bob applies b2⁻¹')).toContainText('Z^(a1·b2·k·b2⁻¹)');
  await expect(result).toContainText('10 UTF-8 bytes in, 10 UTF-8 bytes out');
  const scan = await new AxeBuilder({ page }).include('#panel-relay')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
