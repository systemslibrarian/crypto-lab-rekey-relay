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
  await expect(page.getByRole('tab', { name: '1 · The Relay' })).toHaveAttribute('aria-selected', 'true');
  const scan = await new AxeBuilder({ page }).include('#scheme-switcher')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
