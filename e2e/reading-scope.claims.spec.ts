import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the non-transferability note distinguishes publication dates and scopes the comparison', async ({ page }) => {
  await page.goto('.');
  const reading = page.getByRole('region', { name: 'Further reading' });
  const note = reading.getByRole('listitem').filter({ hasText: 'Collusion and non-transferability' });
  const link = note.getByRole('link', { name: 'doi:10.1093/comjnl/bxy096' });

  await expect(note).toContainText('April 2019');
  await expect(note).toContainText('Published online 29 October 2018');
  await expect(note).toContainText('every scheme in its table');
  await expect(note).toContainText('one matching pair');
  await expect(link).toHaveAttribute('href', 'https://doi.org/10.1093/comjnl/bxy096');
  await expect(link).toBeVisible();

  const scan = await new AxeBuilder({ page }).include('#further-reading')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
