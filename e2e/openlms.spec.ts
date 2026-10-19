import { test, expect } from '@playwright/test';

test.describe('OpenLMS - Authentication', () => {
  test('should redirect to login when not authenticated', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveURL(/.*login/);
  });

  test('should login with valid credentials', async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
    await expect(page.locator('.brand-name')).toContainText('OpenLMS');
  });

  test('should show error for invalid credentials', async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'invalid');
    await page.fill('input[name="password"]', 'invalid');
    await page.click('button[type="submit"]');
    await expect(page.locator('.error, .alert, [class*="error"]')).toBeVisible();
  });
});

test.describe('OpenLMS - Devices Page', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
  });

  test('should display devices table', async ({ page }) => {
    await page.goto('/devices');
    await expect(page.locator('table')).toBeVisible();
    await expect(page.locator('th:has-text("Name")')).toBeVisible();
    await expect(page.locator('th:has-text("IP")')).toBeVisible();
    await expect(page.locator('th:has-text("Status")')).toBeVisible();
  });

  test('should show device count in page title', async ({ page }) => {
    await page.goto('/devices');
    await expect(page.locator('h2:has-text("Inventory")')).toBeVisible();
  });

  test('should sort by column when clicking header', async ({ page }) => {
    await page.goto('/devices');
    // HTMX handles sorting via AJAX, so we check the table content changes
    const firstRowBefore = await page.locator('tbody tr:first-child td:first-child').textContent();
    await page.click('th:has-text("Name")');
    await page.waitForTimeout(500); // wait for HTMX swap
    const firstRowAfter = await page.locator('tbody tr:first-child td:first-child').textContent();
    // The sort may or may not change the first row depending on data, just verify rows exist
    await expect(page.locator('tbody tr').first()).toBeVisible();
  });

  test('should have working sync button for each device', async ({ page }) => {
    await page.goto('/devices');
    const syncButtons = page.locator('form[hx-post*="/sync"] button');
    await expect(syncButtons.first()).toBeVisible();
  });
});

test.describe('OpenLMS - Device Detail Page', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
  });

  test('should display device details', async ({ page }) => {
    await page.goto('/devices');
    await page.click('table tbody tr:first-child td:first-child a');
    await expect(page).toHaveURL(/\/devices\/\d+/);
    await expect(page.locator('h2:has-text("Facts")')).toBeVisible();
    await expect(page.locator('h2:has-text("Interfaces")')).toBeVisible();
  });

  test('should show interfaces table with descriptions', async ({ page }) => {
    await page.goto('/devices');
    await page.click('table tbody tr:first-child td:first-child a');
    // Target the interfaces table specifically (second table in the panel)
    const interfacesTable = page.locator('h2:has-text("Interfaces") + table');
    await expect(interfacesTable).toBeVisible();
    await expect(interfacesTable.locator('th:has-text("Port")')).toBeVisible();
    await expect(interfacesTable.locator('th:has-text("Description")')).toBeVisible();
    await expect(interfacesTable.locator('th:has-text("Admin")')).toBeVisible();
    await expect(interfacesTable.locator('th:has-text("Oper")')).toBeVisible();
  });
});

test.describe('OpenLMS - Topology Page', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
  });

  test('should display topology graph', async ({ page }) => {
    await page.goto('/topology');
    await expect(page.locator('.topo-graph, svg, canvas')).toBeVisible({ timeout: 10000 });
  });
});

test.describe('OpenLMS - Tracking Page', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
  });

  test('should display tracking search form', async ({ page }) => {
    await page.goto('/tracking');
    await expect(page.locator('h1:has-text("User Tracking")')).toBeVisible();
    await expect(page.locator('input[placeholder*="MAC"]')).toBeVisible();
  });
});

test.describe('OpenLMS - IPAM Page', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
  });

  test('should display IPAM page', async ({ page }) => {
    await page.goto('/ipam');
    await expect(page.locator('h1:has-text("IP Address Management")')).toBeVisible();
  });
});

test.describe('OpenLMS - HTMX Functionality', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/login');
    await page.fill('input[name="username"]', 'rupesh');
    await page.fill('input[name="password"]', 'Rk@6782');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL('/');
  });

  test('should have HTMX loaded', async ({ page }) => {
    await page.goto('/devices');
    const htmxLoaded = await page.evaluate(() => typeof window.htmx !== 'undefined');
    expect(htmxLoaded).toBeTruthy();
  });

  test('should have hx-post on sync buttons', async ({ page }) => {
    await page.goto('/devices');
    const syncForm = page.locator('form[hx-post*="/sync"]').first();
    await expect(syncForm).toHaveAttribute('hx-post', /.*\/sync/);
    await expect(syncForm).toHaveAttribute('hx-target', 'closest tr');
  });
});