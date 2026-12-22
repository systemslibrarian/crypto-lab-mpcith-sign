import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Forge',
  level: 'Advanced',
  kit: 'mpcith-sign-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def forge(oracle) -> list:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return oracle.info("b")["b"]', says: /info\(\) with nothing between the parentheses/ },
    { body: 'return [oracle.info()["b"] for _ in range(9)]', says: /at most 8 calls/ },
    { body: 'return {"rounds": 3}', says: /must return a list of rounds/ },
    { body: 'return [[([1, 2], [3, 4, 5])] * 4]', says: /This exercise has 3 rounds, but your list has 1/ },
    { body: 'return [[([1, 251], [3, 4, 5])] * 4] * 3', says: /the share must contain whole numbers from 0 to 250 only\. Add % q/ },
  ],
};

/**
 * The control puts the false output into the party after the hidden one. The verifier opens that party in every
 * game, so the control loses with certainty. The starter's total is never b, because no claim has a witness.
 */
const EXERCISES = [
  {
    id: 'mpcith-early-challenge',
    starter: program('starters/early_challenge.py'),
    solution: program('solutions/early_challenge.py'),
    control: program('solutions/early_challenge.py').replace('corrupt = hidden', 'corrupt = (hidden + 1) % 4'),
    controlSays: 'The verifier opened a false output',
  },
];

/** In the second exercise the worked program wins only at the predicted rate, so the shared loop does not fit it. */
const LATE = {
  id: 'mpcith-late-challenge',
  starter: program('starters/late_challenge.py'),
  solution: program('solutions/late_challenge.py'),
  /** The missing amount is split over two parties: the total is right, but one false output is always opened. */
  twoFalseOutputs: program('solutions/late_challenge.py').replace(
    '        outputs[corrupt] = add_up([outputs[corrupt], missing], q)\n',
    '        outputs[0] = add_up([outputs[0], missing, [1, 0, 0]], q)\n        outputs[1] = add_up([outputs[1], [-1, 0, 0]], q)\n',
  ),
  twoParties: program('solutions/late_challenge.py').replace('PARTIES = 4', 'PARTIES = 2'),
};

/** The page header stays at the top of the window, so the panel must start below it, near the top. */
async function expectLanding(page: Page): Promise<void> {
  const space = () => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);
  await expect.poll(space).toBeLessThan(60);
  expect(await space()).toBeGreaterThanOrEqual(0);
}

test.describe('Python Challenge in this lab', () => {
  test.describe.configure({ timeout: 300_000 });

  test('when the verifier chooses last, a cheating prover wins at the predicted rate', async ({ page }) => {
    expect(EXERCISES[0]!.control).not.toBe(EXERCISES[0]!.solution);
    expect(LATE.twoFalseOutputs).not.toBe(LATE.solution);
    expect(LATE.twoParties).not.toBe(LATE.solution);

    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(LATE.id);
    await expect(page.locator('#student-code')).toHaveValue(LATE.starter);
    expect(LATE.starter).toContain(LAB.define);
    expect(await wins(page, LATE.starter)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The outputs do not add up to b');
    expect(await wins(page, LATE.twoFalseOutputs)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The verifier opened a false output');

    // Theory for 100 games: 25 wins with 4 parties and 50 with 2 parties. A correct page breaks one of these
    // bounds in fewer than 1 of a million runs (exact binomial sums).
    await page.locator('#student-prediction').fill('25');
    const four = await wins(page, LATE.solution, 100);
    expect(four).toBeGreaterThanOrEqual(5);
    expect(four).toBeLessThanOrEqual(49);
    await expect(page.locator('#student-comparison')).toContainText('Your predicted success: 25.00%');
    await expect(page.locator('#student-interval')).toContainText('Wilson 95% interval for success');
    const two = await wins(page, LATE.twoParties, 100);
    expect(two).toBeGreaterThanOrEqual(25);
    expect(two).toBeLessThanOrEqual(75);

    // The program of the first exercise needs the announced parties, and this verifier does not announce them.
    await expectError(page, EXERCISES[0]!.solution, "KeyError: 'hidden_parties'");
    await expectError(page, `${LAB.define}\n    return [[([1, 2], [3, 4, 5])] * 3]\n`, /2 or 4 or 8 pairs/);
    await expectError(page, `${LAB.define}\n    return [[([1, 2], [3, 4, 5])] * 2] * 5\n`, /A proof has 1 to 4 rounds, but your list has 5/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(LATE.solution);
  });

  test('the quick reference says that forge returns a list of rounds', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference.locator('li').first()).toContainText('forge(oracle) returns a list of rounds');
    await expect(reference).not.toContainText('return m, t');
    await expect(reference).not.toContainText('returns bytes');
  });

  test('a student’s program survives every use of the exhibits', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill('# my own program');
    await page.locator('#run-mpc').click();
    await page.locator('#cheat-once').click();
    await expect(page.locator('.cheat-result')).toContainText('1 forgery attempts');
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
  });

  test('a direct link and a share link land on the panel, below the page header', async ({ page, context }) => {
    await page.goto('./#challenge');
    await expectLanding(page);
    await page.locator('#student-share').click();
    const shared = await context.newPage();
    await shared.goto(await page.locator('#student-share-link').inputValue());
    await expect(shared).toHaveURL(/#share=/);
    await expectLanding(shared);
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
