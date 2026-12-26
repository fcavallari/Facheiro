/* Verify browser-driven panel resumption with the disposable integration fixture. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright');

function hasAction(request, action) {
	return request.method() === 'POST' && (request.postData() || '').includes('\r\n\r\n' + action + '\r\n');
}

async function snapshot(page, base, nonce) {
	const response = await page.request.post(base + '/wp-admin/admin-ajax.php', {
		form: { action: 'facheiro_panel_fixture_snapshot', nonce },
	});
	assert.equal(response.status(), 200, 'The panel fixture could not read the persisted job');
	const result = await response.json();
	assert.equal(result.success, true, 'The panel fixture did not return a job');
	return result.data;
}

async function verifyReload({ base, log, user, password }) {
	const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE;
	const browser = await chromium.launch(executablePath ? { executablePath } : {});
	try {
		const page = await browser.newPage({ acceptDownloads: true });
		page.setDefaultTimeout(45000);
		await page.context().route((url) => url.origin !== base, (route) => route.abort());
		const errors = [];
		page.on('pageerror', (error) => errors.push(error.message));

		await page.goto(base + '/wp-login.php');
		await page.locator('#user_login').fill(user);
		await page.locator('#user_pass').fill(password);
		await Promise.all([
			page.waitForURL('**/wp-admin/**'),
			page.locator('#wp-submit').click(),
		]);
		await page.goto(base + '/wp-admin/admin.php?page=facheiro');
		const nonce = await page.evaluate(() => window.facheiroAdmin.nonce);

		let starts = 0;
		let stepsAfterReload = 0;
		let checkpoint;
		let routeFailure;
		let reloaded = false;
		await page.route(base + '/wp-admin/admin-ajax.php', async (route) => {
			const request = route.request();
			if (hasAction(request, 'facheiro_start')) {
				starts++;
			}
			if (!hasAction(request, 'facheiro_step')) {
				return route.continue();
			}
			if (reloaded) {
				stepsAfterReload++;
				return route.continue();
			}
			if (checkpoint) {
				// Stop the old page's next request before it can advance the saved job.
				return route.abort();
			}

			try {
				const response = await route.fetch({
					headers: { ...request.headers(), 'X-Facheiro-Panel-Mode': 'resumed' },
					maxRedirects: 0,
				});
				assert.equal(response.status(), 200, 'An initial panel scan step failed');
				const step = await response.json();
				assert.equal(step.success, true, 'An initial panel scan step did not succeed');
				assert.equal(step.data.status, 'running', 'The scan stopped before persisting an options cursor');
				const saved = await snapshot(page, base, nonce);
				if (saved.database_cursor > 0) {
					assert.equal(saved.status, 'running');
					checkpoint = saved;
				}
				await route.fulfill({ response });
			} catch (error) {
				routeFailure = error;
				await route.abort();
			}
		});

		await Promise.all([
			page.waitForEvent('requestfailed', {
				predicate: (request) => hasAction(request, 'facheiro_step') && Boolean(checkpoint || routeFailure),
			}),
			page.locator('#facheiro-start').click(),
		]);
		if (routeFailure) {
			throw routeFailure;
		}
		assert.ok(checkpoint.id, 'The first page did not persist a job ID before reload');
		assert.equal(starts, 1, 'The first page did not start exactly one job');

		// Open the gate when the new document commits, before its startup script runs.
		function resumeAfterNavigation(frame) {
			if (frame === page.mainFrame()) {
				reloaded = true;
				page.off('framenavigated', resumeAfterNavigation);
			}
		}
		page.on('framenavigated', resumeAfterNavigation);
		await page.reload({ waitUntil: 'commit' });
		await page.waitForFunction(() => {
			const state = window.facheiroAdmin;
			return state && ['done', 'failed', 'cancelled'].includes(state.status);
		});
		assert.ok(stepsAfterReload > 0, 'The reloaded panel did not issue a scan step');
		assert.equal(starts, 1, 'The reloaded panel started another job');
		const finished = await snapshot(page, base, await page.evaluate(() => window.facheiroAdmin.nonce));
		assert.equal(finished.id, checkpoint.id, 'The reloaded panel completed a different job');
		assert.equal(finished.status, 'done', 'The reloaded panel scan did not finish successfully');

		const coverage = page.locator('#facheiro-coverage');
		const database = await coverage.locator('li[data-stage="database"]').textContent();
		assert.match(database, /3 (?:of|de) 3 (?:checked|verificados)/, 'Database coverage did not render after reload');
		assert.equal(finished.summaries.coverage_scanlog.metrics.recognized_lines, 1100, 'The reloaded job lost access-log coverage');
		await coverage.locator('li[data-stage="logs"]').waitFor({ state: 'visible' });
		const [download] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('a.button[href*="format=json"]').click(),
		]);
		const findings = fs.readFileSync(await download.path(), 'utf8').trim().split('\n').map((line) => JSON.parse(line));
		assert.ok(findings.some(({ type, path }) => type === 'DB_OPTION_IOC' && path === 'db:fixture_options:facheiro_fixture_notice'),
			'The reloaded panel export omitted the fixture option');
		assert.ok(findings.some(({ type, path, detail }) => type === 'LOG_IOC' && path === log && detail.includes('50 hit(s)')),
			'The reloaded panel export omitted the fixture login burst');
		assert.deepEqual(errors, [], 'Unhandled JavaScript error in the panel');
		console.log(`PASS  Playwright panel resumed the same job after reload (${stepsAfterReload} post-reload steps, ${findings.length} exported findings)`);
	} finally {
		await browser.close();
	}
}

Promise.resolve()
	.then(() => verifyReload(JSON.parse(fs.readFileSync(0, 'utf8'))))
	.catch((error) => { console.error(error); process.exitCode = 1; });
