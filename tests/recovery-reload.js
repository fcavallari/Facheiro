// Browser reload check for the disposable recovery site in integration.sh.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright');

function barrier() {
	let release;
	const reached = new Promise((resolve) => { release = resolve; });
	return { reached, release };
}

function action(request) {
	return request.method() === 'POST' ? new URLSearchParams(request.postData()).get('do') : null;
}

async function verifyReload(page, { base, log, key }, onRouteError) {
	const url = new URL('/wp-content/plugins/facheiro/recovery.php', base);
	assert.ok(url.protocol === 'http:' && url.hostname === '127.0.0.1', 'Expected a loopback recovery fixture');
	await page.context().route((target) => target.origin !== url.origin, (route) => route.abort());
	await page.goto(url.href);
	await page.locator('#key').fill(key);
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
	await page.locator('#scan[data-running="0"]').waitFor();
	await page.locator('#log').fill(log);

	const beforeReload = barrier();
	const afterReload = barrier();
	let checkpoint = false;
	let phase = 'before reload';
	let starts = 0;
	let pausedSteps = 0;
	await page.route(url.href, async (route) => {
		try {
			const request = route.request();
			const operation = action(request);
			if (operation === 'start') {
				starts++;
			}
			if (operation !== 'step' || phase === 'resumed') {
				await route.continue();
			} else if (phase === 'reloading') {
				phase = 'resumed';
				afterReload.release(route);
			} else if (checkpoint) {
				// Leave the old document waiting without forwarding this step.
				beforeReload.release(route);
			} else {
				const response = await route.fetch({
					headers: { ...await request.allHeaders(), 'x-facheiro-fixture-resume': '1' },
					maxRedirects: 0,
					timeout: 15_000,
				});
				assert.equal(response.status(), 200, 'Recovery step failed before reload');
				const status = await response.json();
				assert.ok(status.ok && status.status === 'running', 'Recovery finished before the reload checkpoint');
				checkpoint = status.stage === 'Database' && /past id [1-9]\d*/.test(status.message);
				pausedSteps++;
				await route.fulfill({ response });
			}
		} catch (error) {
			onRouteError(error);
		}
	});

	await page.locator('#start').click();
	const oldStep = await beforeReload.reached;
	phase = 'reloading';
	const navigation = await page.reload({ waitUntil: 'domcontentloaded' });
	assert.ok(navigation.ok(), 'Could not reload the recovery page');
	const resumedStep = await afterReload.reached;
	await page.locator('#scan[data-running="1"] #progress').waitFor();
	assert.equal(await page.locator('#start').isDisabled(), true, 'Reloaded page allowed a fresh scan');

	// The old request was never sent. Keep the first new step short so the
	// reloaded document must issue a follow-up step with its normal budget.
	await oldStep.abort().catch(() => { /* Navigation can already cancel it. */ });
	const headers = { ...await resumedStep.request().allHeaders(), 'x-facheiro-fixture-resume': '1' };
	const [response] = await Promise.all([
		page.waitForResponse((candidate) => candidate.url() === url.href && action(candidate.request()) === 'step'),
		resumedStep.continue({ headers }),
	]);
	assert.equal(response.status(), 200, 'Recovery step failed after reload');
	const status = await response.json();
	assert.ok(status.ok && status.status === 'running', 'Recovery did not keep processing the saved scan after reload');

	const completed = page.locator('#scan[data-running="0"] .last strong');
	await completed.waitFor();
	assert.equal(await completed.textContent(), 'complete');
	assert.equal(starts, 1, 'Reload started another recovery scan');
	assert.match(await page.locator('#coverage [data-stage="database"]').textContent(), /84 of 84 checked/);
	assert.match(await page.locator('#coverage [data-stage="logs"]').textContent(), /recognized lines \(1100\)/);
	assert.match(await page.locator('#coverage [data-stage="correlate"]').textContent(), /correlated files \(1\)/);

	const [download] = await Promise.all([
		page.waitForEvent('download'),
		page.getByRole('link', { name: 'Export JSON', exact: true }).click(),
	]);
	const findings = fs.readFileSync(await download.path(), 'utf8').trim().split('\n').map((line) => JSON.parse(line));
	assert.equal(findings.length, await page.locator('#scan table tbody tr').count(), 'Recovery table and export differ');
	assert.ok(findings.some((finding) => finding.type === 'DB_POST_IOC' && finding.path === 'db:fixture_27_posts:ID=41'),
		'Recovery export omitted the final subsite');
	assert.ok(findings.some((finding) => finding.type === 'LOG_IOC' && finding.path === log && finding.detail.includes('50 hit(s)')),
		'Recovery export omitted the access-log alert');
	assert.ok(findings.some((finding) => finding.type === 'LOG_FILE_CORRELATION' && finding.path.endsWith('/wp-admin/fixture-correlate.php')),
		'Recovery export omitted the access-log correlation');
	console.log(`PASS  Playwright recovery reload after ${pausedSteps} steps, with ${findings.length} exported findings`);
}

async function main() {
	const fixture = JSON.parse(fs.readFileSync(0, 'utf8'));
	const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE || undefined });
	let timer;
	try {
		const page = await browser.newPage({ locale: 'en-US' });
		let onRouteError;
		const routeFailure = new Promise((resolve, reject) => { onRouteError = reject; });
		page.on('pageerror', onRouteError);
		const timeout = new Promise((resolve, reject) => {
			timer = setTimeout(() => reject(new Error('Recovery reload did not complete within 60 seconds')), 60_000);
		});
		await Promise.race([verifyReload(page, fixture, onRouteError), routeFailure, timeout]);
	} finally {
		clearTimeout(timer);
		await browser.close();
	}
}

main().catch((error) => {
	console.error('FAIL  Playwright recovery reload:', error);
	process.exitCode = 1;
});
