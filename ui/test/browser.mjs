// Drives a real browser over its debugging protocol. Needs nothing but Node.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

/** The program: from the variable BROWSER, or one that is usually there. */
function find() {
	if (process.env.BROWSER) return process.env.BROWSER;
	const usual = ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
		'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'];
	for (const cache of [join(homedir(), 'Library/Caches/ms-playwright'), join(homedir(), '.cache/ms-playwright')]) {
		if (!existsSync(cache)) continue;
		for (const version of readdirSync(cache).filter((name) => name.startsWith('chromium_headless_shell')).sort().reverse())
			for (const inner of readdirSync(join(cache, version)).filter((name) => name.startsWith('chrome')))
				usual.push(join(cache, version, inner, 'chrome-headless-shell'), join(cache, version, inner, 'headless_shell'));
	}
	const found = usual.find(existsSync);
	if (!found) throw new Error('no browser found; name one in the variable BROWSER');
	return found;
}

export const sleep = (time) => new Promise((done) => setTimeout(done, time));

export async function browser() {
	const profile = mkdtempSync(join(tmpdir(), 'pacod-gate-browser-'));
	const child = spawn(find(), ['--headless', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
		'--no-first-run', '--disable-gpu', '--ignore-certificate-errors',
		'--host-resolver-rules=MAP * 127.0.0.1', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
	const address = await new Promise((done, failed) => {
		let text = '';
		child.stderr.on('data', (part) => {
			text += part;
			const found = /ws:\/\/\S+/.exec(text);
			if (found) done(found[0]);
		});
		child.on('exit', () => failed(new Error(`the browser stopped: ${text}`)));
	});
	const socket = new WebSocket(address);
	await new Promise((done, failed) => ((socket.onopen = done), (socket.onerror = failed)));
	const waiting = new Map();
	const listeners = [];
	let last = 0;
	socket.onmessage = ({ data }) => {
		const message = JSON.parse(data);
		if (message.id) {
			const { done, failed } = waiting.get(message.id);
			waiting.delete(message.id);
			if (message.error) failed(new Error(message.error.message));
			else done(message.result);
		} else for (const listener of listeners) listener(message);
	};
	const send = (method, params = {}, sessionId) =>
		new Promise((done, failed) => {
			waiting.set(++last, { done, failed });
			socket.send(JSON.stringify({ id: last, method, params, sessionId }));
		});
	return {
		/** A tab with cookies of its own. `problems` collects everything that must not happen. */
		async page({ width = 1280, height = 900, dark = false } = {}) {
			const { browserContextId } = await send('Target.createBrowserContext');
			const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId, width, height });
			const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
			const call = (method, params) => send(method, params, sessionId);
			const problems = [];
			listeners.push(({ method, params, sessionId: from }) => {
				if (from !== sessionId) return;
				if (method === 'Runtime.exceptionThrown') problems.push(`error: ${params.exceptionDetails.exception?.description ?? params.exceptionDetails.text}`);
				if (method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(params.type)) problems.push(`console: ${params.args.map((arg) => arg.value ?? arg.description).join(' ')}`);
				if (method === 'Runtime.bindingCalled') problems.push(`${params.name}: ${params.payload}`);
				if (method === 'Page.javascriptDialogOpening') {
					problems.push(`dialog: ${params.message}`);
					call('Page.handleJavaScriptDialog', { accept: true });
				}
			});
			for (const domain of ['Page', 'Runtime', 'Network']) await call(`${domain}.enable`);
			await call('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] });
			await call('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
			await call('Runtime.addBinding', { name: 'violation' });
			await call('Runtime.addBinding', { name: 'pwned' });
			await call('Page.addScriptToEvaluateOnNewDocument', {
				source: `document.addEventListener('securitypolicyviolation', (e) => violation(e.violatedDirective + ' ' + e.blockedURI + ' ' + e.sample));`
			});
			const run = async (expression) => {
				const { result, exceptionDetails } = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
				if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
				return result.value;
			};
			const until = async (expression, what = expression) => {
				const end = Date.now() + 15000;
				while (Date.now() < end) {
					// Between two pages, there is nothing to ask.
					const found = await run(expression).catch(() => false);
					if (found) return found;
					await sleep(50);
				}
				throw new Error(`${what} does not happen; ${problems.join('; ')}\n${await run('document.body.innerText').catch(() => '')}`);
			};
			return {
				problems, run, until, call,
				go: async (url) => {
					const { errorText } = await call('Page.navigate', { url });
					if (errorText) throw new Error(`${url}: ${errorText}`);
				},
				text: () => run('document.body.innerText'),
				shot: async () => Buffer.from((await call('Page.captureScreenshot', { format: 'png' })).data, 'base64'),
				close: () => send('Target.disposeBrowserContext', { browserContextId })
			};
		},
		async close() {
			child.removeAllListeners('exit');
			const ended = new Promise((done) => child.on('exit', done));
			child.kill();
			await ended;
			rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
		}
	};
}
