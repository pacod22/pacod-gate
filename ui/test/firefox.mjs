// Drives Firefox over WebDriver BiDi, with the same functions as browser.mjs. Needs nothing but Node.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { sleep } from './browser.mjs';

/** What the protocol makes of a value, and back. */
function value(remote) {
	if (remote.type === 'array') return remote.value.map(value);
	if (remote.type === 'object') return Object.fromEntries(remote.value.map(([key, one]) => [key, value(one)]));
	return remote.type === 'null' ? null : remote.value;
}

export async function firefox(program) {
	const profile = mkdtempSync(join(tmpdir(), 'pacod-gate-browser-'));
	writeFileSync(join(profile, 'user.js'), `user_pref("network.dns.localDomains", "gate.test,provider.test,evil.test");
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("app.update.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
`);
	const child = spawn(program, ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port=0', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
	const address = await new Promise((done, failed) => {
		let text = '';
		child.stderr.on('data', (part) => {
			text += part;
			const found = /WebDriver BiDi listening on (ws:\S+)/.exec(text);
			if (found) done(found[1]);
		});
		child.on('exit', () => failed(new Error(`the browser stopped: ${text}`)));
	});
	const socket = new WebSocket(`${address}/session`);
	await new Promise((done, failed) => ((socket.onopen = done), (socket.onerror = failed)));
	const waiting = new Map();
	const listeners = [];
	let last = 0;
	socket.onmessage = ({ data }) => {
		const message = JSON.parse(data);
		if (message.type === 'event') for (const listener of listeners) listener(message);
		else {
			const { done, failed } = waiting.get(message.id);
			waiting.delete(message.id);
			if (message.type === 'error') failed(new Error(`${message.error}: ${message.message}`));
			else done(message.result);
		}
	};
	const send = (method, params = {}) =>
		new Promise((done, failed) => {
			waiting.set(++last, { done, failed });
			socket.send(JSON.stringify({ id: last, method, params }));
		});
	await send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true, unhandledPromptBehavior: { default: 'accept' } } } });
	await send('session.subscribe', { events: ['log.entryAdded', 'script.message', 'browsingContext.userPromptOpened'] });
	return {
		async page({ width = 1280, height = 900 } = {}) {
			const { userContext } = await send('browser.createUserContext', { acceptInsecureCerts: true });
			const { context } = await send('browsingContext.create', { type: 'tab', userContext });
			await send('browsingContext.setViewport', { context, viewport: { width, height } });
			const problems = [];
			listeners.push(({ method, params }) => {
				if ((params.source?.context ?? params.context) !== context) return;
				if (method === 'log.entryAdded' && ['error', 'warn'].includes(params.level)) problems.push(`error: ${params.text}`);
				if (method === 'script.message') problems.push(value(params.data));
				if (method === 'browsingContext.userPromptOpened') problems.push(`dialog: ${params.message}`);
			});
			const say = { type: 'channel', value: { channel: 'problems' } };
			await send('script.addPreloadScript', {
				contexts: [context], arguments: [say],
				functionDeclaration: `(say) => {
					window.pwned = (what) => say('pwned: ' + what);
					document.addEventListener('securitypolicyviolation', (e) => say('violation: ' + e.violatedDirective + ' ' + e.blockedURI + ' ' + e.sample));
				}`
			});
			const run = async (expression) => {
				const answer = await send('script.evaluate', { expression, target: { context }, awaitPromise: true, serializationOptions: { maxObjectDepth: 5 } });
				if (answer.type === 'exception') throw new Error(answer.exceptionDetails.text);
				return value(answer.result);
			};
			const until = async (expression, what = expression) => {
				const end = Date.now() + 15000;
				while (Date.now() < end) {
					const found = await run(expression).catch(() => false);
					if (found) return found;
					await sleep(50);
				}
				throw new Error(`${what} does not happen; ${problems.join('; ')}\n${await run('document.body.innerText').catch(() => '')}`);
			};
			return {
				problems, run, until,
				go: (url) => send('browsingContext.navigate', { context, url, wait: 'interactive' }),
				text: () => run('document.body.innerText'),
				shot: async () => Buffer.from((await send('browsingContext.captureScreenshot', { context })).data, 'base64'),
				close: () => send('browser.removeUserContext', { userContext })
			};
		},
		async close() {
			child.removeAllListeners('exit');
			const ended = new Promise((done) => child.on('exit', done));
			await send('browser.close').catch(() => {});
			setTimeout(() => child.kill(), 3000).unref();
			await ended;
			rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
		}
	};
}
