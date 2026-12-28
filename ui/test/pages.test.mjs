// Work package 6.4: opens every page of a real gateway in a real browser, with hostile text from every
// place that others can write to. Run with: npm test
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { clean } from '../src/lib/text.js';
import { browser, sleep } from './browser.mjs';
import { firefox } from './firefox.mjs';
import { gateway, totp } from './gateway.mjs';

const HOSTILE = JSON.parse(readFileSync(join(import.meta.dirname, 'hostile.json')));
const PASSWORD = 'correct horse battery';
// Names write a space as \032, so this one works without.
const TAG = '<img/src=x/onerror=pwned(1)>';
const DECEPTIVE = /[\p{Cc}\u{ad}\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{206f}\u{feff}\u{e0000}-\u{e0fff}]/u;
const string = JSON.stringify;

let gate;
let chrome;
let admin;
let secret;

/** Helpers for a person at a page. */
function person(page) {
	const node = (selector, text) =>
		`[...document.querySelectorAll(${string(selector)})].find((node) => node.offsetParent !== null && !node.disabled && (${string(text ?? '')} === '' || node.textContent.trim().startsWith(${string(text ?? '')})))`;
	return {
		...page,
		async click(text, selector = 'button, a') {
			await page.until(`!!(${node(selector, text)})`, `${text} can be pressed`);
			await page.run(`${node(selector, text)}.click()`);
		},
		async fill(label, value, inside = '') {
			const find = `[...document.querySelectorAll(${string(`${inside} label`)})].find((node) => node.textContent.trim().startsWith(${string(label)}))?.querySelector('input, select, textarea')`;
			await page.until(`!!(${find})`, `${label} can be filled in`);
			await page.run(`{ const node = ${find}; node.value = ${string(value)}; for (const kind of ['input', 'change']) node.dispatchEvent(new Event(kind, { bubbles: true })); }`);
		},
		shows: (text) => page.until(`document.body.innerText.includes(${string(text)})`, `${string(text)} is shown`),
		/** A change is done. Closes the message, so that the next one is not mistaken for it. */
		async done(text = 'is active.') {
			await page.until(`document.querySelector('.notice')?.textContent.includes(${string(text)})`, `${text} is said`);
			await page.run(`document.querySelector('.notice button[aria-label=Close]').click()`);
			await page.until(`!document.querySelector('.notice')`);
		},
		async open(at, title) {
			await page.run(`location.hash = ${string(`#/${at}`)}`);
			await page.until(`document.querySelector('main h1')?.textContent === ${string(title)}`, `page ${title}`);
			await page.until(`![...document.querySelectorAll('[role=status]')].some((node) => node.textContent.includes('…'))`, `${title} is loaded`);
		},
		async picture(name) {
			if (!process.env.PICTURES) return;
			mkdirSync(process.env.PICTURES, { recursive: true });
			writeFileSync(join(process.env.PICTURES, `${name}.png`), await page.shot());
		}
	};
}

before(async () => {
	const more = `[[group]]
name = "children"
clients = ["192.0.2.7"]
[[group]]
name = "guests"
[[rule]]
match = '/${TAG}/'
action = "block"
[[rule]]
match = '||ads.example^'
action = "block"
[[rule]]
match = "||wide.example^"
action = "allow"
[[rule]]
match = "/\\u202Egnp.exe\\u200B/"
action = "block"
groups = ["children"]
[[record]]
name = "note.home.arpa"
type = "TXT"
data = '"<script>pwned(2)</script>"'
# ${TAG}
`;
	gate = await gateway({ aliases: { alias: [TAG, 'example'] }, more });
	chrome = await (/firefox/i.test(process.env.BROWSER ?? '') ? firefox(process.env.BROWSER) : browser());
	const names = HOSTILE.map(({ text }) => [[text, 'example'], 1]);
	const tunnel = Array.from({ length: 260 }, (_, at) => [[`${at}`.padStart(3, '0') + 'k7q2z9x4v8b1n6m3w5'.repeat(2), TAG, 'test'], 16]);
	await gate.ask([...tunnel, ...names, [['ads', 'example'], 1], [['alias', 'example'], 1], [[TAG], 16], ...Array(9).fill([[TAG, 'often'], 1])]);
	admin = person(await chrome.page());
});
after(async () => {
	await chrome?.close();
	await gate?.close();
});

test('text from outside is cleaned as on the command line', () => {
	for (const { text, shown } of HOSTILE) assert.equal(clean(text), shown);
});

test('no page of the source goes around the protection', () => {
	const sources = readdirSync(join(import.meta.dirname, '../src'), { recursive: true }).filter((name) => /\.(svelte|js)$/.test(name));
	assert.ok(sources.length > 15);
	for (const name of sources) {
		const text = readFileSync(join(import.meta.dirname, '../src', name), 'utf8');
		for (const way of [/\{@html/, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/, /\sstyle[=:]/, /\beval\(|new Function/, /javascript:/])
			assert.ok(!way.test(text), `${name} contains ${way}`);
	}
});

test('somebody with a code chooses a password and logs in', async () => {
	await admin.go(`${gate.url}/`);
	await admin.click('I have a code');
	await admin.fill('Code from the administrator', await gate.code('admin', 'administrator'));
	await admin.click('Choose a password');
	await admin.shows('Welcome, admin');
	secret = (await admin.run(`document.querySelector('.secret').textContent`)).replaceAll(' ', '');
	await admin.fill('New password', PASSWORD);
	await admin.fill('Again', PASSWORD);
	await admin.fill('Code that the app shows', totp(secret));
	await admin.click('Save and log in');
	await admin.until(`document.querySelector('main h1')?.textContent === 'Overview'`);
	assert.deepEqual(admin.problems, []);
});

test('every page shows hostile text and runs none of it', async () => {
	await admin.open('', 'Overview');
	await admin.shows('Most frequent names');
	await admin.click('Search the log');
	await admin.shows('probably sends data through DNS');
	assert.ok((await admin.text()).includes('<img/src=x'), 'the domain of the tunnel');
	await admin.shows('Free on the disk');
	await admin.click('Make a report');
	await admin.shows('pacod-gate debug report');
	const report = await admin.run(`document.querySelector('main pre').textContent`);
	assert.ok(report.includes('[configuration]') && !report.includes('pwned') && !report.includes('127.0.0'), report);
	await admin.picture('overview');

	await admin.open('log', 'Query log');
	const names = await admin.run(`fetch('/v1/queries?limit=200').then((answer) => answer.text()).then((text) => text.trim().split('\\n').map((line) => JSON.parse(line).name))`);
	assert.ok(names.filter((name) => name.includes('pwned')).length > 5, 'the names are hostile');
	await admin.until(`document.querySelectorAll('tbody tr').length === 200`);
	const shown = await admin.run(`[...document.querySelectorAll('td.name')].map((cell) => cell.textContent)`);
	assert.deepEqual(shown, names.map(clean).reverse());
	for (const name of shown) assert.ok(!DECEPTIVE.test(name), string(name));
	await admin.picture('log');

	await admin.open(`explain?${new URLSearchParams({ name: 'alias.example', type: 'A', client: '127.0.0.1' })}`, 'Explain');
	await admin.shows('Step by step');
	assert.ok((await admin.run(`document.querySelector('.steps').innerText`)).includes('<img/src=x'), 'the name behind the alias');
	await admin.picture('explain');
	// Text from the address, and in an error.
	await admin.open(`explain?${new URLSearchParams({ name: TAG, type: TAG, client: TAG })}`, 'Explain');
	await admin.until(`!!document.querySelector('.problem')`);
	await admin.open(TAG, 'Overview');

	for (const [at, title] of [['lists', 'Lists'], ['groups', 'Groups and devices'], ['rules', 'Rules'], ['local', 'Local names'], ['config', 'Configuration'], ['users', 'Users'], ['history', 'History']]) {
		await admin.open(at, title);
		if (at === 'rules') {
			await admin.shows(`/${TAG}/`);
			await admin.shows('/\u{fffd}gnp.exe\u{fffd}/');
		}
		if (at === 'local') await admin.shows('<script>pwned(2)</script>');
		if (at === 'history') await admin.shows('new user admin');
		await admin.picture(at);
	}
	// The most frequent names are counted a moment later.
	await admin.open('', 'Overview');
	await admin.until(`[...document.querySelectorAll('.share a')].some((node) => node.textContent === ${string(`${TAG}.often`)})`, 'a hostile name among the most frequent');
	await admin.picture('overview');
	await admin.open('history', 'History');
	await admin.shows('new user admin');
	await admin.run(`document.querySelectorAll('details').forEach((node) => (node.open = true))`);
	await admin.shows(TAG);
	await sleep(300);
	assert.deepEqual(admin.problems, []);
});

test('the test notices code that runs, and the policy stops it', async () => {
	const page = person(await chrome.page());
	await page.go(`${gate.url}/`);
	await page.shows('Log in');
	await page.run(`pwned('x')`);
	await page.run(`{
		const quiet = (work) => { try { work(); } catch {} };
		quiet(() => (document.createElement('div').innerHTML = '<b>x</b>'));
		const script = document.createElement('script');
		quiet(() => (script.textContent = 'pwned(3)'));
		const image = document.createElement('img');
		image.src = 'https://evil.test/x';
		document.body.append(script, image);
	}`);
	await sleep(500);
	const seen = page.problems.join('\n');
	for (const what of ['pwned: x', 'violation: require-trusted-types-for', 'violation: img-src']) assert.ok(seen.includes(what), seen);
	assert.ok(!seen.includes('pwned: 3'), seen);
	await page.close();
});

const explained = (name) => gate.command('explain', name, '--client', '127.0.0.1');

test('changes are saved, undone and never applied to something else', async () => {
	await admin.open('rules', 'Rules');
	await admin.click('Add rule');
	await admin.fill('Name or pattern', 'new.example', 'dialog');
	await admin.fill('Action', 'allow', 'dialog');
	await admin.click('Save');
	await admin.until(`!!document.querySelector('.notice')`);
	await admin.shows('new.example');
	assert.match(await explained('new.example'), /allowed by rule \d+ \(new\.example\)/);
	await admin.click('Undo');
	await admin.done('is active again');
	assert.ok(!(await admin.text()).includes('new.example'));

	// From the log, exactly this name.
	await admin.open('log?name=ads.example', 'Query log');
	await admin.shows('ads.example');
	await admin.click('Allow', 'td button');
	await admin.done();
	assert.match(await explained('ads.example'), /allowed by rule \d+ \(ads\.example\)/);
	// Then the opposite, which must not leave a rule that does nothing.
	await admin.open('log?name=ads.example', 'Query log');
	await gate.ask([[['ads', 'example'], 1]]);
	await admin.click('Search');
	await admin.click('Block', 'td button');
	await admin.done();
	assert.match(await explained('ads.example'), /blocked by rule \d+ \(ads\.example\)/);
	await admin.open('rules', 'Rules');
	const cells = await admin.run(`[...document.querySelectorAll('td')].map((cell) => cell.textContent.trim())`);
	assert.equal(cells.filter((text) => text === 'ads.example').length, 1);
	// Another rule still allows it, and the page says so.
	await admin.open('log?name=wide.example', 'Query log');
	await gate.ask([[['wide', 'example'], 1]]);
	await admin.click('Search');
	await admin.click('Block', 'td button');
	await admin.done('the name is still');

	// A list that a group uses, then without it.
	await admin.open('groups', 'Groups and devices');
	await admin.shows('Devices that have asked in the last 30 days.');
	await admin.shows('MAC address not known');
	await admin.until(`!!document.querySelector('select[aria-label^="Group of 127.0.0.1"]')`);
	await admin.run(`{ const node = document.querySelector('select[aria-label^="Group of 127.0.0.1"]'); node.value = 'guests'; node.dispatchEvent(new Event('change', { bubbles: true })); }`);
	await admin.done();
	assert.match(await explained('plain.example'), /group guests/);

	// A group that a rule needs stays.
	await admin.run(`[...document.querySelectorAll('tr')].find((row) => row.textContent.includes('children')).querySelectorAll('button')[1].click()`);
	await admin.shows('is only for this group');
	await admin.click('Cancel');

	// Somebody else is faster.
	await admin.open('rules', 'Rules');
	await admin.run(`document.querySelector('td.actions button').click()`);
	await admin.fill('Action', 'allow', 'dialog');
	await gate.command('rollback');
	await admin.click('Save');
	await admin.done('Nothing was saved');
	assert.equal(await admin.run(`document.querySelectorAll('dialog').length`), 0);
	assert.deepEqual(admin.problems, []);
});

test('the page for addresses shows the DHCP server and fixes addresses', async () => {
	const range = { interface: 'eth0', problem: null, leased: 0, size: 0, limited: false, waits: true, others: ['192.0.2.1'], ipv6: null };
	const until = Math.floor(Date.now() / 1000) + 3600;
	const lease = { interface: 'eth0', address: '192.0.2.100', mac: '02:00:00:00:00:01', name: 'tv', fixed: false, until };
	const hostile = { ...lease, address: '192.0.2.101', mac: '02:00:00:00:00:02', name: `${TAG}\u202e` };
	const state = { version: 1, uptime: 5, unprotected: [], problem: null, ranges: [range] };
	const leases = { total: 2, leases: [lease, hostile] };

	await admin.open('addresses', 'Addresses');
	await admin.shows('The DHCP server is off');
	await admin.click('Add range');
	await admin.fill('Interface', 'eth0', 'dialog');
	await admin.fill('First and last address', '192.0.2.100\n192.0.2.20', 'dialog');
	await admin.click('Save');
	await admin.shows('the range ends before it begins');
	await admin.fill('First and last address', '192.0.2.100\n192.0.2.200', 'dialog');
	await admin.click('Save');
	await admin.done();
	await admin.shows('The DHCP process is not running');

	await gate.acts('dhcp', { state, leases });
	await admin.shows('No device gets an address, because another DHCP server answers: 192.0.2.1.');
	await admin.shows(`${TAG}\u{fffd}`);
	Object.assign(range, { waits: false, leased: 2, size: 101 });
	await admin.shows('2 of 101 addresses are in use.');
	await admin.shows('Another DHCP server answers too: 192.0.2.1.');
	await admin.picture('addresses');

	await admin.run(`[...document.querySelectorAll('tr')].find((row) => row.textContent.includes('192.0.2.100') && row.querySelector('.actions button').textContent.startsWith('Always')).querySelector('.actions button').click()`);
	await admin.done();
	const fixed = async () => (await admin.run(`fetch('/v1/settings').then((answer) => answer.json())`)).settings.dhcp[0].fixed;
	assert.deepEqual(await fixed(), [{ address: '192.0.2.100', mac: '02:00:00:00:00:01', name: 'tv' }]);
	lease.fixed = true;
	await admin.click('Not fixed any more');
	await admin.done();
	assert.deepEqual(await fixed(), []);

	// The leases of Pi-hole.
	const take = async (text) => {
		await admin.run(`{ const files = new DataTransfer(); files.items.add(new File([${string(text)}], 'dhcp.leases')); const node = document.querySelector('input[type=file]'); node.files = files.files; node.dispatchEvent(new Event('change', { bubbles: true })); }`);
		await admin.click('Take over');
	};
	await take(`${until} 02:00:00:00:00:09 192.0.2.109 radio *\n`);
	await admin.done('1 current leases are taken over');
	await take(`${until} 02:00:00:00:00:09 192.0.2.109 radio *\nnonsense\n`);
	await admin.done('Not taken over: line 2');

	// A group that a fixed address needs can still go.
	const { base } = await admin.run(`fetch('/v1/settings').then((answer) => answer.json())`);
	const changes = [{ do: 'add', table: 'group', entry: { name: 'cameras' } },
		{ do: 'change', table: 'dhcp', at: 0, set: { fixed: [{ mac: '02:00:00:00:00:03', address: '192.0.2.9', group: 'cameras' }] } }];
	const status = await admin.run(`fetch('/v1/config/edit?base=${base}', { method: 'POST', body: ${string(string(changes))} }).then((answer) => answer.json())
		.then(({ text }) => fetch('/v1/config', { method: 'PUT', body: text })).then((answer) => answer.status)`);
	assert.equal(status, 200);
	await admin.run('location.reload()');
	await admin.open('groups', 'Groups and devices');
	await admin.shows('cameras');
	await admin.run(`[...document.querySelectorAll('tr')].find((row) => row.textContent.includes('cameras')).querySelectorAll('button')[1].click()`);
	await admin.shows('fixed address 192.0.2.9');
	await admin.click('Remove', 'dialog button');
	await admin.done();
	assert.deepEqual(await fixed(), [{ mac: '02:00:00:00:00:03', address: '192.0.2.9' }]);

	// Without any range again.
	await admin.open('addresses', 'Addresses');
	await admin.click('Remove', 'td button');
	await admin.click('Remove', 'dialog button');
	await admin.done();
	await admin.shows('The DHCP server is off');
	assert.deepEqual(admin.problems, []);
});

test('the page for web addresses has rules, the certificate, suggestions and the log', async () => {
	await admin.open('urls', 'Web addresses');
	await admin.fill('Addresses of the gateway', '192.0.2.3:443');
	await admin.click('Save', '.card button');
	await admin.done();
	await admin.click('Add web address');
	await admin.fill('Host', 'www.shop.example', 'dialog');
	await admin.fill('Path', 'folder', 'dialog');
	await admin.click('Save', 'dialog button');
	await admin.shows('url_rule 1');
	await admin.fill('Path', '/folder/**', 'dialog');
	await admin.fill('Action', 'reroute', 'dialog');
	await admin.fill('Leads to', 'https://mirror.example', 'dialog');
	await admin.click('Save', 'dialog button');
	await admin.done();
	await admin.shows('The URL gateway is not running');

	const refused = [{ host: 'www.shop.example', connections: 3, devices: 2 }, { host: 'rare.example', connections: 2, devices: 1 }];
	const state = { version: 1, uptime: 5, unprotected: [], problem: null, until: 1900000000, hosts: 1, uncovered: [`${TAG}\u202e`],
		requests: { blocked: 4, passed: 0 }, unasked: 0, refused, root: ['-----BEGIN CERTIFICATE-----', 'AB:CD'], log: null };
	const place = await gate.acts('gateway', { state });
	mkdirSync(join(place, 'log'));
	const hits = [{ path: '/a', client: '192.0.2.7' }, { path: `/${TAG}\u202e` }].map((hit) => ({ time: 1800000000, method: 'GET', host: 'www.shop.example', action: 'block', rule: 'www.shop.example/a', ...hit }));
	writeFileSync(join(place, 'log', '2027-01-15.jsonl'), hits.map((hit) => `${string(hit)}\n`).join(''));

	await admin.shows('It serves 1 hosts. Requests: 4 blocked.');
	await admin.shows(`The certificate is not for ${TAG}\u{fffd}.`);
	await admin.shows('AB:CD');
	await admin.shows('3 connections of 2 devices');
	assert.ok(!(await admin.text()).includes('rare.example'), 'a few refusals can be chance');
	await admin.click('Show');
	await admin.shows(`GET www.shop.example/${TAG}\u{fffd}`);
	await admin.shows('hidden');
	await admin.picture('urls');
	await admin.click('Do not inspect');
	await admin.done();
	const settings = async () => (await admin.run(`fetch('/v1/settings').then((answer) => answer.json())`)).settings;
	const { gateway: section, url_rule: rules } = await settings();
	assert.deepEqual(section, { listen: ['192.0.2.3:443'], no_inspection: ['www.shop.example'] });
	assert.deepEqual(rules, [{ host: 'www.shop.example', path: '/folder/**', action: 'reroute', to: 'https://mirror.example' }]);
	await admin.until(`!document.body.innerText.includes('Devices refuse')`);

	// The gateway can look only at groups for which somebody has said so.
	await admin.open('groups', 'Groups and devices');
	await admin.run(`[...document.querySelectorAll('tr')].find((row) => row.textContent.includes('guests')).querySelector('.actions button').click()`);
	await admin.run(`[...document.querySelectorAll('dialog label')].find((label) => label.textContent.includes('URL inspection')).querySelector('input').click()`);
	await admin.click('Save', 'dialog button');
	await admin.done();
	assert.equal((await settings()).group.find(({ name }) => name === 'guests').url_inspection, true);

	await admin.open('urls', 'Web addresses');
	await admin.click('Remove', 'td button');
	await admin.click('Remove', 'dialog button');
	await admin.done();
	await admin.shows('No rules for web addresses yet');
	assert.deepEqual(admin.problems, []);
});

test('whoever reads that a change is active can make the next one at once', async () => {
	// The new state comes late. The next change must not start from the old one.
	await admin.run(`{
		window.fetchNow = window.fetch;
		window.fetch = async (path, options) => {
			const answer = await window.fetchNow(path, options);
			if (path === '/v1/settings') await new Promise((done) => setTimeout(done, 500));
			return answer;
		};
	}`);
	// On another page each time, because a button waits for its own change.
	for (const hosts of ['one.example', '']) {
		await admin.open('urls', 'Web addresses');
		await admin.fill('Hosts that are never inspected', hosts);
		await admin.click('Save', '.card button');
		await admin.done();
		await admin.open('groups', 'Groups and devices');
		await admin.run(`[...document.querySelectorAll('tr')].find((row) => row.textContent.includes('guests')).querySelector('.actions button').click()`);
		await admin.run(`[...document.querySelectorAll('dialog label')].find((label) => label.textContent.includes('URL inspection')).querySelector('input').click()`);
		await admin.click('Save', 'dialog button');
		await admin.done();
	}
	await admin.run('window.fetch = window.fetchNow');
	assert.deepEqual(admin.problems, []);
});

test('an instance that follows another one shows the policy and changes nothing of it', async () => {
	const settings = async () => await admin.run(`fetch('/v1/settings').then((answer) => answer.json())`);
	const { text: before } = await settings();
	const apply = (text) => admin.run(`fetch('/v1/config', { method: 'PUT', body: ${string(text)} }).then((answer) => answer.status)`);
	assert.equal(await apply(`${before}\n[follow]\nurl = "https://leader.test:1"\nleader = "${'0a'.repeat(32)}"\ntoken_file = "/etc/hosts"\nprivate = true\n`), 200);
	await admin.run('location.reload()');
	await admin.open('rules', 'Rules');
	await admin.shows('This comes from the leader, https://leader.test:1.');
	assert.ok(!/Add rule|Edit|Remove/.test(await admin.text()));
	await admin.open('log', 'Query log');
	await admin.shows('ads.example');
	assert.ok(!(await admin.run(`[...document.querySelectorAll('td button')].length`)), 'nobody allows or blocks names here');
	await admin.open('', 'Overview');
	await admin.shows('Follows https://leader.test:1');
	await admin.shows('No contact yet.');
	await admin.picture('follower');
	assert.equal(await apply(before), 200);
	await admin.run('location.reload()');
	await admin.open('rules', 'Rules');
	await admin.shows('Add rule');
	assert.deepEqual(admin.problems, []);
});

test('the text of the configuration is checked and applied', async () => {
	await admin.open('config', 'Configuration');
	const area = `document.querySelector('.editor')`;
	const write = (more) => admin.run(`{ ${area}.value += ${string(more)}; ${area}.dispatchEvent(new Event('input', { bubbles: true })); }`);
	await write('\n[[rule]]\nmatch = "||"\naction = "block"\n');
	await admin.click('Check');
	await admin.until(`!!document.querySelector('main .problem')`);
	await admin.click('Load again');
	await admin.until(`!${area}.value.includes('"||"')`);
	await write('\n[[rule]]\nmatch = "text.example"\naction = "block"\n');
	await admin.click('Apply');
	await admin.done();
	assert.ok((await gate.command('explain', 'text.example', '--client', '127.0.0.1')).includes('blocked'));
	assert.deepEqual(admin.problems, []);
});

test('a live view shows new queries and stops when nobody looks', async () => {
	await admin.open('log?name=live.example', 'Query log');
	await admin.run(`[...document.querySelectorAll('label.check input')][0].click()`);
	await admin.shows('No query matches');
	await gate.ask([[['live', 'example'], 1]]);
	await admin.until(`document.querySelectorAll('tbody tr').length === 1`);
	// Another tab is in front of this one, then this one again.
	const visible = (hidden) => admin.run(`{ Object.defineProperty(document, 'hidden', { value: ${hidden}, configurable: true }); document.dispatchEvent(new Event('visibilitychange')); }`);
	await admin.run(`{ const real = window.fetch; window.aborted = 0; window.fetch = (path, options) => { options.signal?.addEventListener('abort', () => aborted++); return real(path, options); }; }`);
	await visible(false);
	await admin.until(`document.querySelectorAll('tbody tr').length === 1`);
	await visible(true);
	assert.equal(await admin.run('aborted'), 1);
	await gate.ask([[['live', 'example'], 1]]);
	await sleep(1500);
	assert.equal(await admin.run(`document.querySelectorAll('tbody tr').length`), 1);
	await visible(false);
	await admin.until(`document.querySelectorAll('tbody tr').length === 2`);
	await admin.open('', 'Overview');
	assert.deepEqual(admin.problems, []);
});

test('when a new login is needed, the page asks for it and goes on', async () => {
	await admin.open('users', 'Users');
	// Nobody waits five minutes: the first answer is that of the gateway after this time.
	const body = Buffer.from('{"error":"this needs a new login","login":true}').toString('base64');
	await admin.run(`{
		const real = window.fetch;
		window.fetch = (path, options) => {
			if (!path.startsWith('/v1/users/code')) return real(path, options);
			window.fetch = real;
			return Promise.resolve(new Response(atob(${string(body)}), { status: 403 }));
		};
	}`);
	await admin.fill('New user', 'viewer');
	await admin.click('Create a code');
	await admin.shows('Log in again');
	await admin.fill('Password', 'wrong', 'dialog');
	await admin.fill('Code of the app', '000000', 'dialog');
	await admin.click('Log in', 'dialog button');
	await admin.until(`!!document.querySelector('dialog .problem')`);
	await admin.fill('Password', PASSWORD, 'dialog');
	await admin.fill('Code of the app', totp(secret, 1), 'dialog');
	await admin.click('Log in', 'dialog button');
	await admin.shows('Code for viewer');
	await admin.picture('code');
	const code = await admin.run(`document.querySelector('dialog .secret').textContent`);
	assert.ok(code.length > 10);
	await admin.click('Close', 'dialog button');
	assert.deepEqual(admin.problems, []);
});

test('an app password is shown once and can be ended', async () => {
	await admin.open('overview', 'Overview');
	// The first answer comes last, after the list with the new one.
	await admin.run(`{
		const real = window.fetch;
		window.fetch = async (path, options) => {
			const answer = await real(path, options);
			if (path === '/v1/apps' && !window.late) {
				window.late = 'waiting';
				await new Promise((done) => (window.release = done));
				setTimeout(() => (window.late = 'over'), 200);
			}
			return answer;
		};
	}`);
	await admin.open('users', 'Users');
	await admin.until(`window.late === 'waiting'`);
	await admin.fill('Program', 'home-assistant');
	await admin.click('Create an app password');
	await admin.shows('App password home-assistant');
	await admin.until(`[...document.querySelectorAll('td')].some((node) => node.textContent === 'home-assistant')`);
	await admin.run('window.release()');
	await admin.until(`window.late === 'over'`);
	const password = await admin.run(`document.querySelector('dialog .secret').textContent`);
	assert.match(password, /^pgapp_[0-9a-f]{64}$/);
	await admin.picture('app');
	await admin.click('Close', 'dialog button');
	await admin.until(`!document.querySelector('dialog') && !document.body.textContent.includes(${string(password)})`);
	const status = () => admin.run(`fetch('/v1/status', { credentials: 'omit', headers: { authorization: 'Bearer ' + ${string(password)} } }).then((answer) => answer.status)`);
	assert.equal(await status(), 200);
	await admin.click('End', 'tr button');
	await admin.click('End it', 'dialog button');
	await admin.until(`document.body.textContent.includes('There is none.')`);
	assert.equal(await status(), 401);
	await admin.open('history', 'History');
	await admin.shows('app password home-assistant was removed');
	// The browser itself notes the refused request.
	admin.problems.splice(0, admin.problems.length, ...admin.problems.filter((problem) => !problem.includes('401')));
	assert.deepEqual(admin.problems, []);
});

test('single sign-on works with the cookies of a real browser, also for a viewer on a phone', async () => {
	const page = person(await chrome.page({ width: 390, height: 844, dark: true }));
	await page.go(`${gate.url}/#/setup`);
	await page.fill('Code from the administrator', await gate.code('viewer', 'viewer'));
	await page.click('Use single sign-on');
	await page.click('Go on');
	// The page of the callback leads to the start page, which gets the strict cookie of the session.
	await page.until(`document.querySelector('main h1')?.textContent === 'Overview'`);
	await page.shows('Most frequent names');
	await page.picture('phone');
	const links = await page.run(`[...document.querySelectorAll('nav li')].map((node) => node.textContent.trim())`);
	assert.deepEqual(links, ['Overview', 'Query log', 'Explain', 'Lists', 'Web addresses', 'Addresses']);
	await page.open('addresses', 'Addresses');
	await page.shows('2 of 101 addresses are in use.');
	assert.ok(!/Add range|Always this address|Take over/.test(await page.text()), 'only an administrator changes addresses');
	assert.equal(await page.run(`document.documentElement.scrollWidth <= innerWidth`), true, 'nothing is wider than the phone');
	await page.open('urls', 'Web addresses');
	await page.shows('What the rules have decided');
	assert.ok(!/Add web address|Do not inspect|Save/.test(await page.text()), 'only an administrator changes rules');
	assert.equal(await page.run(`document.documentElement.scrollWidth <= innerWidth`), true, 'nothing is wider than the phone');
	assert.equal(await page.run(`[...document.querySelectorAll('button')].some((node) => node.textContent === 'Pause')`), false);
	await page.open('lists', 'Lists');
	await page.open('config', 'Overview');
	await page.open('log', 'Query log');
	await page.picture('phone-log');
	assert.equal(await page.run(`document.documentElement.scrollWidth <= innerWidth`), true, 'nothing is wider than the phone');
	await page.click('Log out');
	await page.click('Single sign-on');
	await page.click('Go on');
	await page.until(`document.querySelector('main h1')?.textContent === 'Overview'`);
	assert.deepEqual(page.problems, []);
	await page.close();
});

test('nothing hostile reaches the terminal or the syslog server', async () => {
	const lines = [
		await gate.command('log', '--limit', '400'), await gate.command('findings'), await gate.command('audit'), await gate.command('status'),
		await gate.command('explain', 'alias.example', '--client', '127.0.0.1')
	];
	assert.ok(lines[0].includes('<img/src=x') && lines[1].includes('<img/src=x') && lines[2].includes(TAG));
	// A new receiver gets the queries from the moment when it has opened the log.
	const end = Date.now() + 30000;
	while (!gate.received().includes('<img/src=x') && Date.now() < end) {
		await gate.ask([...HOSTILE.map(({ text }) => [[text, 'late'], 1]), [[TAG, 'late'], 1]]);
		await sleep(1000);
	}
	const received = gate.received();
	assert.ok(received.includes('<img/src=x'), received.slice(-1000));
	// In syslog, not even a line break: it could look like the beginning of another message.
	for (const text of [...lines.map((text) => text.replaceAll('\n', '')), received]) {
		const found = DECEPTIVE.exec(text);
		assert.equal(found, null, found && string(text.slice(Math.max(0, found.index - 60), found.index + 20)));
	}
});

test('after the end of a session, the next person sees nothing of the one before', async () => {
	await admin.open('log', 'Query log');
	await admin.run(`[...document.querySelectorAll('label.check input')][0].click()`);
	await gate.command('user', 'remove', 'admin');
	await admin.shows('I have a code');
	await admin.click('I have a code');
	await admin.fill('Code from the administrator', await gate.code('operator', 'operator'));
	await admin.click('Choose a password');
	await admin.shows('Welcome, operator');
	const key = (await admin.run(`document.querySelector('.secret').textContent`)).replaceAll(' ', '');
	await admin.fill('New password', PASSWORD);
	await admin.fill('Again', PASSWORD);
	await admin.fill('Code that the app shows', totp(key));
	await admin.click('Save and log in');
	await admin.until(`document.querySelector('main h1')?.textContent === 'Overview'`);
	await admin.shows('Pause blocking');
	assert.ok(!(await admin.run('document.body.innerHTML')).includes('children'), 'a group');
	await admin.open('lists', 'Lists');
	await admin.shows('Update now');
	assert.ok(!(await admin.text()).includes('Add list') && !(await admin.text()).includes('When'));
	assert.deepEqual(admin.problems, []);
	await admin.click('Log out');
	await admin.shows('I have a code');
});

test('a backup from the page brings users and configuration back', async () => {
	const page = person(await chrome.page());
	await page.go(`${gate.url}/#/setup`);
	await page.fill('Code from the administrator', await gate.code('keeper', 'administrator'));
	await page.click('Choose a password');
	await page.shows('Welcome, keeper');
	const key = (await page.run(`document.querySelector('.secret').textContent`)).replaceAll(' ', '');
	await page.fill('New password', PASSWORD);
	await page.fill('Again', PASSWORD);
	await page.fill('Code that the app shows', totp(key));
	await page.click('Save and log in');
	await page.until(`document.querySelector('main h1')?.textContent === 'Overview'`);
	await page.open('config', 'Configuration');
	// The browser would save the file; the test takes it before that.
	await page.run(`{ const make = URL.createObjectURL; URL.createObjectURL = (content) => ((window.made = content), make(content)); HTMLAnchorElement.prototype.click = () => {}; }`);
	await page.fill('New passphrase', 'a passphrase for this');
	await page.fill('Again', 'a passphrase for that');
	await page.click('Make a backup');
	await page.done('two different passphrases');
	await page.fill('Again', 'a passphrase for this');
	await page.click('Make a backup');
	await page.done('The backup is made.');
	await page.picture('backup');
	const content = await page.run(`window.made.arrayBuffer().then((content) => [...new Uint8Array(content)])`);
	assert.ok(content.length > 500 && !Buffer.from(content).includes('keeper'));
	await page.run(`{ const files = new DataTransfer(); files.items.add(new File([window.made], 'x.backup')); const node = document.querySelector('input[type=file]'); node.files = files.files; node.dispatchEvent(new Event('change', { bubbles: true })); }`);
	await page.fill('Passphrase of the backup', 'a passphrase for this');
	await page.run(`document.querySelector('.check input[required]').click()`);
	await page.click('Restore', 'button');
	await page.until(`document.querySelector('.notice')?.textContent.includes('users from the backup. Log in again.')`);
	await page.shows('Log in');
	assert.match(await gate.command('user', 'list'), /keeper/);
	assert.deepEqual(page.problems.filter((problem) => !problem.includes('401')), []);
	await page.close();
});
