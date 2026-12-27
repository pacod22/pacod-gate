// A real gateway with a DNS server behind it and a provider for single sign-on, for tests of the page.
import { execFile, execFileSync, spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createTlsServer } from 'node:https';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

const PROGRAM = resolve(import.meta.dirname, '../..', process.env.PROGRAM ?? 'target/debug/pacod-gate');

export const wire = (labels) => Buffer.concat([...labels.map((label) => Buffer.concat([Buffer.from([Buffer.byteLength(label)]), Buffer.from(label)])), Buffer.from([0])]);

/** The code of the app, some steps of 30 seconds from now. */
export function totp(secret, steps = 0) {
	const bits = [...secret].map((letter) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(letter).toString(2).padStart(5, '0')).join('');
	const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
	const count = Buffer.alloc(8);
	count.writeBigInt64BE(BigInt(Math.floor(Date.now() / 30000) + steps));
	const sign = createHmac('sha1', key).update(count).digest();
	return String((sign.readUInt32BE(sign[19] & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
}

/** Knows an address for every name. `aliases` maps the first label to the labels of another name. */
async function dns(aliases) {
	const socket = createSocket('udp4');
	socket.on('message', (query, client) => {
		let end = 12;
		while (query[end]) end += query[end] + 1;
		const question = query.subarray(12, end + 5);
		// The gateway mixes capital letters into its questions.
		const first = query.subarray(13, 13 + query[12]).toString().toLowerCase();
		const type = query.readUInt16BE(end + 1);
		const records = [];
		const add = (kind, data, owner = Buffer.from([0xc0, 12])) => {
			const head = Buffer.alloc(10);
			head.writeUInt16BE(kind, 0);
			head.writeUInt16BE(1, 2);
			head.writeUInt32BE(60, 4);
			head.writeUInt16BE(data.length, 8);
			records.push(Buffer.concat([owner, head, data]));
		};
		if (aliases[first]) {
			const target = wire(aliases[first]);
			add(5, target);
			if (type === 1) add(1, Buffer.from([127, 0, 0, 1]), target);
		} else if (type === 1) add(1, Buffer.from([127, 0, 0, 1]));
		else if (type === 16) add(16, Buffer.concat([Buffer.from([first.length]), Buffer.from(first)]));
		const head = Buffer.from([query[0], query[1], 0x81, 0x80, 0, 1, 0, records.length, 0, 0, 0, 0]);
		socket.send(Buffer.concat([head, question, ...records]), client.port, client.address);
	});
	await new Promise((done) => socket.bind(0, '127.0.0.1', done));
	return { port: socket.address().port, stop: () => socket.close() };
}

/** A syslog server for TCP. */
async function syslog() {
	const parts = [];
	const server = createServer((stream) => stream.on('data', (part) => parts.push(part)).on('error', () => {}));
	await new Promise((done) => server.listen(0, '127.0.0.1', done));
	return { port: server.address().port, received: () => Buffer.concat(parts).toString(), stop: () => server.close() };
}

/** A provider that knows everybody as the same account. */
async function provider(place) {
	const at = (name) => join(place, name);
	const openssl = (...words) => execFileSync('openssl', words, { stdio: 'ignore' });
	const curve = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];
	openssl('req', '-x509', ...curve, '-days', '2', '-subj', '/CN=authority', '-keyout', at('ca.key'), '-out', at('ca.pem'));
	openssl('req', ...curve, '-subj', '/CN=provider.test', '-keyout', at('provider.key'), '-out', at('provider.csr'));
	writeFileSync(at('names'), 'subjectAltName=DNS:provider.test\nbasicConstraints=CA:FALSE\n');
	openssl('x509', '-req', '-in', at('provider.csr'), '-CA', at('ca.pem'), '-CAkey', at('ca.key'), '-CAcreateserial', '-days', '2', '-extfile', at('names'), '-out', at('provider.pem'));
	let issuer;
	let nonce;
	const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
	const server = createTlsServer({ key: readFileSync(at('provider.key')), cert: readFileSync(at('provider.pem')) }, (request, response) => {
		const url = new URL(request.url, issuer);
		const json = (value) => response.setHeader('content-type', 'application/json').end(JSON.stringify(value));
		if (url.pathname === '/.well-known/openid-configuration') {
			json({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token` });
		} else if (url.pathname === '/authorize') {
			nonce = url.searchParams.get('nonce');
			const back = `${url.searchParams.get('redirect_uri')}?code=c&state=${url.searchParams.get('state')}`;
			// As after a password: a person presses a button on the page of the provider.
			response.setHeader('content-type', 'text/html').end(`<a href="${back.replaceAll('&', '&amp;')}">Go on</a>`);
		} else if (url.pathname === '/token') {
			const now = Math.floor(Date.now() / 1000);
			const claims = { iss: issuer, sub: 'account', aud: 'gate', iat: now, exp: now + 60, auth_time: now, nonce };
			json({ id_token: `${encode({ alg: 'RS256' })}.${encode(claims)}.c2ln` });
		} else response.writeHead(404).end();
	});
	await new Promise((done) => server.listen(0, '127.0.0.1', done));
	issuer = `https://provider.test:${server.address().port}`;
	return { issuer, ca: readFileSync(at('ca.pem'), 'utf8'), stop: () => (server.close(), server.closeAllConnections()) };
}

function start(role, state, wanted) {
	const child = spawn(PROGRAM, [...role, '--state', state], { stdio: ['ignore', 'pipe', 'pipe'] });
	let text = '';
	const found = new Promise((done, failed) => {
		const read = (part) => {
			text += part;
			const line = wanted.exec(text);
			if (line) done(line[1]);
		};
		child.stdout.on('data', read);
		child.stderr.on('data', read);
		child.on('exit', () => failed(new Error(`${role[0]} stopped: ${text}`)));
	});
	const stop = () => new Promise((done) => {
		child.on('exit', done);
		child.kill();
	});
	return { found, stop, said: () => text };
}

/** Starts everything. `more` is added to the configuration. */
export async function gateway({ aliases = {}, more = '' } = {}) {
	const place = mkdtempSync(join(tmpdir(), 'pacod-gate-page-'));
	const state = join(place, 'state');
	const running = [];
	const close = async () => {
		for (const part of running.reverse()) await part.stop();
		rmSync(place, { recursive: true, force: true });
	};
	try {
		const [names, logs, account] = await Promise.all([dns(aliases), syslog(), provider(place)]);
		running.push(names, logs, account);
		// Never holds this process back: the servers around the gateway run in it.
		const command = async (...words) => (await promisify(execFile)(PROGRAM, [...words, '--state', state], { maxBuffer: 1 << 26 })).stdout;
		const config = `protection.rebinding = false
[server]
listen = ["127.0.0.1:0"]
dnssec = false
rate = 0
api = ["127.0.0.1:0"]
api_names = ["gate.test"]
[updates]
lists = "off"
[[upstream]]
url = "udp://127.0.0.1:${names.port}"
[[receiver]]
name = "logs"
url = "tcp://127.0.0.1:${logs.port}"
private = true
queries = true
audit = true
[oidc]
issuer = "${account.issuer}"
client_id = "gate"
second_factor = "trust-provider"
private = true
ca = """
${account.ca}"""
${more}`;
		writeFileSync(join(place, 'config.toml'), config);
		await command('apply', join(place, 'config.toml'));
		const server = start(['dns'], state, /listening on \S*?:(\d+)\s/);
		running.push(server);
		const control = start(['control', '--allow-missing-protection'], state, /API on https:\S*:(\d+)\s/);
		running.push(control);
		const [port, api] = await Promise.all([server.found, control.found]);
		return {
			close, command, config, received: logs.received,
			/** What `control` has written. */
			said: control.said,
			url: `https://gate.test:${api}`,
			/** Answers as another process, which needs Linux, rights or devices that a test does not have. */
			async acts(role, answers) {
				const server = createServer((stream) => {
					stream.on('error', () => {}).once('data', (line) => stream.end(JSON.stringify({ Ok: answers[JSON.parse(line).command] })));
				});
				mkdirSync(join(state, role), { recursive: true });
				await new Promise((done) => server.listen(join(state, role, 'socket'), done));
				running.push({ stop: () => server.close() });
				return join(state, role);
			},
			code: async (name, role) => /^code for [^:]+: (\S+)/.exec(await command('user', 'code', name, '--role', role))[1],
			/** Sends queries and waits for all answers. */
			async ask(queries) {
				const socket = createSocket('udp4');
				await new Promise((done) => socket.connect(port, '127.0.0.1', done));
				for (const [labels, type] of queries) {
					const answered = new Promise((done, failed) => {
						const late = setTimeout(() => failed(new Error(`no answer for ${labels}`)), 5000);
						socket.once('message', () => (clearTimeout(late), done()));
					});
					socket.send(Buffer.concat([Buffer.from([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), wire(labels), Buffer.from([0, type, 0, 1])]));
					await answered;
				}
				socket.close();
			}
		};
	} catch (error) {
		await close();
		throw error;
	}
}
