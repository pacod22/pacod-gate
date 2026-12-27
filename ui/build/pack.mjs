// Compresses the built files, which the program contains only in this form, and checks their size.
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const LIMIT = 150_000;
const expected = ['app.css', 'app.js', 'icon.svg', 'index.html'];
const files = readdirSync('dist').sort();
if (files.join() !== expected.join()) throw new Error(`dist contains ${files}, expected ${expected}`);
let sum = 0;
for (const file of files) {
	const packed = gzipSync(readFileSync(`dist/${file}`), { level: 9 });
	// The system that has compressed it, which is in the header.
	packed[9] = 255;
	writeFileSync(`dist/${file}.gz`, packed);
	rmSync(`dist/${file}`);
	sum += packed.length;
	console.log(`${file}: ${packed.length} bytes compressed`);
}
console.log(`together ${sum} bytes; at most ${LIMIT}`);
if (sum > LIMIT) throw new Error('the web UI is too large');
