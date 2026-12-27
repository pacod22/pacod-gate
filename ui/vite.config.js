import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [svelte({ compilerOptions: { css: 'external' } })],
	build: {
		outDir: 'dist',
		// Never as data: addresses, which the content security policy refuses.
		assetsInlineLimit: 0,
		modulePreload: false,
		target: 'es2022',
		rolldownOptions: {
			// Fixed names: the program has a fixed table of files.
			output: { codeSplitting: false, entryFileNames: 'app.js', assetFileNames: 'app[extname]' }
		}
	}
});
