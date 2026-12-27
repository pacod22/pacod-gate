<script>
	let { title, onclose, children } = $props();
	let dialog;
	$effect(() => {
		dialog.showModal();
		return () => dialog.close();
	});
</script>

<dialog bind:this={dialog} aria-label={title} oncancel={(event) => { event.preventDefault(); onclose(); }}>
	<h2>{title}</h2>
	{@render children()}
</dialog>
