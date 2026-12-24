// Adds "Connect an AI agent" to the account menu, with the number of messages
// that wait for approval.
(rl => {
	const url = (rl.pluginSettingsGet('mailserver-mcp', 'url') || '').trim().replace(/\/+$/, '');
	if (!/^(https:\/\/[^/]|http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$))/i.test(url)) return;

	let link, pending = 0;

	const label = () => {
		if (!link) return;
		link.textContent = pending
			? rl.i18n('MAILSERVER_MCP/APPROVE') + ' (' + pending + ')'
			: rl.i18n('MAILSERVER_MCP/CONNECT');
	};

	const refresh = () => rl.pluginRemoteRequest((error, data) => {
		if (!error && data && data.Result) {
			pending = parseInt(data.Result.pending, 10) || 0;
			label();
		}
	}, 'McpPending');

	addEventListener('rl-view-model', e => {
		const vm = e.detail;
		if (link || !vm || 'SystemDropDown' !== vm.viewModelTemplateID) return;
		const menu = vm.viewModelDom.querySelector('menu[aria-labelledby="top-system-dropdown-id"]');
		if (!menu) return;
		const item = document.createElement('li');
		item.setAttribute('role', 'presentation');
		link = document.createElement('a');
		link.href = url + '/portal/login?email=' + encodeURIComponent(vm.accountEmail ? vm.accountEmail() : '');
		link.target = '_blank';
		link.rel = 'noopener';
		link.tabIndex = -1;
		link.dataset.icon = '✉';
		item.append(link);
		menu.insertBefore(item, menu.lastElementChild);
		label();
		refresh();
		setInterval(() => document.hidden || refresh(), 300000);
	});
})(window.rl);
