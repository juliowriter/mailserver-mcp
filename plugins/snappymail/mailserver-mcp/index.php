<?php
/**
 * Mailserver MCP for SnappyMail.
 *
 * Adds a menu entry that opens the user's agent portal and shows how many
 * messages wait for approval. The plugin asks the gateway for that number only,
 * from server to server. It never handles passwords or message content.
 */
class MailserverMcpPlugin extends \RainLoop\Plugins\AbstractPlugin
{
	const
		NAME        = 'Mailserver MCP',
		AUTHOR      = 'Julio Rocha',
		URL         = 'https://github.com/juliowriter/mailserver-mcp',
		VERSION     = '1.1',
		RELEASE     = '2026-12-24',
		REQUIRED    = '2.36.0',
		CATEGORY    = 'General',
		LICENSE     = 'Apache-2.0',
		DESCRIPTION = 'Links webmail to the AI agent portal of Mailserver MCP.';

	public function Init(): void
	{
		$this->UseLangs(true);
		$this->addJs('js/mailserver-mcp.js');
		$this->addJsonHook('McpPending', 'DoMcpPending');
	}

	public function Supported(): string
	{
		return \function_exists('curl_init') ? '' : 'The PHP curl extension is needed.';
	}

	protected function configMapping(): array
	{
		return [
			\RainLoop\Plugins\Property::NewInstance('url')
				->SetLabel('Gateway address')
				->SetDescription('public_url of the gateway, such as https://mcp.example.com. http:// works only for a gateway on this machine.')
				->SetAllowedInJs(true),
			\RainLoop\Plugins\Property::NewInstance('key_file')
				->SetLabel('Key file')
				->SetDescription('File with the shared key, the same as key_file under [webmail] in the gateway. Without it no number is shown.'),
		];
	}

	/** Answers the browser with {"pending": n} for the signed-in account. */
	public function DoMcpPending(): array
	{
		return $this->jsonResponse(__FUNCTION__, ['pending' => $this->pending()]);
	}

	/** The shared key may leave this machine only over HTTPS. */
	public static function isSafe(string $url): bool
	{
		return 1 === \preg_match('#^(https://[^/]|http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|$))#Di', $url);
	}

	private function pending(): int
	{
		$url = \rtrim(\trim((string) $this->Config()->Get('plugin', 'url', '')), '/');
		$file = \trim((string) $this->Config()->Get('plugin', 'key_file', ''));
		// The address comes from the session, never from the browser.
		$account = $this->Manager()->Actions()->GetAccount();
		$key = $file && \is_readable($file) ? \trim((string) \file_get_contents($file)) : '';
		if (!$account || !$key || !static::isSafe($url)) {
			return 0;
		}
		$curl = \curl_init($url . '/api/webmail/pending?mailbox=' . \rawurlencode($account->Email()));
		\curl_setopt_array($curl, [
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 2,
			CURLOPT_TIMEOUT        => 4,
			CURLOPT_HTTPHEADER     => ['Authorization: Bearer ' . $key],
		]);
		$body = \curl_exec($curl);
		$status = \curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
		$answer = 200 === $status ? \json_decode((string) $body, true) : null;
		return \max(0, (int) ($answer['pending'] ?? 0));
	}
}
