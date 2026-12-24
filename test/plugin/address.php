<?php
// Checks which gateway addresses the SnappyMail plugin accepts, in PHP and in
// JavaScript. Run: php test/plugin/address.php
namespace RainLoop\Plugins { class AbstractPlugin {} }
namespace {
	$dir = __DIR__ . '/../../plugins/snappymail/mailserver-mcp/';
	require $dir . 'index.php';
	\preg_match('#if \(!/(.+)/i\.test\(url\)\)#', \file_get_contents($dir . 'js/mailserver-mcp.js'), $js) || exit("no check in the script\n");
	$failed = 0;
	foreach ([
		'https://mcp.example.com' => true,
		'https://mcp.example.com:8443/x' => true,
		'http://localhost:8090' => true,
		'http://127.0.0.1' => true,
		'http://[::1]:8090/' => true,
		'http://mcp.example.com' => false,
		'http://localhost.example.com' => false,
		'http://localhost@example.com' => false,
		'http://localhost:80@example.com' => false,
		'http://127.0.0.1.example.com' => false,
		"http://localhost\n.example.com" => false,
		'ftp://localhost' => false,
		'https://' => false,
		'' => false,
	] as $url => $want) {
		foreach (['PHP' => MailserverMcpPlugin::isSafe($url), 'JavaScript' => 1 === \preg_match('#' . $js[1] . '#Di', $url)] as $where => $got) {
			if ($got !== $want) {
				echo "$where: ", \json_encode($url), $got ? " accepted\n" : " refused\n";
				$failed = 1;
			}
		}
	}
	echo $failed ? '' : "ok\n";
	exit($failed);
}
