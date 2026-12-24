# Webmail plugin for SnappyMail

Adds "Connect an AI agent" to the account menu. When messages wait for approval, the entry shows how many. The plugin asks the gateway for that number only; it never handles passwords or messages.

1. Copy the `mailserver-mcp` folder from the `snappymail-plugin` download to `data/_data_/_default_/plugins/` of your SnappyMail installation.

2. Create a shared key that both the gateway and PHP can read:

   ```bash
   openssl rand -hex 32 | sudo tee /etc/mailserver-mcp/webmail.key >/dev/null
   ```

   If webmail runs on another machine, copy the key there. Give read access only to the gateway's user and to PHP's user.

3. In the gateway's `config.toml`, add this and restart the service:

   ```toml
   [webmail]
   key_file = "/etc/mailserver-mcp/webmail.key"
   url      = "https://webmail.example.com/"   # optional: adds "Edit in webmail" to approvals
   ```

4. In SnappyMail's admin panel, enable the plugin and set the gateway's address and the key file. Without the panel, write `data/_data_/_default_/configs/plugin-mailserver-mcp.json`:

   ```json
   { "plugin": { "url": "https://mcp.example.com", "key_file": "/etc/mailserver-mcp/webmail.key" } }
   ```

   The address must use `https://`. Only a gateway on the same machine, such as `http://127.0.0.1:8090`, may do without it, because the plugin sends the shared key there.

   Then add `mailserver-mcp` to `enabled_list` under `[plugins]` in `application.ini`.

The key reveals how many messages are waiting for any mailbox, and nothing else.
