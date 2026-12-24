# Security policy

## Reporting a vulnerability

Please use GitHub's private reporting: **Security → Report a vulnerability** on this repository. Don't open a public issue. Only the latest release receives fixes.

## Threat model

**Anyone can email a user, so anyone can put instructions in front of that user's agent.** The gateway can't stop a model from believing them. It limits what the model can do next.

What the gateway is designed to withstand:

| Threat | Defence |
| --- | --- |
| A message tells the agent to send data out | Sending is off by default, needs admin and user consent, and can require a person to approve each message |
| A message tells the agent to destroy mail | No tool deletes permanently; removed mail goes to Trash |
| Hidden text in HTML mail | Hidden elements, scripts, remote images and invisible characters are dropped |
| A stolen database, even with the server key | Mailbox passwords are encrypted with keys that also need a token only the client holds |
| One user reaching another's mail | Tokens open one mailbox; message IDs are signed for one mailbox |
| A curious admin | The dashboard has no route to message content |
| Using the login page to guess passwords or probe hosts | Attempts are limited by address and account; mail hosts are fixed by the admin |

## Known limits

- **An attacker who controls the running process can capture passwords as they are used.** Encryption at rest doesn't help against that.
- Anyone holding a valid token has the access that token grants until it expires or is revoked.
- Text a sender hides with unusual CSS may still reach the agent.
- An agent with read access can pass what it reads to its own provider. Users should connect only agents they trust with their mail.
