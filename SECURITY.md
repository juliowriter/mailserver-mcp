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
| Hidden text in mail | Hidden elements, scripts, remote images and invisible characters are dropped. The agent gets the version of a message that people see |
| An agent hiding data in a message that waits for approval | Invisible characters are removed, and the approval page warns about any that remain |
| A message made to exhaust the gateway's memory | HTML is reduced to what the text needs before it is parsed |
| A stolen database, even with the server key | Mailbox passwords are encrypted with keys that also need a token only the client holds |
| One user reaching another's mail | Tokens open one mailbox; message IDs are signed for one mailbox |
| A curious admin | The dashboard has no route to message content |
| Using the login page to guess passwords or probe hosts | Attempts are limited by address, mailbox and mail server. Only owners can add mail hosts, with their passkey |
| Pointing a mail server at another host to collect passwords | A saved password can't be decrypted for another host, port or TLS mode. Changing one ends all access |
| Someone copied an app's refresh token | Each token works once. When a copy is used as well, all access of that app ends |
| An app pretending to be another one | The sign-in page puts the app's address first and says that anyone can choose a name. An owner can require approval for new apps |
| Strangers with a mailbox at the same provider | Public mail domains need a list of allowed addresses |

## Known limits

- **An owner can add a mail server that collects the passwords of people who sign in to it.** Give that role only to people you would trust with the mail server itself.
- **An attacker who controls the running process can capture passwords as they are used.** Encryption at rest doesn't help against that.
- **Until an owner requires approval for new apps, any app can send your users to the sign-in page.** Someone who signs in there gives that app access. For a company or a shared server, switch it on under **Agents** in the dashboard. Then no unknown app gets access, even if a user signs in.
- **Wrong passwords from strangers can block new sign-ins for up to 15 minutes at a time.** Without this limit, the mail server might block the gateway for everyone. Connected agents keep working, and so do people who signed in from the same network in the last 30 days. The gateway forgets those networks when it restarts.
- After a refresh, the old refresh token works for another 30 seconds, in case the answer got lost. A copy used in that time is noticed at the next refresh, about an hour later.
- Anyone holding a valid token has the access that token grants until it expires or is revoked.
- Text a sender hides with unusual CSS may still reach the agent. The gateway knows the common ways, but it isn't a browser. White text without a known background is treated as hidden.
- An agent with read access can pass what it reads to its own provider. Users should connect only agents they trust with their mail.
