# Warden privacy policy

_Last updated: 23 December 2026_

This policy covers Warden, a security tool that checks what AI agents do, with a web console and a command-line proxy. It says what is collected, why, where it goes and how to delete it.

[Terms and conditions](TERMS_AND_CONDITIONS.md) · [User manual](USER_MANUAL.md) · [Back to the README](../README.md)

## At a glance

|  |  |
|---|---|
| **Account** | None |
| **Tracking and ads** | None |
| **On your computer** | Everything stays there, unless you choose a hosted AI model |
| **Public demo** | Shared by all visitors. Don’t type anything private. |

## Contents

1. [Who this covers](#1-who-this-covers)
2. [What is handled, and why](#2-what-is-handled-and-why)
3. [Services that receive data](#3-services-that-receive-data)
4. [Cookies and tracking](#4-cookies-and-tracking)
5. [Audit logs can be sensitive](#5-audit-logs-can-be-sensitive)
6. [How to delete your data](#6-how-to-delete-your-data)
7. [Your rights](#7-your-rights)
8. [Security](#8-security)
9. [Children](#9-children)
10. [If you run your own copy](#10-if-you-run-your-own-copy)
11. [Changes to this policy](#11-changes-to-this-policy)
12. [Contact](#12-contact)

---

## 1. Who this covers

Warden is made by Priyanshu Sharan. It is a free, open-source project, not a company. “You” means anyone who uses it.

## 2. What is handled, and why

| What | Why | Where, and for how long |
|---|---|---|
| Text you type in the attack lab | To run your test | In the server’s memory, and in the audit log until it restarts or someone clears it |
| Saved attacks and edited sample data | So that they are there next time | `data/*.local.json` on your computer. The public demo doesn’t save them. |
| Audit logs of your own agent’s sessions | So that you can review decisions | `.warden/` on your computer |
| Chosen agent and theme | To remember your choice | Your browser’s local storage |

Nothing else is collected on purpose. Data is never sold, and never used for advertising.

## 3. Services that receive data

| Service | What it does and receives | Its policy |
|---|---|---|
| Render | Hosts the online version. Render receives your IP address and request details. | [Read it](https://render.com/privacy) |
| Anthropic, only if you add an API key | Receives the request and the workspace content the agent reads | [Read it](https://www.anthropic.com/legal/privacy) |
| Ollama, only if you choose a local model | Runs on your own computer | [Read it](https://ollama.com/privacy) |

These companies follow their own policies and may process data in other countries. Warden doesn’t control how long they keep their logs.

## 4. Cookies and tracking

There are no advertising cookies, no analytics and no trackers.

## 5. Audit logs can be sensitive

A log records tool calls with their arguments. If you put Warden in front of your real email or files, the log can contain addresses, file names and text from them. Keep it private, share it only after checking it, and delete it when you no longer need it.

## 6. How to delete your data

- Press **Reset** on the Data screen, or delete `data/*.local.json`.
- Delete the `.warden` folder to remove logs, signatures and the signing key.
- Clear the site’s data in your browser to forget your settings.

## 7. Your rights

Depending on where you live, you can ask to see, correct, receive or delete your personal data, to limit its use, or to complain to a data protection authority. In India these rights come from the Digital Personal Data Protection Act, 2023, and in the European Union from the GDPR. Where Warden holds no personal data about you, there may be nothing to hand over or delete.

## 8. Security

Reasonable care is taken, such as encrypted connections to the hosted version and as little stored data as possible. No system is perfectly safe. If you find a weakness, please report it privately before you tell others.

## 9. Children

Warden is not aimed at children, and doesn’t knowingly collect their personal data. Anyone under 18 should use it with a parent, guardian or teacher.

## 10. If you run your own copy

Warden is open source. Whoever runs a copy is responsible for the data in it. This policy describes the original version, not copies run or changed by others.

## 11. Changes to this policy

When Warden starts to handle data differently, this page changes and gets a new date. Earlier versions stay in the [history of this file](https://github.com/priyanshusharan-cmd/warden/commits/main/docs/PRIVACY_POLICY.md).

## 12. Contact

Open an issue at [github.com/priyanshusharan-cmd/warden/issues](https://github.com/priyanshusharan-cmd/warden/issues). Issues are public, so don’t include private information.
