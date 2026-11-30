# What a game client reads on your machine

[← Back to the README](../README.md)

RCEGuard reports when a client opens other programs (R7), but Sysmon records only what a client
writes, not what it reads. To see more, one session of a client was recorded with
[Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) from Microsoft. Like
RCEGuard it watches from outside, through Windows, without touching the game. This page says what
that recording showed. It is one session on one machine: what an anti-cheat checks is decided by
the server and can change at any time.

## The recording

- **Client:** a World of Warcraft client installed by Battle.net, with its launcher and agent
  (2026-11-30, about two minutes: start, login, entering the world).
- **Not recorded:** a private-server client (3.3.5a). RCEGuard has seen it open other programs to
  read their memory at every start (R7); what it reads besides that is not known.

## What the client read

Within about ten seconds after the login, `Wow.exe` went through the following. RCEGuard reported
the same session's R7 scan as "called from code not loaded from a file": code the server sends and
the client runs from memory, which is how an anti-cheat module is loaded.

| What | Where | What it tells |
| :--- | :--- | :--- |
| Programs you started, files you opened recently | `HKCU\...\Explorer\UserAssist`, `RecentDocs`, `RunMRU`, `ComDlg32`, `FeatureUsage` | the history of programs on this Windows account |
| Installed programs | `...\CurrentVersion\Uninstall` (user and machine) | what is installed |
| Apps that used camera or microphone | `...\CapabilityAccessManager` | which apps had that access |
| Apps known to Windows | `PushNotifications`, `CloudStore` (Start menu), `ApplicationAssociationToasts` | more installed and used apps |
| Accounts on the machine | `HKLM\...\ProfileList` | the Windows accounts |
| Identity of the Windows installation | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, computer name, product ID | a value that stays the same as long as Windows is not reinstalled |
| Program files of every running program | the `.exe` of browsers, editors, consoles, chat and cloud programs, development tools, RCEGuard; plus the signature catalogues of Windows | the files were opened and read, which fits hashing them and checking their signatures |
| Signs of a virtual machine | Hyper-V files (`vmms.exe`) and a few drivers | whether the game runs in a virtual machine |

Not seen in the recording: queries of the BIOS, the disks, USB devices or network adapters by the
client (the launcher read the list of USB devices, apparently for game controllers).

**Network:** the client talked only to the game servers (port 3724); the launcher and the agent
talked to each other on the same machine. No other destination showed up.

## What the recording cannot tell

- **What is sent.** Reading is not sending. The traffic is encrypted; an anti-cheat usually sends
  back checksums and hits, but that cannot be seen from outside.
- **What was read from the memory of other programs.** Only that the rights for it were asked for (R7).
- Hardware queries made with processor instructions, and listing window titles: neither leaves a
  trace in Process Monitor.
- Which of the registry reads came from Windows libraries the client loads for other reasons. The
  reads of the program history and the list of installed programs fall into the same ten seconds
  as the rest, which points to a purpose.

## What limits it

RCEGuard does not stop reads: it does not interfere with the game. What does limit them:

- **A separate standard Windows account for playing.** The client then sees the registry and the
  program history of that account only, and it may not open programs of your main account. The
  identity of the installation and the programs installed for all users stay visible.
- **Closing what the client should not see** before starting it.

## Recording it yourself

1. Download Process Monitor from Microsoft and check the signature:
   `Get-AuthenticodeSignature .\Procmon64.exe` must say `Valid` and `O=Microsoft Corporation`.
2. Start it as administrator, stop the capture (Ctrl+E), clear it (Ctrl+X).
3. Filter (Ctrl+L): `Process Name` `is` `Wow.exe`, and for a Battle.net client also `Battle.net.exe`,
   `Agent.exe`, `WowVoiceProxy.exe`. Turn on **Filter → Drop Filtered Events**.
4. Capture (Ctrl+E), start the game, log in, play a few minutes, stop.
5. **File → Save**, "Events displayed using current filter", CSV.

The file holds the names of your programs, folders and the identity of your Windows installation in
plain text. Keep it to yourself and delete it when you are done. Whether an anti-cheat reacts to
Process Monitor running is not known.
