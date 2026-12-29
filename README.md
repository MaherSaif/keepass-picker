# KeePass Picker

Search your KeePass vault from a keystroke and type the credential into the
window you were just in. **Read-only and offline.** KeePassXC stays the
engine, the writer and the security boundary; this plugin only asks it
questions.

![The picker: a ranked list of entries on the left, and a pane confirming the title, the app that will receive the keystrokes, username, URL and last use on the right](preview.png)

## Before you fill

Press `Super+Shift+K` after binding the shortcut below. Choose an entry and
check **both the entry and destination** in the default pinentry confirmation.
Cancel unexpected requests. The picker refuses delivery without a focused
window and stops if the target changes during confirmation.

Direct input requires an active standard English (US) layout and printable
ASCII. Switch to that layout before filling. For other layouts or Unicode
credentials, opt into `clipboard_fallback` only if you accept temporary
clipboard exposure. A failed direct delivery is never retried as a paste.

## Requirements

Omarchy Quattro with third-party shell plugins enabled and a Hyprland
compositor advertising `hyprland_lock_notifier_v1`. If the agent cannot
monitor lock events, it refuses to unlock.

The first request starts `keepass-picker-session.service` through the systemd
user manager. No login script or `systemctl enable` is needed. The service
stops with the graphical session. For startup errors, run
`journalctl --user -u keepass-picker-session -b`.

| Package | For |
|---|---|
| `keepassxc` | `keepassxc-cli`, which holds the vault and answers every query |
| `pinentry` | `pinentry-qt`, the master-password prompt |
| `wl-clipboard` *(optional)* | `wl-copy --sensitive` for fallback |
| `wtype` | direct input and fallback paste keystrokes |
| `python` | the agent |
| `qt6ct` *(optional)* | paints the prompt in your Omarchy theme; without it the prompt is plain |

Install them with your package manager; every one is in the Arch
repositories.

No AUR package, no runtime network dependency, no privileged helper, no sudo.
The plugin installs nothing and elevates nothing — it only asks for programs
you already chose to have.

## Install

```bash
omarchy plugin add https://github.com/MaherSaif/keepass-picker.git --enable
~/.config/omarchy/plugins/mkelk.keepass-picker/bin/keepass-picker-ctl configure
```

`configure` lets you pick a `.kdbx` file. Only its **path** is stored — never a
password. It scans `$HOME` once, which can take a while over a cloud mount;
narrow it with `search_paths` if you like.

Bind a key in `~/.config/hypr/bindings.lua`:

```lua
o.bind("SUPER + SHIFT + K", "KeePass Picker", "omarchy-shell shell toggle mkelk.keepass-picker")
```

Optionally, keep the master-password prompt out of screen shares and fully
opaque — the same treatment Omarchy gives 1Password and Bitwarden. In
`~/.config/hypr/windows.lua`:

```lua
local pinentry = "^(pinentry-qt|pinentry-gtk|pinentry-gnome3|pinentry)$"
o.window(pinentry, { no_screen_share = true, float = true, center = true })
o.window(pinentry, { tag = "-default-opacity" })
o.window(pinentry, { opacity = "1 1" })
o.window(pinentry, { no_blur = true })
```

The bar widget lands in the right-hand cluster. Move it with
`omarchy bar move mkelk.keepass-picker --section right --index 0`.

### Update

```bash
omarchy plugin update mkelk.keepass-picker --yes && omarchy restart shell
```

### Remove

```bash
~/.config/omarchy/plugins/mkelk.keepass-picker/bin/keepass-picker-ctl lock
omarchy plugin remove mkelk.keepass-picker
```

The agent exits once its socket is gone. Removal can leave sensitive metadata:

- `~/.config/keepass-picker/config.json` — the database path and your settings
- `~/.local/state/keepass-picker/usage.json` — entry usage if enabled now or previously
- `~/.local/state/omarchy/keepass-picker.status.json` — the lock state the bar read

Your `.kdbx` is never modified, so there is nothing to undo there.

## Using it

Open the picker and unlock with your password or a session fingerprint.
Once unlocked, type to narrow the list. The first search
may take longer while the agent reads usernames and URLs.

| Key | |
|---|---|
| type | Search entry paths, usernames and URLs |
| `Enter` | Type the **password** into the window you came from |
| `Shift+Enter` | Type the **username** |
| `Ctrl+Enter` | Type **both** — username, Tab, password |
| `Alt+Enter` | Type the current **2FA code** from KeePassXC. Requires TOTP setup and password delivery permission. |
| `↑` `↓` / `Tab` `Shift+Tab` | Move through the results |
| `Ctrl+U` | Open the entry's URL (`http`/`https` only) |
| `Ctrl+L` | Lock the vault |
| `Esc` | Clear the query; again to dismiss |

**Enter delivers; the modifier picks the field.** That rule holds in every
window — the picker never guesses from where you are. `Ctrl+Enter` sends a real
Tab between the fields, so in a terminal it will trigger completion rather than
move to a second field; it carries no trailing Enter, so nothing runs.

Each row is the entry's title over its username. The pane beside the list
describes the row under the cursor: **title**, **will type into** (the app that
has focus), **username**, **URL** and **last used**. It shows enough to commit
with confidence and nothing that would need hiding.

The bar glyph is a padlock: closed while locked, open while unlocked. Click it
to open the picker.

## Fingerprint unlock for this desktop session

Install `fprintd`, `python-gobject` and `libnotify`, enroll a finger, and set
`"fingerprint_unlock": true` in `~/.config/keepass-picker/config.json`.
Enter your master password once. After the vault locks, reopen the picker
and touch the reader when asked. A failed scan, unavailable reader or
10-second timeout brings back the password prompt. If your password changed,
retry with the new password. Autofill confirmation is independent.

Locking the vault (including `Ctrl+L` and screen lock) keeps the password
in a separate helper's locked, non-dumpable memory. This trades some protection
for convenience. The helper uses a private socket pair and requires a fresh
fprintd match before releasing the password to the agent. It does not store
a keyring item or change the database. Only scan when you requested an unlock.

To lock **and erase** the session password immediately, run
`~/.config/omarchy/plugins/mkelk.keepass-picker/bin/keepass-picker-ctl forget`.
Changing databases, disabling the feature on reload, stopping the agent or
ending the graphical session also clears it.

## Security

- The agent locks after five idle minutes, after 30 minutes even with
  activity, and when the screen locks. Searches do not reset the idle timer.
  Lock with `Ctrl+L` after editing in KeePassXC to refresh cached data.
- A private Unix socket limits access to your account, **not to this plugin**.
  Another process running as you can search metadata and initiate approval
  requests. Pinentry is a separate confirmation, not isolation from malware
  that can simulate input, change your files or impersonate a window.
- The agent uses a mutable master-password buffer and wipes it after
  handing it to KeePassXC. Python, the OS and native tools may retain copies.
  No guarantee of complete memory erasure is possible.
- Focus checks reduce mistakes but cannot make typing atomic. Verify the
  focused field yourself. A focus change during input may expose part or all
  of a field. Successful keystrokes do not prove that an application accepted
  them. With fallback enabled, clipboard readers can see the value while
  offered, even if they are asked not to store it.
- Search excludes notes by default. Enabling native search can expose
  sensitive matches to other local clients. Usage recording is opt-in;
  disabling it does not erase a pre-existing `usage.json`.

## Configuration

`~/.config/keepass-picker/config.json`. It holds a database path and settings,
never a password.

Set `"confirm_delivery": false` to skip confirmation for both single fields
and full logins. **Any process running as you can then trigger autofill into
the focused window while the vault is unlocked.** Focus checks and automatic
locking still apply. Remove the setting or set it to `true` to restore prompts.

| Key | Default | |
|---|---|---|
| `database` | `""` | Absolute path to the `.kdbx` |
| `idle_timeout` | `300` | Seconds without delivery before lock |
| `absolute_timeout` | `1800` | Maximum seconds per unlock. Both timers require 1–604800 seconds; invalid values restore defaults |
| `fingerprint_unlock` | `false` | Remember the password in memory for biometric unlock during this session |
| `confirm_delivery` | `true` | Ask before each delivery; only JSON `false` disables the prompt |
| `clipboard_fallback` | `false` | Allow sensitive paste only for unsupported layouts or characters |
| `search_notes` | `false` | Opt into KeePassXC native search, including notes |
| `allowed_fields` | `["UserName", "Password"]` | The only fields the agent will fetch and type |
| `frecency` | `false` | Store entry paths, counts and usage times locally for ranking |
| `max_results` | `60` | Applied after ranking, never before |
| `paste_key` | `"shift+Insert"` | What is pressed to paste; terminals usually want `ctrl+shift+v` |
| `fill_sequence` | `"{USERNAME}{TAB}{PASSWORD}"` | What `Ctrl+Enter` types. `{USERNAME}` `{PASSWORD}` `{TAB}` `{ENTER}` |
| `fill_step_delay` | `0.12` | Seconds between steps of a fill. Clamped to 0–2 |
| `pre_type_delay` | `0.15` | Seconds before the first keystroke; virtual keyboards need a moment. Clamped to 0–2 |
| `search_paths` | `$HOME` | Colon-separated roots `configure` scans for `.kdbx` files. Keep them disjoint |
| `pinentry` | `""` | Which pinentry flavour to use, as a `pinentry-*` name in `/usr/bin`; blank prefers `pinentry-qt` |
| `pinentry_icon_theme` | `""` | Blank prefers a monochrome icon set over the theme's colourful one |
| `mask_character` | `"·"` | What stands in for each typed character in the prompt |

The prompt is painted in your active Omarchy theme when `qt6ct` is installed:
the agent generates a palette from the theme's `colors.toml` and points **only
pinentry** at it, so nothing else on your desktop is affected and none of your
own Qt or GTK configuration is written. It follows a theme switch with no work.

## Development

```bash
./tests/run-all.sh
omarchy plugin validate .
```

No test touches your real vault, agent, clipboard or keyboard: each run gets
its own config, runtime directory, generated vault, stub pinentry, and
recording paste helper and `wtype`, and asserts afterwards that the live
session was untouched. Its `PATH` starts with a directory of impostors — a fake
of every program the plugin runs — and a whole session must run none of them;
the agent is also started with `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV` and
`QT_PLUGIN_PATH` set and recording, and nothing it runs may see any of them.
`tests/live-paste.sh` is the one exception and only runs when you ask it to.

**This repository is the installed tree.** `omarchy plugin add` clones it and
installs the clone root, so every file here lands in
`~/.config/omarchy/plugins/mkelk.keepass-picker/` on someone else's machine.
So nothing that serves only development ships: no agent-instruction file for a
coding assistant to pick up, no installer, no contributor scripts. The tests
stay, because the security claims above are worth only what you can check them
against.

Design notes, the rules a change must keep and the traps a developer will hit
are kept outside this tree. Open an issue and ask.

## Acknowledgements

This plugin stands on other people's work, and it is worth saying which.

- **[Omarchy](https://github.com/omacom/omarchy)** (MIT) — the shell and its
  plugin system, obviously; and more specifically the paste helper.
  `bin/keepass-picker-insert` is derived from Omarchy's own
  `omarchy-menu-emoji-insert`: `wl-copy --sensitive --foreground`, press the
  paste key, kill the clipboard owner. The picker's chrome follows the shipped
  overlays — the clipboard manager for the list shape, the Tailscale panel for
  the accent ring.
- **[1Passchy](https://github.com/rafaelsantana6/1passchy)** (MIT) by Rafael
  Santana — a read-only 1Password plugin for the same bar. Its `op-bridge` script
  states a four-rule security contract in its header: a secret never reaches
  QML, a secret never appears in `argv`, copies are marked `--sensitive`,
  authentication is never handled in the bridge. Those rules were adopted here
  unchanged, and the first three are the spine of this plugin's design. Also
  lifted: `umask 077`, a `0700` state directory, `0600` files, atomic replace,
  JSON-only stdout.
- **[voxtype](https://voxtype.io)** (MIT) — push-to-talk voice typing for
  Linux. Its output layer is the most considered text-injection code around,
  and its lessons shaped the paste path: paste rather than type, a
  configurable paste keystroke because terminals want `Ctrl+Shift+V`, and a
  pre-type delay because virtual keyboards drop the first character otherwise.
  Lessons, not code.
- **[KeePassXC](https://keepassxc.org)** — the engine. Every security property
  this plugin claims about the vault is KeePassXC's: the non-dumpable process,
  the format, the CLI that holds a database open. The plugin only asks it
  questions.

Related, and considered: [omarchy-keepassxc](https://github.com/japetheape/omarchy-keepassxc)
shows the KeePassXC GUI's lock state in the bar by reading its window title.
This plugin does not, because its session is independent of the GUI — the
desktop app need not be running at all.

## License

MIT. `bin/keepass-picker-insert` is derived from an MIT-licensed Omarchy script;
its notice is in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Not
affiliated with or endorsed by the KeePass or KeePassXC projects.
