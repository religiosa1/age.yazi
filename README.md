# age.yazi

A [Yazi](https://github.com/sxyazi/yazi) plugin to encrypt and decrypt files with [age](https://github.com/FiloSottile/age).

It works on the selected files, or the hovered one if nothing is selected.
Files that are already age-encrypted (detected by their header, not the
extension) are decrypted; everything else is encrypted.

The mode only decides how files get **encrypted**:

- **Key mode** (`plugin age`): encrypts to recipients from `recipients_dir`.
  If there's only one recipients file, it's used directly; otherwise you pick
  one or more with [fzf](https://github.com/junegunn/fzf).
- **Passphrase mode** (`plugin age passphrase`): encrypts with a passphrase,
  asked once for the whole selection (twice, to confirm).

**Decryption** follows each file's header, in either mode: passphrase-encrypted
files ask for the passphrase (once per selection), the rest are decrypted with
every identity in `identities_dir`.

Output goes next to the source file, which is kept:

- encrypting: `foo.txt` → `foo.txt.age`, then `foo.txt_1.age`, `foo.txt_2.age`, …
- decrypting: `foo.txt.age` → `foo.txt`, then `foo_1.txt`, `foo_2.txt`, …

Existing files are never overwritten. After `_10000` the file is skipped with an error.

## Requirements

- `age` 1.3.0 or newer, with `age-plugin-batchpass` on `PATH` (shipped with age)
  for passphrase mode
- `fzf` for picking between several recipients files

## Installation

```sh
ya pkg add religiosa1/age
```

## Usage

Add to `~/.config/yazi/keymap.toml`:

```toml
[[mgr.prepend_keymap]]
on   = [ "c", "e" ]
run  = "plugin age"
desc = "age encrypt (pick recipients) / decrypt"

[[mgr.prepend_keymap]]
on   = [ "c", "p" ]
run  = "plugin age passphrase"
desc = "age encrypt / decrypt with passphrase"
```

### Keys

Both directories hold plain files; the file name is the label shown in fzf.

- `recipients_dir`: recipients files, each with one or more public keys
  (`age1…` or SSH public keys) one per line, `#` comments allowed. Every key in
  a chosen file becomes a recipient.
- `identities_dir`: identity files (`AGE-SECRET-KEY-1…` or SSH private keys).
  Passphrase-protected identity files work too: Yazi hides while age asks for
  their passphrase.

Generate a key pair:

```sh
mkdir -p ~/.config/age/identities ~/.config/age/recipients
chmod 700 ~/.config/age/identities
age-keygen -o ~/.config/age/identities/$USER
age-keygen -y ~/.config/age/identities/$USER > ~/.config/age/recipients/$USER
```

Back up the identity file: anything encrypted to it is unrecoverable without it.

## Configuration

Optional, in `~/.config/yazi/init.lua`. Defaults shown:

```lua
require("age"):setup({
	recipients_dir = "~/.config/age/recipients",
	identities_dir = "~/.config/age/identities",
})
```

Defaults follow `$XDG_CONFIG_HOME` when it's set. A leading `~/` is expanded.

## Limitations

- In passphrase mode the passphrase reaches age through the `AGE_PASSPHRASE`
  environment variable (that's how `age-plugin-batchpass` works), so while age
  runs it's readable by your user and root via `/proc`.

## Development

Tests replace Yazi's globals, `age` and `fzf` with in-memory fakes and need nothing but Lua (5.4+):

```sh
lua tests/main_test.lua
```

They run on every push and pull request. Format with [StyLua](https://github.com/JohnnyMorganz/StyLua) (`stylua main.lua tests/`).

For editor completion and type checking, install Yazi's type definitions (`.luarc.json` points LuaLS at them):

```sh
ya pkg add yazi-rs/plugins:types
```

## License

[MIT](LICENSE)
