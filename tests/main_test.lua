-- Run from the repo root: lua tests/main_test.lua
-- Yazi's globals, age and fzf are replaced by the fakes from tests/mocks.lua.

local mock = dofile("tests/mocks.lua")
mock.install()
local plugin = dofile("main.lua")
mock.state = plugin

-- Harness -------------------------------------------------------------------

local W = "/w"
local HOME = "/home/u"
local RECIPIENTS = HOME .. "/.config/age/recipients"
local IDENTITIES = HOME .. "/.config/age/identities"

local function file(content)
	return { content = content }
end
local DIR = { is_dir = true }

-- One key pair "K1" for user "me", and a second one "K2".
local function default_keys()
	return {
		[RECIPIENTS .. "/me"] = file("# my key\nK1\n"),
		[IDENTITIES .. "/me"] = file("K1\n"),
	}
end

---@param opts { files: table<string, table>?, keys: table<string, table>?, env: table<string, string>?, hovered: string?, selected: string[]?, args: string[]?, setup: table?, input_replies: table[]?, fzf_reply: string[]?, partial: boolean? }
local function run(opts)
	local entries = { [W] = DIR, [HOME] = DIR, [RECIPIENTS] = DIR, [IDENTITIES] = DIR }
	for path, entry in pairs(opts.keys or default_keys()) do
		entries[path] = entry
		local parent = path:match("^(.*)/[^/]+$")
		entries[parent] = entries[parent] or DIR
	end
	for name, entry in pairs(opts.files or {}) do
		entries[W .. "/" .. name] = entry
	end
	local selected = {}
	for i, name in ipairs(opts.selected or {}) do
		selected[i] = W .. "/" .. name
	end
	mock.reset({
		entries = entries,
		env = opts.env or { HOME = HOME },
		hovered = opts.hovered and W .. "/" .. opts.hovered,
		selected = selected,
		input_replies = opts.input_replies,
		fzf_reply = opts.fzf_reply,
	})
	mock.age_partial_output = opts.partial or false

	plugin.recipients_dir, plugin.identities_dir = nil, nil
	if opts.setup then
		plugin:setup(opts.setup)
	end
	plugin:entry({ args = opts.args or {} })
end

local function passphrase_run(opts)
	opts.args = { "passphrase" }
	return run(opts)
end

local function confirmed(passphrase)
	return { { value = passphrase, event = 1 }, { value = passphrase, event = 1 } }
end

local function once(passphrase)
	return { { value = passphrase, event = 1 } }
end

--- Space-separated names of regular files in the working dir.
local function listing()
	local names = {}
	for path, entry in pairs(mock.entries) do
		if not entry.is_dir and path:match("^(.*)/[^/]+$") == W then
			names[#names + 1] = path:match("[^/]+$")
		end
	end
	table.sort(names)
	return table.concat(names, " ")
end

local function content(name)
	local entry = mock.entries[W .. "/" .. name]
	return entry and entry.content
end

local function age_calls()
	local calls = {}
	for _, cmd in ipairs(mock.commands) do
		if cmd.program == "age" then
			calls[#calls + 1] = cmd
		end
	end
	return calls
end

local function fzf_called()
	for _, cmd in ipairs(mock.commands) do
		if cmd.program == "fzf" then
			return cmd
		end
	end
	return nil
end

--- Values following each occurrence of a flag, e.g. every path after -R.
local function flag_values(args, flag)
	local values = {}
	for i, arg in ipairs(args) do
		if arg == flag then
			values[#values + 1] = args[i + 1]
		end
	end
	return table.concat(values, " ")
end

local function expect_equal(actual, expected, what)
	if actual ~= expected then
		error(string.format("%s: expected %q, got %q", what, tostring(expected), tostring(actual)), 2)
	end
end

local function expect_contains(haystack, needle, what)
	if not tostring(haystack):find(needle, 1, true) then
		error(string.format("%s: %q not found in %q", what, needle, tostring(haystack)), 2)
	end
end

local function last_notice()
	return mock.notified[#mock.notified] or {}
end

local function expect_notice(level, text)
	expect_equal(#mock.notified, 1, "notifications")
	expect_equal(mock.notified[1].level, level, "notification level")
	expect_contains(mock.notified[1].content, text, "notification")
end

local function expect_ui_restored()
	expect_equal(mock.hidden, 0, "ui still hidden")
end

-- Tests ---------------------------------------------------------------------

local tests = {}

-- Targets

tests["does nothing without hovered or selected files"] = function()
	run({ files = {} })
	expect_equal(#mock.commands + #mock.notified, 0, "actions")
end

tests["hovered file is encrypted next to the original"] = function()
	run({ files = { ["a.txt"] = file("hello") }, hovered = "a.txt" })
	expect_equal(listing(), "a.txt a.txt.age", "listing")
	expect_equal(content("a.txt"), "hello", "original kept")
	expect_equal(content("a.txt.age"), mock.encrypted({ "key:K1" }, "hello"), "encrypted content")
	expect_notice("info", "Encrypted 1, decrypted 0")
end

tests["single selected file is processed"] = function()
	run({ files = { ["a.txt"] = file("a"), ["b.txt"] = file("b") }, hovered = "b.txt", selected = { "a.txt" } })
	expect_equal(listing(), "a.txt a.txt.age b.txt", "listing")
end

tests["every selected file is processed"] = function()
	run({ files = { ["a.txt"] = file("a"), ["b.txt"] = file("b") }, selected = { "a.txt", "b.txt" } })
	expect_equal(listing(), "a.txt a.txt.age b.txt b.txt.age", "listing")
	expect_notice("info", "Encrypted 2, decrypted 0")
end

tests["directories are skipped"] = function()
	run({ files = { d = DIR, ["a.txt"] = file("a") }, selected = { "d", "a.txt" } })
	expect_equal(listing(), "a.txt a.txt.age", "listing")
	expect_equal(mock.entries[W .. "/d.age"], nil, "no output for dir")
end

tests["only directories warns and runs nothing"] = function()
	run({ files = { d = DIR }, hovered = "d" })
	expect_equal(#mock.commands, 0, "commands")
	expect_notice("warn", "No regular files selected")
end

tests["input path follows -- so dash-prefixed names aren't flags"] = function()
	run({ files = { ["-r"] = file("x") }, hovered = "-r" })
	local args = age_calls()[1].args
	expect_equal(args[#args - 1], "--", "separator")
	expect_equal(args[#args], W .. "/-r", "input")
end

-- Encrypt or decrypt is decided by header

tests["age header means decrypt"] = function()
	run({ files = { ["a.txt.age"] = file(mock.encrypted({ "key:K1" }, "secret")) }, hovered = "a.txt.age" })
	expect_equal(listing(), "a.txt a.txt.age", "listing")
	expect_equal(content("a.txt"), "secret", "decrypted content")
	expect_notice("info", "Encrypted 0, decrypted 1")
end

tests["armored header means decrypt"] = function()
	run({ files = { ["a.asc"] = file(mock.encrypted({ "key:K1" }, "secret", true)) }, hovered = "a.asc" })
	expect_equal(content("a_1.asc"), "secret", "decrypted content")
end

tests[".age extension without header is encrypted again"] = function()
	run({ files = { ["fake.age"] = file("plain text") }, hovered = "fake.age" })
	expect_equal(listing(), "fake.age fake.age.age", "listing")
end

tests["mixed selection encrypts and decrypts"] = function()
	run({
		files = { ["a.txt"] = file("a"), ["b.txt.age"] = file(mock.encrypted({ "key:K1" }, "b")) },
		selected = { "a.txt", "b.txt.age" },
	})
	expect_equal(listing(), "a.txt a.txt.age b.txt b.txt.age", "listing")
	expect_notice("info", "Encrypted 1, decrypted 1")
end

-- Output names

tests["encrypt collision appends _N before .age"] = function()
	run({
		files = { ["a.txt"] = file("new"), ["a.txt.age"] = file("old0"), ["a.txt_1.age"] = file("old1") },
		hovered = "a.txt",
	})
	expect_equal(content("a.txt_2.age"), mock.encrypted({ "key:K1" }, "new"), "new output")
	expect_equal(content("a.txt.age"), "old0", "existing untouched")
	expect_equal(content("a.txt_1.age"), "old1", "existing untouched")
end

tests["decrypt collision appends _N before the extension"] = function()
	run({
		files = { ["a.txt.age"] = file(mock.encrypted({ "key:K1" }, "new")), ["a.txt"] = file("old") },
		hovered = "a.txt.age",
	})
	expect_equal(content("a_1.txt"), "new", "new output")
	expect_equal(content("a.txt"), "old", "existing untouched")
end

tests["decrypt collision keeps inner extensions"] = function()
	run({
		files = { ["a.tar.gz.age"] = file(mock.encrypted({ "key:K1" }, "x")), ["a.tar.gz"] = file("old") },
		hovered = "a.tar.gz.age",
	})
	expect_equal(content("a.tar_1.gz"), "x", "new output")
end

tests["decrypt collision on dotfile treats leading dot as name"] = function()
	run({
		files = { [".env.age"] = file(mock.encrypted({ "key:K1" }, "x")), [".env"] = file("old") },
		hovered = ".env.age",
	})
	expect_equal(content(".env_1"), "x", "new output")
end

tests["decrypting a file without .age never overwrites itself"] = function()
	run({ files = { secret = file(mock.encrypted({ "key:K1" }, "x")) }, hovered = "secret" })
	expect_equal(content("secret_1"), "x", "new output")
end

tests["gives up after _10000 without writing"] = function()
	local files = { ["a.txt"] = file("a"), ["a.txt.age"] = file("taken") }
	for i = 1, 10000 do
		files["a.txt_" .. i .. ".age"] = file("taken")
	end
	run({ files = files, hovered = "a.txt" })
	expect_equal(#age_calls(), 0, "age runs")
	expect_notice("error", "no free name after 10000 attempts")
end

tests["_10000 is still used"] = function()
	local files = { ["a.txt"] = file("a"), ["a.txt.age"] = file("taken") }
	for i = 1, 9999 do
		files["a.txt_" .. i .. ".age"] = file("taken")
	end
	run({ files = files, hovered = "a.txt" })
	expect_equal(content("a.txt_10000.age"), mock.encrypted({ "key:K1" }, "a"), "last slot")
end

-- Key mode: recipients

tests["single recipient file is used without fzf"] = function()
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt" })
	expect_equal(fzf_called(), nil, "fzf")
	expect_equal(mock.hide_calls, 0, "ui.hide calls")
	expect_equal(flag_values(age_calls()[1].args, "-R"), RECIPIENTS .. "/me", "recipients")
end

tests["several recipient files are picked with fzf"] = function()
	local keys = default_keys()
	keys[RECIPIENTS .. "/bob"] = file("K2\n")
	keys[RECIPIENTS .. "/carol"] = file("K3\n")
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", keys = keys, fzf_reply = { "bob", "me" } })

	local fzf = fzf_called()
	expect_equal(fzf.hidden, true, "fzf runs with ui hidden")
	expect_equal(fzf.cwd, RECIPIENTS, "fzf cwd")
	expect_contains(table.concat(fzf.args, " "), "--multi", "fzf args")
	-- Default bottom-up layout makes Tab toggle-and-move away from the next item.
	expect_contains(table.concat(fzf.args, " "), "--reverse", "fzf args")
	expect_equal(mock.fzf_input, "bob\ncarol\nme\n", "fzf input")
	expect_equal(age_calls()[1].hidden, false, "age runs with ui shown")
	expect_equal(flag_values(age_calls()[1].args, "-R"), RECIPIENTS .. "/bob " .. RECIPIENTS .. "/me", "recipients")
	expect_equal(content("a.txt.age"), mock.encrypted({ "key:K2", "key:K1" }, "a"), "encrypted to both")
	expect_ui_restored()
end

tests["cancelled fzf writes nothing and stays quiet"] = function()
	local keys = default_keys()
	keys[RECIPIENTS .. "/bob"] = file("K2\n")
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", keys = keys, fzf_reply = nil })
	expect_equal(listing(), "a.txt", "listing")
	expect_equal(#age_calls(), 0, "age runs")
	expect_equal(#mock.notified, 0, "notifications")
	expect_ui_restored()
end

tests["fzf with nothing picked writes nothing"] = function()
	local keys = default_keys()
	keys[RECIPIENTS .. "/bob"] = file("K2\n")
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", keys = keys, fzf_reply = {} })
	expect_equal(listing(), "a.txt", "listing")
	expect_ui_restored()
end

tests["subdirectories of recipients dir aren't offered"] = function()
	local keys = default_keys()
	keys[RECIPIENTS .. "/sub"] = DIR
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", keys = keys })
	expect_equal(fzf_called(), nil, "fzf")
	expect_equal(flag_values(age_calls()[1].args, "-R"), RECIPIENTS .. "/me", "recipients")
end

tests["missing recipients is an error"] = function()
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", keys = { [IDENTITIES .. "/me"] = file("K1") } })
	expect_equal(#age_calls(), 0, "age runs")
	expect_notice("error", "No recipients in " .. RECIPIENTS)
end

-- Key mode: identities

tests["decrypt passes every identity file"] = function()
	local keys = default_keys()
	keys[IDENTITIES .. "/old"] = file("K0\n")
	run({ files = { ["a.age"] = file(mock.encrypted({ "key:K1" }, "x")) }, hovered = "a.age", keys = keys })
	expect_equal(flag_values(age_calls()[1].args, "-i"), IDENTITIES .. "/me " .. IDENTITIES .. "/old", "identities")
	expect_equal(content("a"), "x", "decrypted")
	expect_equal(mock.hide_calls, 0, "ui.hide calls")
end

tests["decrypt-only doesn't need recipients"] = function()
	run({
		files = { ["a.age"] = file(mock.encrypted({ "key:K1" }, "x")) },
		hovered = "a.age",
		keys = { [IDENTITIES .. "/me"] = file("K1\n") },
	})
	expect_equal(content("a"), "x", "decrypted")
end

tests["missing identities is an error"] = function()
	run({
		files = { ["a.age"] = file(mock.encrypted({ "key:K1" }, "x")) },
		hovered = "a.age",
		keys = { [RECIPIENTS .. "/me"] = file("K1") },
	})
	expect_equal(#age_calls(), 0, "age runs")
	expect_notice("error", "No identities in " .. IDENTITIES)
end

tests["missing identities skips only key files"] = function()
	passphrase_run({
		files = {
			["a.txt"] = file("a"),
			["key.age"] = file(mock.encrypted({ "key:K1" }, "k")),
			["pass.age"] = file(mock.encrypted({ "pass:pw" }, "p")),
		},
		selected = { "a.txt", "key.age", "pass.age" },
		keys = {},
		input_replies = confirmed("pw"),
	})
	expect_equal(listing(), "a.txt a.txt.age key.age pass pass.age", "listing")
	expect_equal(#age_calls(), 2, "age runs")
	expect_notice("error", "Encrypted 1, decrypted 1")
	expect_contains(last_notice().content, "No identities in " .. IDENTITIES .. ", skipped 1", "notification")
end

tests["passphrase-protected identity hides ui while decrypting"] = function()
	local keys = { [IDENTITIES .. "/me"] = file(mock.encrypted({ "pass:pw" }, "K1\n")) }
	run({ files = { ["a.age"] = file(mock.encrypted({ "key:K1" }, "x")) }, hovered = "a.age", keys = keys })
	expect_equal(age_calls()[1].hidden, true, "age runs with ui hidden")
	expect_equal(content("a"), "x", "decrypted")
	expect_ui_restored()
end

tests["key mode doesn't prompt for a passphrase"] = function()
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt" })
	expect_equal(#mock.input_calls, 0, "input prompts")
	expect_equal(age_calls()[1].env.AGE_PASSPHRASE, nil, "AGE_PASSPHRASE")
end

-- Passphrase mode

tests["passphrase encrypt asks twice and uses batchpass"] = function()
	passphrase_run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", input_replies = confirmed("pw") })
	expect_equal(#mock.input_calls, 2, "input prompts")
	expect_equal(mock.input_calls[1].obscure, true, "input obscured")
	local call = age_calls()[1]
	expect_equal(flag_values(call.args, "-j"), "batchpass", "plugin")
	expect_equal(call.env.AGE_PASSPHRASE, "pw", "AGE_PASSPHRASE")
	expect_equal(content("a.txt.age"), mock.encrypted({ "pass:pw" }, "a"), "encrypted content")
end

tests["passphrase mode ignores recipients and identities"] = function()
	passphrase_run({
		files = { ["a.txt"] = file("a"), ["b.age"] = file(mock.encrypted({ "pass:pw" }, "b")) },
		selected = { "a.txt", "b.age" },
		keys = {},
		input_replies = confirmed("pw"),
	})
	expect_equal(listing(), "a.txt a.txt.age b b.age", "listing")
	expect_equal(fzf_called(), nil, "fzf")
	for _, call in ipairs(age_calls()) do
		expect_equal(flag_values(call.args, "-R") .. flag_values(call.args, "-i"), "", "key flags")
	end
	expect_notice("info", "Encrypted 1, decrypted 1")
end

tests["passphrase decrypt-only asks once"] = function()
	passphrase_run({
		files = { ["a.age"] = file(mock.encrypted({ "pass:pw" }, "x")) },
		hovered = "a.age",
		input_replies = once("pw"),
	})
	expect_equal(#mock.input_calls, 1, "input prompts")
	expect_equal(content("a"), "x", "decrypted")
end

tests["passphrase is asked once for the whole batch"] = function()
	passphrase_run({
		files = { ["a.txt"] = file("a"), ["b.txt"] = file("b"), ["c.txt"] = file("c") },
		selected = { "a.txt", "b.txt", "c.txt" },
		input_replies = confirmed("pw"),
	})
	expect_equal(#mock.input_calls, 2, "input prompts")
	expect_equal(#age_calls(), 3, "age runs")
end

tests["mismatched confirmation writes nothing"] = function()
	passphrase_run({
		files = { ["a.txt"] = file("a") },
		hovered = "a.txt",
		input_replies = { { value = "pw", event = 1 }, { value = "typo", event = 1 } },
	})
	expect_equal(#age_calls(), 0, "age runs")
	expect_notice("error", "Passphrases don't match")
end

tests["cancelled passphrase writes nothing and stays quiet"] = function()
	passphrase_run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", input_replies = { { event = 2 } } })
	expect_equal(#age_calls(), 0, "age runs")
	expect_equal(#mock.notified, 0, "notifications")
end

tests["cancelled confirmation writes nothing"] = function()
	passphrase_run({
		files = { ["a.txt"] = file("a") },
		hovered = "a.txt",
		input_replies = { { value = "pw", event = 1 }, { event = 2 } },
	})
	expect_equal(#age_calls(), 0, "age runs")
end

tests["empty passphrase is treated as cancel"] = function()
	passphrase_run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", input_replies = once("") })
	expect_equal(#age_calls(), 0, "age runs")
	expect_equal(#mock.input_calls, 1, "input prompts")
end

-- Decryption follows the file, not the mode

tests["key mode decrypts a passphrase file with batchpass"] = function()
	run({
		files = { ["a.age"] = file(mock.encrypted({ "pass:pw" }, "x")) },
		hovered = "a.age",
		input_replies = once("pw"),
	})
	expect_equal(#mock.input_calls, 1, "input prompts")
	local call = age_calls()[1]
	expect_equal(flag_values(call.args, "-j"), "batchpass", "plugin")
	expect_equal(flag_values(call.args, "-i"), "", "identities")
	expect_equal(content("a"), "x", "decrypted")
	expect_notice("info", "Encrypted 0, decrypted 1")
end

tests["key mode detects armored passphrase files"] = function()
	run({
		files = { ["a.age"] = file(mock.encrypted({ "pass:pw" }, "x", true)) },
		hovered = "a.age",
		input_replies = once("pw"),
	})
	expect_equal(content("a"), "x", "decrypted")
end

tests["key mode decrypting only passphrase files needs no identities"] = function()
	run({
		files = { ["a.age"] = file(mock.encrypted({ "pass:pw" }, "x")) },
		hovered = "a.age",
		keys = {},
		input_replies = once("pw"),
	})
	expect_equal(content("a"), "x", "decrypted")
end

tests["key mode encrypting with a passphrase file asks once and keeps recipients"] = function()
	run({
		files = { ["a.txt"] = file("a"), ["b.age"] = file(mock.encrypted({ "pass:pw" }, "b")) },
		selected = { "a.txt", "b.age" },
		input_replies = once("pw"),
	})
	expect_equal(#mock.input_calls, 1, "input prompts")
	local encrypt_call = age_calls()[1]
	expect_equal(flag_values(encrypt_call.args, "-R"), RECIPIENTS .. "/me", "recipients")
	expect_equal(encrypt_call.env.AGE_PASSPHRASE, nil, "AGE_PASSPHRASE on encrypt")
	expect_equal(content("a.txt.age"), mock.encrypted({ "key:K1" }, "a"), "encrypted to key")
	expect_notice("info", "Encrypted 1, decrypted 1")
end

tests["passphrase mode decrypts a key file with identities and no prompt"] = function()
	local keys = { [IDENTITIES .. "/me"] = file(mock.encrypted({ "pass:idpw" }, "K1\n")) }
	passphrase_run({
		files = { ["a.age"] = file(mock.encrypted({ "key:K1" }, "x", true)) },
		hovered = "a.age",
		keys = keys,
	})
	expect_equal(#mock.input_calls, 0, "input prompts")
	local call = age_calls()[1]
	expect_equal(flag_values(call.args, "-i"), IDENTITIES .. "/me", "identities")
	expect_equal(flag_values(call.args, "-j"), "", "plugin")
	expect_equal(call.hidden, true, "age runs with ui hidden")
	expect_equal(content("a"), "x", "decrypted")
	expect_ui_restored()
end

tests["passphrase mode encrypts with passphrase and decrypts key files with identities"] = function()
	passphrase_run({
		files = { ["a.txt"] = file("a"), ["b.age"] = file(mock.encrypted({ "key:K1" }, "b")) },
		selected = { "a.txt", "b.age" },
		input_replies = confirmed("pw"),
	})
	expect_equal(#mock.input_calls, 2, "input prompts")
	expect_equal(fzf_called(), nil, "fzf")
	expect_equal(content("a.txt.age"), mock.encrypted({ "pass:pw" }, "a"), "encrypted with passphrase")
	expect_equal(content("b"), "b", "decrypted")
	expect_notice("info", "Encrypted 1, decrypted 1")
end

-- Failures

tests["wrong passphrase reports age's error without boilerplate"] = function()
	passphrase_run({
		files = { ["a.age"] = file(mock.encrypted({ "pass:pw" }, "x")) },
		hovered = "a.age",
		input_replies = once("wrong"),
	})
	expect_equal(listing(), "a.age", "listing")
	expect_notice("error", "incorrect passphrase")
	expect_contains(last_notice().content, W .. "/a.age", "names the file")
	expect_equal(last_notice().content:find("report unexpected", 1, true), nil, "boilerplate stripped")
end

tests["partial output of a failed run is removed"] = function()
	run({
		files = { ["a.age"] = file(mock.encrypted({ "key:K9" }, "x")) },
		hovered = "a.age",
		partial = true,
	})
	expect_equal(listing(), "a.age", "listing")
	expect_notice("error", "no identity matched")
end

tests["one failure doesn't stop the rest of the batch"] = function()
	run({
		files = {
			["bad.age"] = file(mock.encrypted({ "key:K9" }, "x")),
			["good.age"] = file(mock.encrypted({ "key:K1" }, "y")),
			["new.txt"] = file("z"),
		},
		selected = { "bad.age", "good.age", "new.txt" },
	})
	expect_equal(listing(), "bad.age good good.age new.txt new.txt.age", "listing")
	expect_notice("error", "Encrypted 1, decrypted 1")
	expect_contains(last_notice().content, W .. "/bad.age", "names the failed file")
end

-- Configuration

tests["default dirs follow XDG_CONFIG_HOME"] = function()
	local keys = { ["/xdg/age/recipients/x"] = file("K1\n") }
	run({
		files = { ["a.txt"] = file("a") },
		hovered = "a.txt",
		keys = keys,
		env = { HOME = HOME, XDG_CONFIG_HOME = "/xdg" },
	})
	expect_equal(flag_values(age_calls()[1].args, "-R"), "/xdg/age/recipients/x", "recipients")
end

tests["empty XDG_CONFIG_HOME falls back to ~/.config"] = function()
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", env = { HOME = HOME, XDG_CONFIG_HOME = "" } })
	expect_equal(flag_values(age_calls()[1].args, "-R"), RECIPIENTS .. "/me", "recipients")
end

tests["setup overrides dirs and expands ~/"] = function()
	local keys = {
		[HOME .. "/keys/pub/x"] = file("K5\n"),
		[HOME .. "/keys/priv/x"] = file("K5\n"),
	}
	run({
		files = { ["a.txt"] = file("a"), ["b.age"] = file(mock.encrypted({ "key:K5" }, "b")) },
		selected = { "a.txt", "b.age" },
		keys = keys,
		setup = { recipients_dir = "~/keys/pub", identities_dir = "~/keys/priv" },
	})
	local calls = age_calls()
	expect_equal(flag_values(calls[1].args, "-R"), HOME .. "/keys/pub/x", "recipients")
	expect_equal(flag_values(calls[2].args, "-i"), HOME .. "/keys/priv/x", "identities")
	expect_notice("info", "Encrypted 1, decrypted 1")
end

tests["setup with absolute paths keeps them as is"] = function()
	run({
		files = { ["a.txt"] = file("a") },
		hovered = "a.txt",
		keys = { ["/etc/age/r/x"] = file("K1\n") },
		setup = { recipients_dir = "/etc/age/r" },
	})
	expect_equal(flag_values(age_calls()[1].args, "-R"), "/etc/age/r/x", "recipients")
end

tests["setup without options keeps defaults"] = function()
	run({ files = { ["a.txt"] = file("a") }, hovered = "a.txt", setup = {} })
	expect_equal(flag_values(age_calls()[1].args, "-R"), RECIPIENTS .. "/me", "recipients")
end

-- Runner --------------------------------------------------------------------

local names = {}
for name in pairs(tests) do
	names[#names + 1] = name
end
table.sort(names)

local failures = 0
for _, name in ipairs(names) do
	local ok, err = pcall(tests[name])
	if ok then
		print("ok    " .. name)
	else
		failures = failures + 1
		print("FAIL  " .. name .. "\n      " .. tostring(err))
	end
end
print(string.format("\n%d passed, %d failed", #names - failures, failures))
os.exit(failures == 0 and 0 or 1)
