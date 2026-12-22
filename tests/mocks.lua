-- In-memory fakes for Yazi's globals (Url, fs, ya, ui, Command, cx) plus io.open
-- and os.getenv. `age` and `fzf` are simulated; see fake_age for its file format.
-- Tests seed and inspect the fakes through the returned table.

local M = {
	-- path -> { is_dir = boolean?, content = string? }
	entries = {},
	env = {},
	notified = {},
	input_calls = {},
	-- Replies to successive ya.input calls: { value = string?, event = integer }
	input_replies = {},
	-- Every Command run: { program, args, env, cwd, hidden }
	commands = {},
	-- Names fzf "selects"; nil simulates cancelling with Esc.
	fzf_reply = nil,
	fzf_input = nil,
	hidden = 0,
	hide_calls = 0,
	-- Failing age leaves a partial output file behind.
	age_partial_output = false,
	-- Plugin table, passed as `state` to ya.sync callbacks like Yazi does.
	state = nil,
}

M.HEADER = "age-encryption.org/v1\n"
M.ARMOR_HEADER = "-----BEGIN AGE ENCRYPTED FILE-----\n"
local REPORT_LINE = "age: report unexpected or unhelpful errors at https://filippo.io/age/report\n"

-- Url -----------------------------------------------------------------------

local url_meta = {}
url_meta.__index = url_meta
url_meta.__tostring = function(self)
	return self.path
end

local function Url(path)
	return setmetatable({ path = path }, url_meta)
end

-- fs ------------------------------------------------------------------------

local function children(path)
	local result = {}
	for child in pairs(M.entries) do
		if child:match("^(.*)/[^/]+$") == path then
			result[#result + 1] = child
		end
	end
	table.sort(result)
	return result
end

local fs = {}

function fs.cha(url)
	local entry = M.entries[tostring(url)]
	if not entry then
		return nil, "not found"
	end
	return { is_dir = entry.is_dir or false }
end

function fs.read_dir(url)
	local path = tostring(url)
	if not M.entries[path] then
		return nil, "not found"
	end
	local result = {}
	for _, child in ipairs(children(path)) do
		result[#result + 1] = {
			url = Url(child),
			name = child:match("[^/]+$"),
			cha = { is_dir = M.entries[child].is_dir or false },
		}
	end
	return result
end

function fs.remove(kind, url)
	assert(kind == "file", "unexpected remove kind " .. kind)
	M.entries[tostring(url)] = nil
	return true
end

-- io.open / os.getenv -------------------------------------------------------

local function fake_open(path, mode)
	assert(mode == "rb", "unexpected open mode " .. tostring(mode))
	local entry = M.entries[path]
	if not entry or entry.is_dir then
		return nil
	end
	return {
		read = function(_, len)
			return entry.content:sub(1, len)
		end,
		close = function() end,
	}
end

local function fake_getenv(name)
	return M.env[name]
end

-- ya / ui -------------------------------------------------------------------

local ya = {}

function ya.sync(fn)
	return function(...)
		return fn(M.state, ...)
	end
end

function ya.notify(opts)
	M.notified[#M.notified + 1] = opts
end

function ya.input(opts)
	M.input_calls[#M.input_calls + 1] = opts
	local reply = table.remove(M.input_replies, 1) or { value = nil, event = 2 }
	return reply.value, reply.event
end

local ui = {}

function ui.hide()
	-- Yazi throws on a second hide before the first permit is dropped.
	assert(M.hidden == 0, "ui.hide() called while already hidden")
	M.hidden = M.hidden + 1
	M.hide_calls = M.hide_calls + 1
	local dropped = false
	return {
		drop = function()
			assert(not dropped, "permit dropped twice")
			dropped = true
			M.hidden = M.hidden - 1
		end,
	}
end

-- age -----------------------------------------------------------------------
-- Fake encrypted file: HEADER, one stanza line per recipient, "---", then the
-- plaintext. Stanzas are "-> scrypt <passphrase>" or "-> X25519 <key line>";
-- armored files base64 the whole thing like real age. Tests name stanzas by
-- token ("pass:<passphrase>", "key:<line>"). Identity files use the same lines
-- as recipients files, so matching is plain equality.

local STANZA_FOR_TOKEN = { pass = "scrypt", key = "X25519" }
local TOKEN_FOR_STANZA = { scrypt = "pass", X25519 = "key" }
local ARMOR_FOOTER = "-----END AGE ENCRYPTED FILE-----\n"
local BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function base64(data)
	local chars = {}
	for i = 1, #data, 3 do
		local a, b, c = data:byte(i, i + 2)
		local n = (a << 16) | ((b or 0) << 8) | (c or 0)
		for j = 0, 3 do
			if j <= #data - i + 1 then
				local index = ((n >> (18 - 6 * j)) & 63) + 1
				chars[#chars + 1] = BASE64_ALPHABET:sub(index, index)
			else
				chars[#chars + 1] = "="
			end
		end
	end
	return table.concat(chars)
end

local function unbase64(text)
	local bytes, buffer, bit_count = {}, 0, 0
	for char in text:gmatch("[%w+/]") do
		buffer = ((buffer << 6) | (BASE64_ALPHABET:find(char, 1, true) - 1)) & 0xFFFFFF
		bit_count = bit_count + 6
		if bit_count >= 8 then
			bit_count = bit_count - 8
			bytes[#bytes + 1] = string.char((buffer >> bit_count) & 0xFF)
		end
	end
	return table.concat(bytes)
end

local function armor(binary)
	local lines = { M.ARMOR_HEADER }
	local encoded = base64(binary)
	for i = 1, #encoded, 64 do
		lines[#lines + 1] = encoded:sub(i, i + 63) .. "\n"
	end
	lines[#lines + 1] = ARMOR_FOOTER
	return table.concat(lines)
end

local function build_encrypted(tokens, plaintext)
	local stanzas = {}
	for _, token in ipairs(tokens) do
		local kind, value = token:match("^(%a+):(.*)$")
		stanzas[#stanzas + 1] = "-> " .. STANZA_FOR_TOKEN[kind] .. " " .. value .. "\n"
	end
	return M.HEADER .. table.concat(stanzas) .. "---\n" .. plaintext
end

local function key_lines(content)
	local lines = {}
	for line in content:gmatch("[^\n]+") do
		if not line:match("^#") then
			lines[#lines + 1] = line
		end
	end
	return lines
end

-- Returns a set of tokens and the plaintext, or nil if there's no age header.
local function parse_encrypted(content)
	if content:sub(1, #M.ARMOR_HEADER) == M.ARMOR_HEADER then
		local body_end = content:find(ARMOR_FOOTER, 1, true) or #content + 1
		content = unbase64(content:sub(#M.ARMOR_HEADER + 1, body_end - 1))
	end
	if content:sub(1, #M.HEADER) ~= M.HEADER then
		return nil
	end
	local stanzas, plaintext = content:sub(#M.HEADER + 1):match("^(.-)%-%-%-\n(.*)$")
	local tokens = {}
	for kind, value in (stanzas or ""):gmatch("%-> (%S+) ([^\n]*)\n") do
		tokens[TOKEN_FOR_STANZA[kind] .. ":" .. value] = true
	end
	return tokens, plaintext or ""
end

local function has_passphrase_stanza(tokens)
	for token in pairs(tokens) do
		if token:match("^pass:") then
			return true
		end
	end
	return false
end

local function age_fail(target, message)
	if M.age_partial_output and target then
		M.entries[target] = { content = "partial" }
	end
	return {
		status = { success = false, code = 1 },
		stdout = "",
		stderr = "age: error: " .. message .. "\n" .. REPORT_LINE,
	}
end

local function fake_age(cmd)
	local mode, target, input
	local recipient_files, identity_files, batchpass = {}, {}, false
	local args = cmd.args
	local i = 1
	while i <= #args do
		local arg = args[i]
		if arg == "-e" or arg == "-d" then
			mode = arg
		elseif arg == "-R" then
			i = i + 1
			recipient_files[#recipient_files + 1] = args[i]
		elseif arg == "-i" then
			i = i + 1
			identity_files[#identity_files + 1] = args[i]
		elseif arg == "-j" then
			i = i + 1
			batchpass = args[i] == "batchpass"
		elseif arg == "-o" then
			i = i + 1
			target = args[i]
		elseif arg == "--" then
			input = args[i + 1]
			break
		else
			error("fake age: unexpected argument " .. arg)
		end
		i = i + 1
	end
	assert(mode and target and input, "fake age: needs mode, -o and an input after --")

	local source = M.entries[input]
	if not source then
		return age_fail(target, "failed to open input file")
	end
	local passphrase = cmd.envs.AGE_PASSPHRASE

	if mode == "-e" then
		local tokens = {}
		if batchpass then
			tokens[1] = "pass:" .. passphrase
		end
		for _, file in ipairs(recipient_files) do
			for _, line in ipairs(key_lines(M.entries[file].content)) do
				tokens[#tokens + 1] = "key:" .. line
			end
		end
		M.entries[target] = { content = build_encrypted(tokens, source.content) }
		return { status = { success = true, code = 0 }, stdout = "", stderr = "" }
	end

	local tokens, plaintext = parse_encrypted(source.content)
	if not tokens then
		return age_fail(target, "invalid header")
	end
	if batchpass then
		if not has_passphrase_stanza(tokens) then
			return age_fail(target, "batchpass plugin: file is not passphrase-encrypted")
		end
		if not tokens["pass:" .. passphrase] then
			return age_fail(target, "batchpass plugin: incorrect passphrase")
		end
	elseif has_passphrase_stanza(tokens) then
		return age_fail(target, "file is passphrase-encrypted but identities were specified")
	else
		local matched = false
		for _, file in ipairs(identity_files) do
			local content = M.entries[file].content
			-- Passphrase-protected identity: real age would prompt for it on the tty.
			local _, inner = parse_encrypted(content)
			for _, line in ipairs(key_lines(inner or content)) do
				matched = matched or tokens["key:" .. line] == true
			end
		end
		if not matched then
			return age_fail(target, "no identity matched any of the recipients")
		end
	end
	M.entries[target] = { content = plaintext }
	return { status = { success = true, code = 0 }, stdout = "", stderr = "" }
end

-- Command -------------------------------------------------------------------

local cmd_meta = {}
cmd_meta.__index = cmd_meta

function cmd_meta:arg(arg)
	if type(arg) == "table" then
		for _, a in ipairs(arg) do
			self.args[#self.args + 1] = a
		end
	else
		self.args[#self.args + 1] = arg
	end
	return self
end

function cmd_meta:env(key, value)
	self.envs[key] = value
	return self
end

function cmd_meta:cwd(dir)
	self.dir = dir
	return self
end

function cmd_meta:stdin()
	return self
end
cmd_meta.stdout = cmd_meta.stdin
cmd_meta.stderr = cmd_meta.stdin

local function record(cmd)
	M.commands[#M.commands + 1] =
		{ program = cmd.program, args = cmd.args, env = cmd.envs, cwd = cmd.dir, hidden = M.hidden > 0 }
end

function cmd_meta:output()
	record(self)
	assert(self.program == "age", "unexpected output() of " .. self.program)
	return fake_age(self)
end

function cmd_meta:spawn()
	record(self)
	assert(self.program == "fzf", "unexpected spawn() of " .. self.program)
	local stdin = {}
	return {
		write_all = function(_, data)
			stdin[#stdin + 1] = data
			return true
		end,
		flush = function()
			return true
		end,
		wait_with_output = function()
			M.fzf_input = table.concat(stdin)
			if not M.fzf_reply then
				return { status = { success = false, code = 130 }, stdout = "", stderr = "" }
			end
			local stdout = #M.fzf_reply > 0 and table.concat(M.fzf_reply, "\n") .. "\n" or ""
			return { status = { success = true, code = 0 }, stdout = stdout, stderr = "" }
		end,
	}
end

local Command = setmetatable({ PIPED = "piped", INHERIT = "inherit", NULL = "null" }, {
	__call = function(_, program)
		return setmetatable({ program = program, args = {}, envs = {} }, cmd_meta)
	end,
})

-- Lifecycle -----------------------------------------------------------------

--- Sets the fakes as globals; call before loading the plugin.
function M.install()
	_G.Url, _G.fs, _G.ya, _G.ui, _G.Command = Url, fs, ya, ui, Command
	io.open = fake_open
	os.getenv = fake_getenv
end

--- Clears recorded calls and seeds the filesystem and the active tab.
---@param opts { entries: table<string, table>, env: table<string, string>, hovered: string?, selected: string[]?, input_replies: table[]?, fzf_reply: string[]? }
function M.reset(opts)
	M.entries = opts.entries
	M.env = opts.env
	M.notified, M.input_calls, M.commands = {}, {}, {}
	M.input_replies = opts.input_replies or {}
	M.fzf_reply, M.fzf_input = opts.fzf_reply, nil
	M.hidden, M.hide_calls = 0, 0
	M.age_partial_output = false

	-- Selection holds File objects, not Urls (as in Yazi 26).
	local selected = {}
	for _, path in ipairs(opts.selected or {}) do
		selected[#selected + 1] = { url = Url(path) }
	end
	local hovered = opts.hovered and { url = Url(opts.hovered) } or nil
	---@diagnostic disable-next-line: missing-fields
	_G.cx = { active = { selected = selected, current = { hovered = hovered } } }
end

--- Builds fake encrypted content readable by fake age.
---@param tokens string[] e.g. { "key:K1" } or { "pass:secret" }
function M.encrypted(tokens, plaintext, armored)
	local binary = build_encrypted(tokens, plaintext)
	return armored and armor(binary) or binary
end

return M
