--- @since 26.5.6
-- Encrypt/decrypt selected (or hovered) files with age.
--   plugin age              recipients from recipients_dir (fzf pick if several),
--                           decrypts with every file in identities_dir
--   plugin age passphrase   passphrase (asked once per batch, via age-plugin-batchpass)
-- Files already age-encrypted (by header) are decrypted, the rest encrypted.

local MAX_SUFFIX = 10000

local function expand_home(path)
	return (path:gsub("^~/", os.getenv("HOME") .. "/"))
end

local function default_dir(name)
	local config_home = os.getenv("XDG_CONFIG_HOME")
	if not config_home or config_home == "" then
		config_home = os.getenv("HOME") .. "/.config"
	end
	return config_home .. "/age/" .. name
end

local get_config = ya.sync(function(state)
	return state.recipients_dir or default_dir("recipients"), state.identities_dir or default_dir("identities")
end)

local function notify(content, level)
	ya.notify({ title = "age", content = content, level = level or "info", timeout = 5 })
end

local get_paths = ya.sync(function()
	local tab = cx.active
	local list = {}
	for _, file in pairs(tab.selected) do
		list[#list + 1] = tostring(file.url)
	end
	if #list == 0 and tab.current.hovered then
		list[1] = tostring(tab.current.hovered.url)
	end
	return list
end)

local function is_age_file(path)
	local f = io.open(path, "rb")
	if not f then
		return false
	end
	local head = f:read(34) or ""
	f:close()
	return head:sub(1, 22) == "age-encryption.org/v1\n" or head == "-----BEGIN AGE ENCRYPTED FILE-----"
end

local function exists(path)
	return fs.cha(Url(path)) ~= nil
end

-- foo.txt -> foo.txt.age, then foo.txt_1.age, foo.txt_2.age, ...
local function encrypted_name(path)
	if not exists(path .. ".age") then
		return path .. ".age"
	end
	for i = 1, MAX_SUFFIX do
		local candidate = string.format("%s_%d.age", path, i)
		if not exists(candidate) then
			return candidate
		end
	end
	return nil
end

-- foo.txt.age -> foo.txt, then foo_1.txt, foo_2.txt, ...
local function decrypted_name(path)
	local base = path:gsub("%.age$", "")
	local dir, name = base:match("^(.-)([^/]*)$")
	-- Leading dot of a dotfile isn't an extension separator.
	local stem, ext = name:match("^(.+)(%.[^.]+)$")
	if not stem then
		stem, ext = name, ""
	end
	if not exists(base) then
		return base
	end
	for i = 1, MAX_SUFFIX do
		local candidate = string.format("%s%s_%d%s", dir, stem, i, ext)
		if not exists(candidate) then
			return candidate
		end
	end
	return nil
end

local function list_files(dir)
	local files = fs.read_dir(Url(dir), {}) or {}
	local list = {}
	for _, file in ipairs(files) do
		if not file.cha.is_dir then
			list[#list + 1] = file.name
		end
	end
	table.sort(list)
	return list
end

-- Returns chosen recipient file paths, or nil if cancelled.
local function pick_recipients(dir)
	local names = list_files(dir)
	if #names == 0 then
		return nil, "No recipients in " .. dir
	end
	if #names == 1 then
		return { dir .. "/" .. names[1] }
	end

	local permit = ui.hide()
	local child, err = Command("fzf")
		:arg({ "--multi", "--reverse", "--prompt", "recipient> ", "--preview", "cat {}" })
		:cwd(dir)
		-- Preview runs via $SHELL; skip interactive shell startup cost and noise.
		:env("SHELL", "sh")
		:stdin(Command.PIPED)
		:stdout(Command.PIPED)
		:stderr(Command.INHERIT)
		:spawn()
	if not child then
		permit:drop()
		return nil, "Failed to run fzf: " .. tostring(err)
	end
	child:write_all(table.concat(names, "\n") .. "\n")
	child:flush()
	local output = child:wait_with_output()
	permit:drop()
	if not output or not output.status.success then
		return nil
	end

	local picked = {}
	for line in output.stdout:gmatch("[^\n]+") do
		picked[#picked + 1] = dir .. "/" .. line
	end
	if #picked == 0 then
		return nil
	end
	return picked
end

local function ask_passphrase(confirm)
	local pos = { "top-center", y = 3, w = 40 }
	local value, event = ya.input({ title = "Passphrase:", obscure = true, pos = pos })
	if event ~= 1 or not value or value == "" then
		return nil
	end
	if confirm then
		local again, again_event = ya.input({ title = "Confirm passphrase:", obscure = true, pos = pos })
		if again_event ~= 1 then
			return nil
		end
		if again ~= value then
			return nil, "Passphrases don't match"
		end
	end
	return value
end

local function run_age(args, passphrase)
	local cmd = Command("age"):arg(args):stdout(Command.PIPED):stderr(Command.PIPED)
	if passphrase then
		cmd = cmd:env("AGE_PASSPHRASE", passphrase)
	end
	local output, err = cmd:output()
	if not output then
		return false, tostring(err)
	end
	if not output.status.success then
		local message = output.stderr:gsub("\nage: report unexpected[^\n]*", ""):gsub("%s+$", "")
		return false, message
	end
	return true
end

local function process(path, target, args, passphrase)
	if not target then
		return false, string.format("%s: no free name after %d attempts", path, MAX_SUFFIX)
	end
	local full_args = { table.unpack(args) }
	for _, arg in ipairs({ "-o", target, "--", path }) do
		full_args[#full_args + 1] = arg
	end
	local ok, err = run_age(full_args, passphrase)
	if not ok then
		-- Target name was free before we started, so any leftover is ours.
		if exists(target) then
			fs.remove("file", Url(target))
		end
		return false, string.format("%s: %s", path, err)
	end
	return true
end

return {
	setup = function(state, opts)
		opts = opts or {}
		state.recipients_dir = opts.recipients_dir and expand_home(opts.recipients_dir)
		state.identities_dir = opts.identities_dir and expand_home(opts.identities_dir)
	end,

	entry = function(_, job)
		local use_passphrase = job.args[1] == "passphrase"
		local paths = get_paths()
		if #paths == 0 then
			return
		end

		local to_encrypt, to_decrypt = {}, {}
		for _, path in ipairs(paths) do
			local cha = fs.cha(Url(path), true)
			if cha and not cha.is_dir then
				if is_age_file(path) then
					to_decrypt[#to_decrypt + 1] = path
				else
					to_encrypt[#to_encrypt + 1] = path
				end
			end
		end
		if #to_encrypt + #to_decrypt == 0 then
			notify("No regular files selected", "warn")
			return
		end

		local enc_args, dec_args, passphrase
		-- Passphrase-protected identity files make age prompt on the tty.
		local needs_tty = false
		if use_passphrase then
			local err
			passphrase, err = ask_passphrase(#to_encrypt > 0)
			if not passphrase then
				if err then
					notify(err, "error")
				end
				return
			end
			enc_args = { "-e", "-j", "batchpass" }
			dec_args = { "-d", "-j", "batchpass" }
		else
			local recipients_dir, identities_dir = get_config()
			if #to_encrypt > 0 then
				local recipients, err = pick_recipients(recipients_dir)
				if not recipients then
					if err then
						notify(err, "error")
					end
					return
				end
				enc_args = { "-e" }
				for _, file in ipairs(recipients) do
					enc_args[#enc_args + 1] = "-R"
					enc_args[#enc_args + 1] = file
				end
			end
			if #to_decrypt > 0 then
				local identities = list_files(identities_dir)
				if #identities == 0 then
					notify("No identities in " .. identities_dir, "error")
					return
				end
				dec_args = { "-d" }
				for _, name in ipairs(identities) do
					local identity = identities_dir .. "/" .. name
					dec_args[#dec_args + 1] = "-i"
					dec_args[#dec_args + 1] = identity
					needs_tty = needs_tty or is_age_file(identity)
				end
			end
		end

		local errors, encrypted, decrypted = {}, 0, 0
		for _, path in ipairs(to_encrypt) do
			local ok, err = process(path, encrypted_name(path), enc_args, passphrase)
			if ok then
				encrypted = encrypted + 1
			else
				errors[#errors + 1] = err
			end
		end
		local permit = (needs_tty and #to_decrypt > 0) and ui.hide() or nil
		for _, path in ipairs(to_decrypt) do
			local ok, err = process(path, decrypted_name(path), dec_args, passphrase)
			if ok then
				decrypted = decrypted + 1
			else
				errors[#errors + 1] = err
			end
		end
		if permit then
			permit:drop()
		end

		local summary = string.format("Encrypted %d, decrypted %d", encrypted, decrypted)
		if #errors > 0 then
			notify(summary .. "\n" .. table.concat(errors, "\n"), "error")
		else
			notify(summary)
		end
	end,
}
