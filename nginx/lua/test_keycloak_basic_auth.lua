#!/usr/bin/env lua
--
-- test_keycloak_basic_auth.lua -- regression tests for the access_by_lua block in
--   nginx_auth_keycloak_basic.conf (NGINX_KEYCLOAK_BASIC_AUTH=true) and for the
--   identity header handling in nginx_auth_helpers.lua
--
-- Runs the Lua from nginx_auth_keycloak_basic.conf against stubbed ngx and
-- resty.http objects and a fake Keycloak, and checks that:
--
--   - client-supplied X-Forwarded-User/Groups/Roles never reach the upstream,
--     on any path, including a cache hit and a rejected request
--   - group/role requirements and RBAC are applied on every path that lets a
--     request through: uncached bearer token, cached bearer token, refresh
--     token cookie, and HTTP Basic (password grant)
--   - a refresh cookie is only issued when the request is authorized
--   - Basic credentials whose base64 encoding contains '+' or '/' are accepted
--
-- Usage (from nginx/lua/):
--   lua test_keycloak_basic_auth.lua
--
-- Requires lua 5.1+ or luajit. Does not require nginx or OpenResty.

local script_dir = (debug.getinfo(1, "S").source:match("@?(.*/)" ) or "./")
local nginx_dir = script_dir .. "../"

local function read_file(path)
    local f = io.open(path, "r")
    if not f then
        io.stderr:write("ERROR: could not open " .. path .. "\n")
        os.exit(1)
    end
    local content = f:read("*a")
    f:close()
    return content
end

local conf = read_file(nginx_dir .. "nginx_auth_keycloak_basic.conf")
local access_lua = conf:match("^%s*access_by_lua_block%s*{(.*)}%s*$")
if not access_lua then
    io.stderr:write("ERROR: could not extract access_by_lua_block from nginx_auth_keycloak_basic.conf\n")
    os.exit(1)
end

-- ---------------------------------------------------------------------------
-- Helpers for the stubs
-- ---------------------------------------------------------------------------
local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function b64encode(data)
    local out = {}
    for i = 1, #data, 3 do
        local a, b, c = data:byte(i, i + 2)
        local n = a * 65536 + (b or 0) * 256 + (c or 0)
        local c1 = math.floor(n / 262144) % 64
        local c2 = math.floor(n / 4096) % 64
        local c3 = math.floor(n / 64) % 64
        local c4 = n % 64
        out[#out + 1] = B64:sub(c1 + 1, c1 + 1) .. B64:sub(c2 + 1, c2 + 1) ..
            (b and B64:sub(c3 + 1, c3 + 1) or "=") .. (c and B64:sub(c4 + 1, c4 + 1) or "=")
    end
    return table.concat(out)
end

-- standard-alphabet decode, returning nil on invalid input like ngx.decode_base64
local function b64decode(data)
    if #data % 4 ~= 0 or data:find("[^%w%+/=]") or data:find("=[^=]") then
        return nil
    end
    local out = {}
    for i = 1, #data, 4 do
        local n, pad = 0, 0
        for j = i, i + 3 do
            local ch = data:sub(j, j)
            local v = 0
            if ch == "=" then pad = pad + 1 else v = B64:find(ch, 1, true) - 1 end
            n = n * 64 + v
        end
        local bytes = string.char(math.floor(n / 65536) % 256, math.floor(n / 256) % 256, n % 256)
        out[#out + 1] = bytes:sub(1, 3 - pad)
    end
    return table.concat(out)
end

local function deepcopy(v)
    if type(v) ~= "table" then return v end
    local t = {}
    for k, x in pairs(v) do t[k] = deepcopy(x) end
    return t
end

-- cjson.safe stand-in: the module only round-trips values through it (cache
-- entries, token endpoint responses), so keep deep copies in a registry
local json_registry, json_count = {}, 0
package.loaded["cjson.safe"] = {
    encode = function(v)
        json_count = json_count + 1
        local key = "json#" .. json_count
        json_registry[key] = deepcopy(v)
        return key
    end,
    decode = function(s)
        if s and json_registry[s] then return deepcopy(json_registry[s]) end
        return nil, "invalid json"
    end,
}
local json = package.loaded["cjson.safe"]

-- environment seen by os.getenv (the Lua block and the helper module read it)
local ENV = {}
os.getenv = function(name) return ENV[name] end

-- ---------------------------------------------------------------------------
-- ngx stub
-- ---------------------------------------------------------------------------
local NOW = 1000000
local token_cache = {}
local req_headers = {}

ngx = {
    HTTP_OK = 200, HTTP_UNAUTHORIZED = 401, HTTP_FORBIDDEN = 403, HTTP_INTERNAL_SERVER_ERROR = 500,
    INFO = 6, DEBUG = 8, WARN = 4, ERR = 3,
    log = function() end,
    time = function() return NOW end,
    now = function() return NOW end,
    -- ngx.exit aborts the handler in the access phase; model that with error()
    exit = function(code) error({ exit = code }, 0) end,
    decode_base64 = b64decode,
    encode_args = function(t) return t end,
    escape_uri = function(s) return s end,
    unescape_uri = function(s)
        return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
    end,
    shared = {
        token_cache = {
            get = function(_, k)
                local e = token_cache[k]
                if e and e.exp > NOW then return e.value end
                return nil
            end,
            set = function(_, k, v, ttl) token_cache[k] = { value = v, exp = NOW + ttl } end,
        },
    },
    re = {
        -- only the environment variable checks in init() need real answers;
        -- role expansion (uri_role_mappings) is not under test here
        match = function(s, p)
            if s == nil then return nil end
            if p == "^(1|true|yes|on)$" then
                local l = s:lower()
                return (l == "1" or l == "true" or l == "yes" or l == "on") and { s } or nil
            end
            if p == "^true$" then return s == "true" and { s } or nil end
            return nil
        end,
        -- the test replaces path_role_envs with a rule that is also a valid Lua pattern
        find = function(s, p) return s:find(p) end,
    },
    req = {
        set_header = function(k, v) req_headers[k] = v end,
        clear_header = function(k) req_headers[k] = nil end,
    },
    header = {},
    var = {},
    status = 200,
}

-- ---------------------------------------------------------------------------
-- Fake Keycloak behind a resty.http stub
-- ---------------------------------------------------------------------------
local USERS = {
    -- "p>>>???" base64-encodes with both '+' and '/'
    alice = { password = "p>>>???", roles = { "admin" }, groups = { "staff" } },
    bob   = { password = "bobpw",   roles = { "read_access" }, groups = {} },
}
local access_tokens, refresh_tokens = {}, {}
local token_seq = 0
local introspections = 0

local function issue_tokens(user)
    token_seq = token_seq + 1
    local at, rt = "AT" .. token_seq, "RT" .. token_seq
    access_tokens[at] = user
    refresh_tokens[rt] = user
    return at, rt
end

package.loaded["resty.http"] = {
    new = function()
        return {
            set_keepalive = function() end,
            request_uri = function(_, url, opts)
                local body = opts.body
                if url:find("/token/introspect$") then
                    introspections = introspections + 1
                    local user = access_tokens[body.token]
                    if not user then
                        return { status = 200, body = json.encode({ active = false }) }
                    end
                    return { status = 200, body = json.encode({
                        active = true,
                        preferred_username = user,
                        groups = USERS[user].groups,
                        realm_access = { roles = USERS[user].roles },
                        exp = NOW + 300,
                    }) }
                elseif body.grant_type == "password" then
                    local u = USERS[body.username]
                    if not u or u.password ~= body.password then
                        return { status = 401, body = json.encode({ error = "invalid_grant" }) }
                    end
                    local at, rt = issue_tokens(body.username)
                    return { status = 200, body = json.encode({ access_token = at, refresh_token = rt }) }
                elseif body.grant_type == "refresh_token" then
                    local user = refresh_tokens[body.refresh_token]
                    if not user then
                        return { status = 400, body = json.encode({ error = "invalid_grant" }) }
                    end
                    local at, rt = issue_tokens(user)
                    return { status = 200, body = json.encode({ access_token = at, refresh_token = rt }) }
                end
                return nil, "unexpected request"
            end,
        }
    end,
}

-- ---------------------------------------------------------------------------
-- Load the helper module and configure it
-- ---------------------------------------------------------------------------
package.path = script_dir .. "?.lua;" .. package.path
local ok, helpers = pcall(require, "nginx_auth_helpers")
if not ok then
    io.stderr:write("ERROR: could not load nginx_auth_helpers.lua\n  " .. tostring(helpers) .. "\n")
    os.exit(1)
end
if not helpers._path_role_envs then
    io.stderr:write("ERROR: _path_role_envs not exported by nginx_auth_helpers.lua\n")
    os.exit(1)
end

ENV = {
    KEYCLOAK_AUTH_URL = "https://keycloak.example.org",
    KEYCLOAK_AUTH_REALM = "realm",
    KEYCLOAK_CLIENT_ID = "client",
    KEYCLOAK_CLIENT_SECRET = "secret",
    ROLE_BASED_ACCESS = "true",
    ROLE_ADMIN = "admin",
    ROLE_READ_ACCESS = "read_access",
}

-- Replace the real RBAC rules with one admin-only test rule. The real rules are
-- PCRE (covered by the other test scripts); this test is about the auth flow.
local rules = helpers._path_role_envs
for i = #rules, 1, -1 do rules[i] = nil end
rules[1] = { pattern = "^/restricted", roles = { "ROLE_ADMIN" } }

helpers.init()

local chunk, load_err = (loadstring or load)(access_lua, "nginx_auth_keycloak_basic.conf")
if not chunk then
    io.stderr:write("ERROR: could not compile access_by_lua_block: " .. tostring(load_err) .. "\n")
    os.exit(1)
end

-- run one request; returns status, upstream request headers, response headers
local function request(uri, headers, refresh_cookie)
    req_headers = {}
    for k, v in pairs(headers or {}) do req_headers[k] = v end
    ngx.header = {}
    ngx.status = 200
    ngx.var = {
        request_uri = uri,
        http_authorization = req_headers["Authorization"],
        cookie_REFRESH_TOKEN = refresh_cookie,
    }
    local ran, err = pcall(chunk)
    local status = 200
    if not ran then
        if type(err) == "table" and err.exit then
            status = err.exit
        else
            error(err)
        end
    end
    return status, req_headers, ngx.header
end

-- ---------------------------------------------------------------------------
-- Test runner
-- ---------------------------------------------------------------------------
local pass, fail = 0, 0

local function check(label, got, want)
    if got == want then
        io.write(string.format("[PASS] %s\n", label))
        pass = pass + 1
    else
        io.write(string.format("[FAIL] %s\n         got  %s\n         want %s\n", label, tostring(got), tostring(want)))
        fail = fail + 1
    end
end

local SPOOF = {
    ["X-Forwarded-User"] = "mallory",
    ["X-Forwarded-Groups"] = "staff",
    ["X-Forwarded-Roles"] = "admin",
}
local function with_spoof(extra)
    local h = deepcopy(SPOOF)
    for k, v in pairs(extra or {}) do h[k] = v end
    return h
end
local function basic(user, password)
    return "Basic " .. b64encode(user .. ":" .. password)
end

-- ---------------------------------------------------------------------------
-- Test cases
-- ---------------------------------------------------------------------------
local status, h, rh

print("=== HTTP Basic (password grant) ===")
local alice_basic = basic("alice", USERS.alice.password)
check("test credentials encode with '+' and '/'", alice_basic:find("+", 1, true) ~= nil and alice_basic:find("/", 7, true) ~= nil, true)
status, h, rh = request("/restricted", with_spoof({ Authorization = alice_basic }))
check("alice /restricted allowed", status, 200)
check("alice user header", h["X-Forwarded-User"], "alice")
check("alice groups header", h["X-Forwarded-Groups"], "staff")
check("alice refresh cookie issued", rh["Set-Cookie"] ~= nil, true)
status, h, rh = request("/restricted", with_spoof({ Authorization = basic("bob", "bobpw") }))
check("bob /restricted forbidden", status, 403)
check("no refresh cookie when forbidden", rh["Set-Cookie"], nil)
status, h = request("/other", with_spoof({ Authorization = basic("bob", "bobpw") }))
check("bob /other allowed", status, 200)
check("bob roles not spoofed", h["X-Forwarded-Roles"], "read_access")
check("bob groups spoof removed", h["X-Forwarded-Groups"], nil)
status = request("/other", { Authorization = basic("alice", "wrong") })
check("wrong password rejected", status, 401)

print()
print("=== bearer token ===")
local bob_at = issue_tokens("bob")
status = request("/restricted", with_spoof({ Authorization = "Bearer " .. bob_at }))
check("uncached bearer: bob /restricted forbidden", status, 403)
status, h = request("/other", with_spoof({ Authorization = "Bearer " .. bob_at }))
check("bearer: bob /other allowed", status, 200)
check("bearer: user header", h["X-Forwarded-User"], "bob")
check("bearer: roles not spoofed", h["X-Forwarded-Roles"], "read_access")
check("bearer: groups spoof removed", h["X-Forwarded-Groups"], nil)
check("bearer: token forwarded", h["Authorization"], "Bearer " .. bob_at)

print()
print("=== cached bearer token ===")
local before = introspections
status, h = request("/other", with_spoof({ Authorization = "Bearer " .. bob_at }))
check("cache hit allowed", status, 200)
check("cache hit skips introspection", introspections, before)
check("cache hit: user header", h["X-Forwarded-User"], "bob")
check("cache hit: roles not spoofed", h["X-Forwarded-Roles"], "read_access")
check("cache hit: groups spoof removed", h["X-Forwarded-Groups"], nil)
status = request("/restricted", with_spoof({ Authorization = "Bearer " .. bob_at }))
check("cache hit: bob /restricted forbidden", status, 403)
status = request("/RESTRICTED/./x", with_spoof({ Authorization = "Bearer " .. bob_at }))
check("cache hit: bob /RESTRICTED/./x forbidden", status, 403)
ENV.NGINX_REQUIRE_GROUP = "staff"
status = request("/other", { Authorization = "Bearer " .. bob_at })
check("cache hit: NGINX_REQUIRE_GROUP enforced", status, 403)
ENV.NGINX_REQUIRE_GROUP = nil

print()
print("=== expired token ===")
NOW = NOW + 301
access_tokens[bob_at] = nil
status, h, rh = request("/other", with_spoof({ Authorization = "Bearer " .. bob_at }))
check("expired token with no other credentials rejected", status, 401)
check("rejection sends Basic challenge", rh["WWW-Authenticate"] ~= nil, true)
check("rejection: spoofed user removed", h["X-Forwarded-User"], nil)
check("rejection: spoofed roles removed", h["X-Forwarded-Roles"], nil)
check("rejection: spoofed groups removed", h["X-Forwarded-Groups"], nil)

print()
print("=== refresh token cookie ===")
local _, bob_rt = issue_tokens("bob")
status = request("/restricted", with_spoof(), bob_rt)
check("refresh: bob /restricted forbidden", status, 403)
local _, bob_rt2 = issue_tokens("bob")
status, h, rh = request("/other", with_spoof(), bob_rt2)
check("refresh: bob /other allowed", status, 200)
check("refresh: user header", h["X-Forwarded-User"], "bob")
check("refresh: roles not spoofed", h["X-Forwarded-Roles"], "read_access")
check("refresh: groups spoof removed", h["X-Forwarded-Groups"], nil)
check("refresh: new access token forwarded", (h["Authorization"] or ""):find("^Bearer AT") ~= nil, true)
check("refresh: rotated cookie issued", rh["Set-Cookie"] ~= nil, true)
status = request("/other", with_spoof(), "bogus")
check("refresh: invalid cookie rejected", status, 401)

print()
print("==============================")
print(string.format("PASSED: %d", pass))
print(string.format("FAILED: %d", fail))
print("==============================")
os.exit(fail > 0 and 1 or 0)
