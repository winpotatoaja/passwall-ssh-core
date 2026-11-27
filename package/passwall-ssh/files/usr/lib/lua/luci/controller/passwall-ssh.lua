module("luci.controller.passwall-ssh", package.seeall)

function index()
    entry({"admin", "services", "passwall-ssh"}, cbi("passwall-ssh/main"), "Passwall-SSH", 60)
    entry({"admin", "services", "passwall-ssh", "edit"}, cbi("passwall-ssh/edit"), nil).leaf = true
    entry({"admin", "services", "passwall-ssh", "check_ip"}, call("action_check_ip")).leaf = true
    entry({"admin", "services", "passwall-ssh", "check_conn"}, call("action_check_conn"))
    entry({"admin", "services", "passwall-ssh", "check_services"}, call("action_check_services"))
    entry({"admin", "services", "passwall-ssh", "get_log"}, call("action_get_log"))
    entry({"admin", "services", "passwall-ssh", "clear_log"}, call("action_clear_log"))
    entry({"admin", "services", "passwall-ssh", "get_app_info"}, call("action_get_app_info")).leaf = true
    entry({"admin", "services", "passwall-ssh", "get_update_status"}, call("action_get_update_status")).leaf = true
    entry({"admin", "services", "passwall-ssh", "do_app_update"}, call("action_do_app_update")).leaf = true
end

local function read_file(path)
    local f = io.open(path, "r")
    if f then
        local data = f:read("*all"):gsub("%s+", "")
        f:close()
        return data
    end
    return ""
end

local function write_file(path, data)
    local f = io.open(path, "w")
    if f then
        f:write(data)
        f:close()
    end
end

-- ==========================================
-- HELPER: DETEKSI OS & ARSITEKTUR LENGKAP
-- ==========================================
local function get_system_info()
    local sys = require "luci.sys"
    local os_rel = sys.exec("cat /etc/os-release 2>/dev/null") or ""
    local owrt_rel = sys.exec("cat /etc/openwrt_release 2>/dev/null") or ""

    local os_ver = os_rel:match('VERSION_ID="([%d]+)') or ""
    local fw_ver = os_rel:match('VERSION_ID="([^"]+)"') or "Unknown"
    local has_apk = (sys.call("command -v apk >/dev/null 2>&1") == 0)
    
    if os_ver == "" then
        os_ver = has_apk and "25" or "24"
    end
    
    local is_apk = (os_ver == "25") or has_apk
    local pkg_ext = is_apk and "apk" or "ipk"
    
    local arch = owrt_rel:match("DISTRIB_ARCH=['\"]?([^'\"%s\n]+)") or ""
    
    if arch == "" then
        if not is_apk then
            arch = sys.exec("opkg print-architecture 2>/dev/null | grep -vE '(all|noarch)' | sort -n -k 2 -r | head -n 1 | awk '{print $2}'"):gsub("%s+", "")
        else
            arch = sys.exec("apk --print-arch 2>/dev/null"):gsub("%s+", "")
        end
    end
    
    if arch == "" then
        arch = sys.exec("uname -m 2>/dev/null"):gsub("%s+", "")
    end

    if arch == "x86-64" then arch = "x86_64" end

    local cur_ver = ""
    if type(read_file) == "function" then
        cur_ver = read_file("/usr/share/passwall-ssh/version") or ""
    end

    if cur_ver == "" then
        if is_apk then
            local raw = sys.exec("apk info passwall-ssh 2>/dev/null | head -n 1"):gsub("%s+", " ")
            cur_ver = raw:match("passwall%-ssh%-([%d%.%-_r]+)") or ""
        else
            cur_ver = sys.exec("opkg status passwall-ssh 2>/dev/null | grep -i '^Version:' | awk '{print $2}'"):gsub("%s+", "")
            if cur_ver == "" then
                cur_ver = sys.exec("opkg list-installed passwall-ssh 2>/dev/null | awk '{print $3}'"):gsub("%s+", "")
            end
        end
    end

    cur_ver = cur_ver:gsub("^v", ""):gsub("%-r%d+", ""):gsub("%-%d+$", ""):gsub("%s+", "")
    if cur_ver == "" then cur_ver = "Unknown" end

    return {
        os_ver = os_ver,
        fw_ver = fw_ver,
        pkg_ext = pkg_ext,
        arch = arch,
        cur_ver = cur_ver
    }
end

function action_get_app_info()
    local info = get_system_info()
    local resp = {
        arch = info.arch,
        version = info.cur_ver,
        os_ver = info.os_ver,
        fw_ver = info.fw_ver
    }
    luci.http.prepare_content("application/json")
    luci.http.write_json(resp)
end

-- ==========================================
-- BACA CACHE UPDATE & AUTO-CHECK DENGAN NOTIF
-- ==========================================
function action_get_update_status()
    luci.http.header("Cache-Control", "no-cache, no-store, must-revalidate")
    luci.http.prepare_content("application/json")
    luci.http.write_json({ has_update = false, managed_by_package_feed = true })
end

function do_background_update_check()
    -- Automatic in-app updates are disabled until coordinated app/core releases exist.
end

function action_do_app_update()
    luci.http.prepare_content("application/json")
    luci.http.write_json({
        status = "error",
        message = "Pembaruan otomatis belum tersedia. Pasang paket Passwall-SSH, passwall-ssh-core, dan libssh2 dari satu rilis yang sama."
    })
end

function action_get_log()
    local logfile = "/tmp/etc/passwall-ssh.log" 
    local f = io.open(logfile, "r")
    if f then
        local data = f:read("*all")
        f:close()
        luci.http.prepare_content("text/plain")
        luci.http.write(data)
    else
        luci.http.prepare_content("text/plain")
        luci.http.write("Loading...")
    end
end

function action_check_ip()
    local sys = require "luci.sys"
    local json = require "luci.jsonc"
    
    local ip_raw = sys.exec("curl --interface tun0 -s -m 3 http://ip-api.com/json/?fields=status,country,countryCode,isp,query")
    local data = json.parse(ip_raw) or {}

    if data.status ~= "success" then
        data = { flag = "unknown", ip = "Offline", country = "Offline", isp = "Offline" }
    else
        data.ip = data.query
        data.flag = string.lower(data.countryCode)
    end

    luci.http.prepare_content("application/json")
    luci.http.write_json(data)
end

function action_clear_log()
    local sys = require "luci.sys"
    sys.exec("echo '' > /tmp/etc/passwall-ssh.log")
    luci.http.prepare_content("text/plain")
    luci.http.write("OK")
end
