module("luci.controller.passwall-ssh", package.seeall)

function index()
    entry({"admin", "services", "passwall-ssh"}, cbi("passwall-ssh/main", {
        hideapplybtn = true,
        hidesavebtn = true
    }), "Passwall-SSH", 60)
    entry({"admin", "services", "passwall-ssh", "edit"}, cbi("passwall-ssh/edit"), nil).leaf = true
    entry({"admin", "services", "passwall-ssh", "check_ip"}, call("action_check_ip")).leaf = true
    entry({"admin", "services", "passwall-ssh", "check_conn"}, call("action_check_conn")).leaf = true
    entry({"admin", "services", "passwall-ssh", "check_services"}, call("action_check_services")).leaf = true
    entry({"admin", "services", "passwall-ssh", "get_log"}, call("action_get_log")).leaf = true
    entry({"admin", "services", "passwall-ssh", "clear_log"}, call("action_clear_log")).leaf = true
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
    -- Coordinated app/core updates will be published as package-feed releases.
end

function action_do_app_update()
    luci.http.prepare_content("application/json")
    luci.http.write_json({
        status = "error",
        message = "Pembaruan otomatis belum tersedia. Pasang paket Passwall-SSH, passwall-ssh-core, dan libssh2 dari satu rilis yang sama."
    })
end

function action_check_services()
    local sys = require "luci.sys"
    local uci = require "luci.model.uci".cursor()

    local active_mode = uci:get("passwall-ssh", "main", "transport_mode") or "ssh"
    local active_profile = "No Profile"
    if active_mode == "slowdns" then
        active_profile = "SlowDNS"
    else
        local active_profile_id = uci:get("passwall-ssh", "main", "selected_profile")
        if active_profile_id and active_profile_id ~= "" then
            active_profile = uci:get("passwall-ssh", active_profile_id, "alias") or active_profile_id
        end
    end

    sys.exec("mkdir -p /tmp/state/passwall-ssh")
    local core_pid = sys.exec("pidof passwall-ssh-core 2>/dev/null | awk '{print $1}'"):gsub("%s+", "")
    local tun_pid = sys.exec("pidof badvpn-tun2socks 2>/dev/null | awk '{print $1}'"):gsub("%s+", "")
    local iface = "tun0"
    local iface_up = sys.call("ip link show tun0 >/dev/null 2>&1") == 0
    local core = (core_pid ~= "" and tun_pid ~= "" and iface_up) and "1" or "0"
    local service_state = read_file("/tmp/etc/passwall-ssh.state")
    if service_state == "" then service_state = "STOPPED" end
    local rx, tx, start_time = "0", "0", "0"

    if core == "1" then
        local cur_rx = read_file("/sys/class/net/" .. iface .. "/statistics/rx_bytes")
        local cur_tx = read_file("/sys/class/net/" .. iface .. "/statistics/tx_bytes")
        if cur_rx ~= "" then rx = cur_rx end
        if cur_tx ~= "" then tx = cur_tx end
        write_file("/tmp/state/passwall-ssh/current_rx", rx)
        write_file("/tmp/state/passwall-ssh/current_tx", tx)

        start_time = sys.exec("stat -c %Y /proc/" .. core_pid .. " 2>/dev/null"):gsub("%s+", "")
        if start_time == "" or not tonumber(start_time) then
            local cmd = "awk -v btime=$(awk '/btime/ {print $2}' /proc/stat) '{print btime + int($22 / 100)}' /proc/" .. core_pid .. "/stat 2>/dev/null"
            start_time = sys.exec(cmd):gsub("%s+", "")
        end
        if start_time == "" or not tonumber(start_time) then start_time = "0" end

        if start_time ~= "0" and tonumber(start_time) then
            local current_duration = os.time() - tonumber(start_time)
            if current_duration < 0 then current_duration = 0 end
            write_file("/tmp/state/passwall-ssh/current_conn", tostring(current_duration))
        end
    else
        local check_rx = read_file("/tmp/state/passwall-ssh/current_rx")
        if check_rx ~= "" and check_rx ~= "0" then
            local check_tx = read_file("/tmp/state/passwall-ssh/current_tx")
            local check_conn = read_file("/tmp/state/passwall-ssh/current_conn")
            write_file("/usr/share/passwall-ssh/last_rx", check_rx)
            write_file("/usr/share/passwall-ssh/last_tx", check_tx)
            write_file("/usr/share/passwall-ssh/last_conn", check_conn)
            os.remove("/tmp/state/passwall-ssh/current_rx")
            os.remove("/tmp/state/passwall-ssh/current_tx")
            os.remove("/tmp/state/passwall-ssh/current_conn")
        end
    end

    local last_rx = read_file("/usr/share/passwall-ssh/last_rx")
    local last_tx = read_file("/usr/share/passwall-ssh/last_tx")
    local last_conn = read_file("/usr/share/passwall-ssh/last_conn")
    if last_rx == "" then last_rx = "0" end
    if last_tx == "" then last_tx = "0" end
    if last_conn == "" then last_conn = "0" end

    local function get_local_ip_info(sys)
        local route_out = sys.exec([[ip route 2>/dev/null | awk '/^default/ {
            src=""; dev="";
            for(i=1;i<=NF;i++) {
                if($i=="src") src=$(i+1);
                if($i=="dev") dev=$(i+1);
            }
            if(dev!="tun0" && (src!="" || dev!="")) { print src "|" dev; found=1; exit }
            if(!fallback && (src!="" || dev!="")) fallback=src "|" dev;
        }
        END { if(!found && fallback!="") print fallback }']]) or ""
        route_out = route_out:gsub("[\r\n]+", "")
        local src_ip, dev = route_out:match("^([^|]*)|([^|]*)$")
        src_ip = (src_ip or ""):gsub("%s+", "")
        dev = (dev or ""):gsub("%s+", "")

        if src_ip == "" and dev ~= "" and dev:match("^[%w%.%-_]+$") then
            src_ip = (sys.exec("ip -4 addr show dev '" .. dev .. "' 2>/dev/null | awk '/inet / {split($2,a,\"/\"); print a[1]; exit}'") or ""):gsub("%s+", "")
        end

        if src_ip ~= "" and dev ~= "" then
            return src_ip .. " (" .. dev .. ")"
        elseif src_ip ~= "" then
            return src_ip
        elseif dev ~= "" then
            return dev
        end
        return "Offline"
    end

    local local_ip_info = get_local_ip_info(sys):gsub(",", "")
    luci.http.prepare_content("text/plain")
    luci.http.write(core .. ",0,0," .. active_profile .. "," .. rx .. "," .. tx .. "," .. start_time .. "," .. last_conn .. "," .. last_rx .. "," .. last_tx .. "," .. service_state .. "," .. local_ip_info)
end

function action_check_conn()
    local host = luci.http.formvalue("host") or ""
    if not host:match("^https?://") or host:match("[%s\"'`$\\;|&<>()]") then
        luci.http.prepare_content("text/plain")
        luci.http.write("Failed")
        return
    end

    local cmd = "curl --connect-timeout 3 -o /dev/null -I -sk -w '%{http_code}:%{time_appconnect}' '" .. host .. "'"
    local res = luci.sys.exec(cmd)

    if res and res ~= "" then
        local http_code, time_total = res:match("(%d+):([%d%.]+)")
        if http_code and http_code ~= "000" and tonumber(time_total) then
            local ms = math.floor(tonumber(time_total) * 1000)
            luci.http.prepare_content("text/plain")
            luci.http.write(tostring(ms))
            return
        end
    end
    luci.http.prepare_content("text/plain")
    luci.http.write("Failed")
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
        data.flag = string.lower(data.countryCode or "un")
    end

    luci.http.prepare_content("application/json")
    luci.http.write_json(data)
end

function action_clear_log()
    local sys = require "luci.sys"
    sys.exec("mkdir -p /tmp/etc && : > /tmp/etc/passwall-ssh.log")
    luci.http.prepare_content("text/plain")
    luci.http.write("OK")
end
