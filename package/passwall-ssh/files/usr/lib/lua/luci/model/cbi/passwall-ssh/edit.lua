local dsp = require "luci.dispatcher"
local http = require "luci.http"

local config_name = arg[1] or ""

local uci = require("luci.model.uci").cursor()
local raw_alias = uci:get("passwall-ssh", config_name, "alias")
local current_alias = (raw_alias and raw_alias ~= "") and raw_alias or "New Profile"

local function html_escape(value)
    value = tostring(value or "")
    value = value:gsub("&", "&amp;")
    value = value:gsub("<", "&lt;")
    value = value:gsub(">", "&gt;")
    value = value:gsub('"', "&quot;")
    value = value:gsub("'", "&#39;")
    return value
end

m = Map("passwall-ssh")
m.redirect = dsp.build_url("admin", "services", "passwall-ssh") .. "#tab=config"

-- ==========================================
-- TOP BANNER (FULL WIDTH)
-- ==========================================
local top_sec = m:section(SimpleSection)
local header = top_sec:option(DummyValue, "_edit_header")
header.rawhtml = true
header.cfgvalue = function()
    return [=[
    <style>
    #cbi-passwall-ssh > h2,
    #cbi-passwall-ssh > .cbi-map-descr { display: none; }

    .pw-edit-banner {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 12px;
        padding: 16px 20px;
        margin-bottom: 14px;
        border-radius: 8px;
        border: 1px solid rgba(128, 128, 128, 0.25);
        border-left: 4px solid #1689d7;
        background: rgba(128, 128, 128, 0.05);
        width: 100%;
        box-sizing: border-box;
    }
    .pw-edit-banner-title {
        font-size: 18px;
        font-weight: 700;
        margin: 0 0 4px 0;
        color: inherit;
    }
    .pw-edit-banner-sub {
        font-size: 13px;
        opacity: 0.78;
        margin: 0;
    }
    .pw-edit-badge {
        display: inline-flex;
        align-items: center;
        padding: 5px 12px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 700;
        background: rgba(22, 137, 215, 0.14);
        color: #1689d7;
        border: 1px solid rgba(22, 137, 215, 0.35);
        max-width: 260px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
    }

    #cbi-passwall-ssh .pw-edit-card {
        border: 1px solid rgba(128, 128, 128, 0.22);
        border-radius: 8px;
        padding: 18px 20px 10px 20px;
        background: rgba(128, 128, 128, 0.03);
        box-sizing: border-box;
    }

    .pw-section-line {
        border-top: 1px solid rgba(128, 128, 128, 0.22);
        margin: 14px 0 14px 0;
        width: 100%;
    }

    #cbi-passwall-ssh .pw-edit-card .cbi-value-title {
        font-weight: 600;
    }
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field input[type="text"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field input.cbi-input-text,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field input[type="password"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field select,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field select.cbi-input-select,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field textarea,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair {
        width: 100% !important;
        max-width: 300px !important;
        min-width: 0 !important;
        border-radius: 5px;
        transition: border-color .18s ease, box-shadow .18s ease;
        box-sizing: border-box;
    }
    #cbi-passwall-ssh .pw-edit-card input::placeholder,
    #cbi-passwall-ssh .pw-edit-card textarea::placeholder {
        color: #8b949e !important;
        opacity: 0.78 !important;
    }
    #cbi-passwall-ssh .pw-edit-card input[type="text"]:focus,
    #cbi-passwall-ssh .pw-edit-card select:focus,
    #cbi-passwall-ssh .pw-edit-card textarea:focus {
        border-color: #1689d7 !important;
        box-shadow: 0 0 0 2px rgba(22, 137, 215, 0.16);
        outline: none;
    }
    #cbi-passwall-ssh .pw-edit-card textarea {
        font-family: monospace;
        font-size: 12.5px;
        line-height: 1.45;
        padding: 8px 10px;
        min-height: 110px;
        resize: vertical;
    }

    #cbi-passwall-ssh .pw-inline-pair {
        display: flex;
        align-items: center;
        flex-wrap: nowrap;
        gap: 8px;
    }
    #cbi-passwall-ssh .pw-inline-main {
        flex: 1 1 140px;
        min-width: 0;
    }
    #cbi-passwall-ssh .pw-inline-pair .pw-inline-main input[type="text"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair .pw-inline-main input.cbi-input-text {
        width: 100% !important;
        max-width: 100% !important;
    }
    #cbi-passwall-ssh .pw-inline-port {
        display: flex;
        align-items: center;
        gap: 6px;
        flex: 0 0 auto;
    }
    #cbi-passwall-ssh .pw-inline-port-label {
        font-weight: 600;
        font-size: 13px;
        white-space: nowrap;
    }
    #cbi-passwall-ssh .pw-inline-port-input {
        width: 68px;
    }
    #cbi-passwall-ssh .pw-inline-pair .pw-inline-port-input input[type="text"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair .pw-inline-port-input input.cbi-input-text {
        width: 100% !important;
        max-width: 100% !important;
    }

    @media screen and (max-width: 600px) {
        #cbi-passwall-ssh .pw-edit-card {
            padding: 12px 14px 8px 14px;
        }
        #cbi-passwall-ssh .pw-edit-card .cbi-value-title {
            float: none;
            width: auto;
            text-align: left;
            display: block;
            margin-bottom: 5px;
        }
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field {
            margin-left: 0 !important;
            width: 100%;
        }
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field input[type="text"],
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field input.cbi-input-text,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field select,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field select.cbi-input-select,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field textarea,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair {
            width: 100% !important;
            max-width: 100% !important;
        }
    }
    </style>

    <div class="pw-edit-banner">
        <div>
            <div class="pw-edit-banner-title">Profile Configuration</div>
            <p class="pw-edit-banner-sub">Configure SSH server credentials, HTTP proxy, TLS/SNI transport, and custom injection payload.</p>
        </div>
        <span class="pw-edit-badge">]=] .. html_escape(current_alias) .. [=[</span>
    </div>

    <script>
    (function() {
        function findTextInput(container) {
            if (!container) return null;
            return container.querySelector('input[type="text"], input:not([type="hidden"]), textarea');
        }

        function markFormCard() {
            var aliasRow = document.querySelector('.cbi-value[id$="-alias"]');
            if (!aliasRow) return;
            var card = aliasRow.closest('.cbi-section-node') || aliasRow.closest('.cbi-section');
            if (card) card.classList.add('pw-edit-card');
        }

        function insertPasswordDivider() {
            var row = document.querySelector('.cbi-value[id$="-proxy_type"]');
            if (!row || row.dataset.dividerAdded === '1') return;
            row.dataset.dividerAdded = '1';
            var line = document.createElement('div');
            line.className = 'pw-section-line';
            row.parentNode.insertBefore(line, row);
        }

        function setupPlaceholders() {
            var placeholders = {
                alias: 'My Name',
                host: 'sg.example.com or 104.2.3.4',
                host_port: '443',
                username: 'passwall',
                password: 'my_password',
                proxy: 'bug.example.com or 104.16.0.1',
                proxy_port: '80',
                sni: 'bug.example.com',
                udpgw_port: '7300',
                payload: 'GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]'
            };
            Object.keys(placeholders).forEach(function(key) {
                var el = null;
                if (key === 'host_port') {
                    var hRow = document.querySelector('.cbi-value[id$="-host"]');
                    el = hRow ? findTextInput(hRow.querySelector('.pw-inline-port-input')) : null;
                } else if (key === 'proxy_port') {
                    var pRow = document.querySelector('.cbi-value[id$="-proxy"]');
                    el = pRow ? findTextInput(pRow.querySelector('.pw-inline-port-input')) : null;
                }
                if (!el) {
                    var row = document.querySelector('.cbi-value[id$="-' + key + '"]');
                    el = findTextInput(row);
                }
                if (el && el.getAttribute('placeholder') !== placeholders[key]) {
                    el.setAttribute('placeholder', placeholders[key]);
                    el.placeholder = placeholders[key];
                }
            });
        }

        function setupAliasInput() {
            var row = document.querySelector('.cbi-value[id$="-alias"]');
            var input = findTextInput(row);
            if (!input || input.dataset.noCommaBound === '1') return;
            input.dataset.noCommaBound = '1';

            input.addEventListener('keydown', function(e) {
                if (e.key === ',' || e.code === 'Comma') {
                    e.preventDefault();
                }
            });

            input.addEventListener('input', function() {
                var pos = this.selectionStart;
                var before = this.value.slice(0, pos);
                if (this.value.indexOf(',') !== -1) {
                    this.value = this.value.replace(/,/g, '');
                    var newPos = before.replace(/,/g, '').length;
                    this.setSelectionRange(newPos, newPos);
                }
            });
        }

        function movePortInline(hostKey, portKey) {
            var hRow = document.querySelector('.cbi-value[id$="-' + hostKey + '"]');
            var ptRow = document.querySelector('.cbi-value[id$="-' + portKey + '"]');
            if (!hRow || !ptRow) return;

            if (!ptRow.dataset.moved) {
                var hField = hRow.querySelector('.cbi-value-field');
                var hInput = findTextInput(hField);
                var ptInput = findTextInput(ptRow);

                if (hField && hInput && ptInput) {
                    var container = document.createElement('div');
                    container.className = 'pw-inline-pair';

                    var hWrap = document.createElement('div');
                    hWrap.className = 'pw-inline-main';
                    hWrap.appendChild(hInput);

                    var ptWrap = document.createElement('div');
                    ptWrap.className = 'pw-inline-port';

                    var lbl = document.createElement('span');
                    lbl.className = 'pw-inline-port-label';
                    lbl.textContent = 'Port :';

                    var ptInputWrap = document.createElement('div');
                    ptInputWrap.className = 'pw-inline-port-input';
                    ptInputWrap.appendChild(ptInput);

                    ptWrap.appendChild(lbl);
                    ptWrap.appendChild(ptInputWrap);
                    container.appendChild(hWrap);
                    container.appendChild(ptWrap);

                    hField.insertBefore(container, hField.firstChild);
                    ptRow.dataset.moved = 'true';
                }
            }

            if (ptRow.dataset.moved === 'true' && ptRow.style.display !== 'none') {
                ptRow.style.display = 'none';
            }
        }

        function syncEditUI() {
            markFormCard();
            insertPasswordDivider();
            movePortInline('host', 'host_port');
            movePortInline('proxy', 'proxy_port');
            setupPlaceholders();
            setupAliasInput();

            var ptRow = document.querySelector('.cbi-value[id$="-proxy_type"]');
            var proxyTypeSel = ptRow ? ptRow.querySelector('select') : null;
            if (proxyTypeSel && proxyTypeSel.dataset.inlineBound !== '1') {
                proxyTypeSel.dataset.inlineBound = '1';
                proxyTypeSel.addEventListener('change', function() {
                    setTimeout(syncEditUI, 10);
                });
            }
        }

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', syncEditUI);
        } else {
            syncEditUI();
        }
        window.addEventListener('load', syncEditUI);
        setInterval(syncEditUI, 300);
    })();
    </script>
    ]=]
end

-- ==========================================
-- PROFILE FORM SECTION
-- ==========================================
s = m:section(NamedSection, config_name, "profile")
s.addremove = false
s.anonymous = false

-- ==========================================
-- GENERAL & SSH ACCOUNT
-- ==========================================
name = s:option(Value, "alias", "Profile Name :")
name.rmempty = false
name.placeholder = "My Name"

name.validate = function(self, value)
    if value and value:find(",", 1, true) then
        return nil, "Profile name cannot contain commas (,). Use - or _ instead."
    end
    return value
end

host = s:option(Value, "host", "SSH Host / IP :")
host.placeholder = "sg.example.com or 104.2.3.4"

host_port = s:option(Value, "host_port", "SSH Port :")
host_port.datatype = "port"
host_port.placeholder = "443"

user = s:option(Value, "username", "Username :")
user.placeholder = "passwall"

pass = s:option(Value, "password", "Password :")
pass.password = false
pass.placeholder = "your_password"

-- ==========================================
-- PROXY & TLS TRANSPORT
-- ==========================================
proxy_type = s:option(ListValue, "proxy_type", "Proxy Type :")
proxy_type:value("None", "None (Direct)")
proxy_type:value("HTTP", "HTTP Proxy")
proxy_type.default = "None"

proxy = s:option(Value, "proxy", "Remote Proxy :")
proxy:depends("proxy_type", "HTTP")
proxy.placeholder = "bug.example.com or 104.16.0.1"

proxy_port = s:option(Value, "proxy_port", "Port Proxy :")
proxy_port.datatype = "port"
proxy_port:depends("proxy_type", "HTTP")
proxy_port.placeholder = "80"

tls_type = s:option(ListValue, "tls_type", "TLS Type :")
tls_type:value("None", "None (TCP)")
tls_type:value("TLS", "TLS (SSL/SNI)")
tls_type.default = "None"

sni = s:option(Value, "sni", "SNI :")
sni:depends("tls_type", "TLS")
sni.placeholder = "bug.example.com"

-- ==========================================
-- ADVANCED & PAYLOAD
-- ==========================================
udpgw_port = s:option(Value, "udpgw_port", "UDPGW Port :")
udpgw_port.datatype = "port"
udpgw_port.placeholder = "7300"

payload = s:option(TextValue, "payload", "Payload :")
payload.rows = 5
payload.placeholder = "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]"

-- ==========================================
-- HOOK: Proses Commit Config & Redirect
-- ==========================================
function m.on_after_commit(self)
    self.uci:commit("passwall-ssh")
    http.redirect(dsp.build_url("admin", "services", "passwall-ssh") .. "#tab=config")
end

return m
