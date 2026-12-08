#!/usr/bin/env bash
set -Eeuo pipefail
MODSECURITY_VERSION="${MORROW_MODSECURITY_VERSION:-3.0.17}"
CRS_VERSION="${MORROW_CRS_VERSION:-4.31.0}"
PCRE2_VERSION="${MORROW_PCRE2_VERSION:-10.42}"
CONNECTOR_VERSION="${MORROW_MODSECURITY_NGINX_VERSION:-1.0.4}"
ACTION="${1:-prepare}"
BACKUP_ROOT=/var/backups/morrow-warden-waf
MODULE=/etc/nginx/modules/ngx_http_modsecurity_module.so
PREFIX=/usr/local/modsecurity
MODSEC_DIR=/etc/nginx/modsec
WAF_CONF=/etc/nginx/conf.d/morrow-waf.conf
STATUS=/etc/morrow-warden/waf.json
log(){ printf '[Morrow WAF] %s\n' "$*"; }
die(){ printf '[Morrow WAF] ERROR: %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die 'Run as root.'
command -v nginx >/dev/null || die 'Nginx is required.'
rollback(){
 local b="${1:-$(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%p\n' 2>/dev/null|sort|tail -n1)}"
 [[ -d "$b" ]] || die 'No WAF backup found.'
 cp -a "$b/nginx.conf" /etc/nginx/nginx.conf
 if [[ -f "$b/ngx_http_modsecurity_module.so" ]]; then cp -a "$b/ngx_http_modsecurity_module.so" "$MODULE"; elif [[ -f "$b/module.absent" ]]; then rm -f "$MODULE"; fi
 [[ -d "$b/sites-available" ]] && cp -a "$b/sites-available/." /etc/nginx/sites-available/
 rm -rf "$MODSEC_DIR"; if [[ -d "$b/modsec" ]]; then cp -a "$b/modsec" "$MODSEC_DIR"; fi
 rm -f "$PREFIX"/lib/libmodsecurity.so "$PREFIX"/lib/libmodsecurity.so.3 "$PREFIX"/lib/libmodsecurity.so.3.*
 if compgen -G "$b/lib/libmodsecurity.so*" >/dev/null; then install -d -m0755 "$PREFIX/lib"; cp -a "$b/lib/." "$PREFIX/lib/"; fi
 [[ -f "$b/morrow-waf.conf" ]] && cp -a "$b/morrow-waf.conf" "$WAF_CONF" || rm -f "$WAF_CONF"
 [[ -f "$b/waf.json" ]] && cp -a "$b/waf.json" "$STATUS" || rm -f "$STATUS"
 nginx -t; systemctl reload nginx; log "Rolled back $b"
}
install_block_page(){
 [[ -f /usr/share/morrow-warden/waf/__morrow_waf_blocked.html ]] || return 0
 install -d -m0755 /etc/nginx/snippets
 cat >/etc/nginx/snippets/morrow-waf-error-page.conf <<'EOF'
error_page 418 =403 /__morrow_waf_blocked.html;
location = /__morrow_waf_blocked.html {
    internal;
    modsecurity off;
    root /usr/share/morrow-warden/waf;
    ssi on;
    default_type text/html;
    charset utf-8;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'" always;
}
EOF
 python3 - <<'PY'
from pathlib import Path
import re
include='    include /etc/nginx/snippets/morrow-waf-error-page.conf;'
for enabled in Path('/etc/nginx/sites-enabled').glob('*'):
    try: target=enabled.resolve(strict=True)
    except Exception: continue
    if target.name=='morrow-warden.conf': continue
    try: text=target.read_text()
    except Exception: continue
    if 'morrow-waf-error-page.conf' in text or not re.search(r'(?m)^\s*server\s*\{',text): continue
    lines=[]
    for line in text.splitlines():
        lines.append(line)
        if re.match(r'^\s*server\s*\{\s*$',line): lines.append(include)
    target.write_text('\n'.join(lines)+'\n')
PY
}
case "$ACTION" in rollback) rollback "${2:-}"; exit;; status) [[ -f "$STATUS" ]]&&cat "$STATUS"||echo '{"installed":false}'; exit;; prepare) :;; *) die 'Use prepare, status or rollback';; esac
if [[ -f "$MODULE" && -f "$STATUS" ]] && python3 - "$STATUS" "$MODSECURITY_VERSION" "$CRS_VERSION" <<'PY'
import json,sys
try:
 d=json.load(open(sys.argv[1])); ok=d.get('installed') and d.get('engine')==sys.argv[2] and d.get('crs')==sys.argv[3]
except Exception: ok=False
raise SystemExit(0 if ok else 1)
PY
then
  touch "$MODSEC_DIR/morrow-after.conf" "$MODSEC_DIR/morrow-enabled-hosts.data"
  grep -q 'morrow-after.conf' "$MODSEC_DIR/main.conf" || printf 'Include %s/morrow-after.conf\n' "$MODSEC_DIR" >> "$MODSEC_DIR/main.conf"
  if grep -q 'SecRuleUpdateActionById 949110' "$MODSEC_DIR/morrow-after.conf"; then
    sed -i '/SecRuleUpdateActionById 949110/c\SecRuleUpdateActionById 949110 "deny,status:418,log,auditlog"' "$MODSEC_DIR/morrow-after.conf"
    sed -i '/SecRuleUpdateActionById 949111/c\SecRuleUpdateActionById 949111 "deny,status:418,log,auditlog"' "$MODSEC_DIR/morrow-after.conf"
  else
    cat >>"$MODSEC_DIR/morrow-after.conf" <<'EOF'
SecRuleUpdateActionById 949110 "deny,status:418,log,auditlog"
SecRuleUpdateActionById 949111 "deny,status:418,log,auditlog"
EOF
  fi
  python3 - "$STATUS" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p))
defaults={'scope':'all','sites':[],'paranoiaLevel':1,'inboundThreshold':5,'outboundThreshold':4,'requestBodyLimitMb':128,'responseInspection':False,'auditLogging':True,'trustedIps':[],'excludedRuleIds':[],'exclusions':[]}
for k,v in defaults.items(): d.setdefault(k,v)
json.dump(d,open(p,'w'),indent=2); open(p,'a').write('\n')
PY
  chown root:morrow-warden "$STATUS"; chmod 0640 "$STATUS"
  install_block_page
  nginx -t
  systemctl reload nginx
  log "WAF components already prepared; policy schema updated."
  exit 0
fi
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
log 'Installing isolated build prerequisites...'
apt-get update -qq --allow-releaseinfo-change --allow-releaseinfo-change-label
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git build-essential automake autoconf libtool pkg-config flex bison libyajl-dev libgeoip-dev liblmdb-dev libpcre3-dev libxml2-dev libcurl4-openssl-dev libssl-dev zlib1g-dev ca-certificates
log "Building private PCRE2 $PCRE2_VERSION..."
git clone -q --depth 1 --branch "pcre2-$PCRE2_VERSION" https://github.com/PCRE2Project/pcre2.git "$TMP/pcre2-src"
(cd "$TMP/pcre2-src"; ./autogen.sh >/dev/null; CFLAGS='-O2 -fPIC' ./configure --prefix="$TMP/pcre2" --disable-shared --enable-static >/dev/null; make -j2 >/dev/null; make install >/dev/null)
log "Building ModSecurity $MODSECURITY_VERSION..."
git clone -q --depth 1 --branch "v$MODSECURITY_VERSION" --recursive https://github.com/owasp-modsecurity/ModSecurity.git "$TMP/ModSecurity"
(cd "$TMP/ModSecurity"; ./build.sh >/dev/null; PKG_CONFIG_PATH="$TMP/pcre2/lib/pkgconfig" ./configure --prefix="$PREFIX" --disable-static >/dev/null; make -j2 >/dev/null)
log "Fetching OWASP CRS $CRS_VERSION..."
git clone -q --depth 1 --branch "v$CRS_VERSION" https://github.com/coreruleset/coreruleset.git "$TMP/crs"
install -d -m0700 "$BACKUP_ROOT"; B="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"; install -d -m0700 "$B/lib"
cp -a /etc/nginx/nginx.conf "$B/nginx.conf"; cp -a /etc/nginx/sites-available "$B/sites-available"; if [[ -f "$MODULE" ]]; then cp -a "$MODULE" "$B/ngx_http_modsecurity_module.so"; else touch "$B/module.absent"; fi; if [[ -d "$MODSEC_DIR" ]]; then cp -a "$MODSEC_DIR" "$B/modsec"; fi; if compgen -G "$PREFIX/lib/libmodsecurity.so*" >/dev/null; then cp -a "$PREFIX"/lib/libmodsecurity.so* "$B/lib/"; fi
[[ -f "$WAF_CONF" ]]&&cp -a "$WAF_CONF" "$B/morrow-waf.conf"; [[ -f "$STATUS" ]]&&cp -a "$STATUS" "$B/waf.json"
fail(){ rc=$?; trap - ERR; log 'Prepare failed; restoring backup.'; rollback "$B"||true; exit $rc; }; trap fail ERR
(cd "$TMP/ModSecurity"; make install >/dev/null)
if [[ ! -f "$MODULE" ]]; then
  NGINX_VERSION="$(nginx -v 2>&1 | sed -n 's#nginx version: nginx/##p' | awk '{print $1}')"
  [[ -n "$NGINX_VERSION" ]] || die "Could not determine the installed Nginx version."
  log "Building ModSecurity-nginx $CONNECTOR_VERSION for Nginx $NGINX_VERSION..."
  git clone -q --depth 1 --branch "v$CONNECTOR_VERSION" https://github.com/owasp-modsecurity/ModSecurity-nginx.git "$TMP/ModSecurity-nginx"
  curl -fsSL --retry 3 "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" -o "$TMP/nginx.tar.gz"
  tar -xzf "$TMP/nginx.tar.gz" -C "$TMP"
  (
    cd "$TMP/nginx-$NGINX_VERSION"
    PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" LDFLAGS="-Wl,-rpath,$PREFIX/lib" ./configure --with-compat --add-dynamic-module="$TMP/ModSecurity-nginx" >/dev/null
    make -j2 modules >/dev/null
  )
  install -d -m0755 "$(dirname "$MODULE")"
  install -o root -g root -m0755 "$TMP/nginx-$NGINX_VERSION/objs/ngx_http_modsecurity_module.so" "$MODULE"
fi
rm -rf "$MODSEC_DIR/coreruleset"; install -d -m0755 "$MODSEC_DIR/coreruleset"; cp -a "$TMP/crs/." "$MODSEC_DIR/coreruleset/"
cp "$MODSEC_DIR/coreruleset/crs-setup.conf.example" "$MODSEC_DIR/coreruleset/crs-setup.conf"
cp "$TMP/ModSecurity/modsecurity.conf-recommended" "$MODSEC_DIR/modsecurity.conf"; cp "$TMP/ModSecurity/unicode.mapping" "$MODSEC_DIR/unicode.mapping"
python3 - "$MODSEC_DIR/modsecurity.conf" <<'PY'
from pathlib import Path
import re,sys
p=Path(sys.argv[1]); s=p.read_text()
vals={'SecRuleEngine':'On','SecRequestBodyLimit':'134217728','SecRequestBodyNoFilesLimit':'1048576','SecRequestBodyLimitAction':'ProcessPartial','SecResponseBodyAccess':'Off','SecTmpDir':'/var/cache/modsecurity/tmp','SecDataDir':'/var/cache/modsecurity/data','SecAuditEngine':'RelevantOnly','SecAuditLogType':'Concurrent','SecAuditLog':'/var/log/modsecurity/audit-index.log','SecAuditLogStorageDir':'/var/log/modsecurity/audit','SecUnicodeMapFile':'/etc/nginx/modsec/unicode.mapping 20127'}
for k,v in vals.items():
 q=re.compile(rf'^[#;]?\s*{re.escape(k)}\s+.*$',re.M); s=q.sub(f'{k} {v}',s,count=1) if q.search(s) else s+f'\n{k} {v}\n'
p.write_text(s)
PY
python3 - "$MODSEC_DIR/morrow-enabled-hosts.data" <<'PY'
from pathlib import Path
import re,sys
values=set(); pattern=re.compile(r'(?m)^\s*server_name\s+([^;#]+)')
for enabled in Path('/etc/nginx/sites-enabled').glob('*'):
 try: text=enabled.resolve(strict=True).read_text()
 except Exception: continue
 if 'fastcgi_pass' not in text or 'php' not in text.lower(): continue
 for match in pattern.finditer(text):
  for host in match.group(1).split():
   if host not in ('','_','localhost') and '$' not in host: values.add(host)
Path(sys.argv[1]).write_text('\n'.join(sorted(values))+'\n')
PY
cat >"$MODSEC_DIR/morrow-overrides.conf" <<'EOF'
SecAction "id:1001001,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level=1,setvar:tx.executing_paranoia_level=1"
SecAction "id:1001002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.outbound_anomaly_score_threshold=4"
SecRule SERVER_NAME "!@pmFromFile /etc/nginx/modsec/morrow-enabled-hosts.data" "id:1001004,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecRule ARGS_NAMES "@streq PHP_SESSION_UPLOAD_PROGRESS" "id:1001050,phase:2,deny,status:418,log,auditlog,msg:'PHP session upload progress blocked',tag:'morrow/php2shell'"
EOF
cat >"$MODSEC_DIR/morrow-after.conf" <<'EOF'
SecRuleUpdateActionById 949110 "deny,status:418,log,auditlog"
SecRuleUpdateActionById 949111 "deny,status:418,log,auditlog"
EOF
cat >"$MODSEC_DIR/main.conf" <<EOF
Include $MODSEC_DIR/modsecurity.conf
Include $MODSEC_DIR/coreruleset/crs-setup.conf
Include $MODSEC_DIR/morrow-overrides.conf
Include $MODSEC_DIR/coreruleset/rules/*.conf
Include $MODSEC_DIR/morrow-after.conf
EOF
install -d -o www-data -g adm -m0750 /var/log/modsecurity /var/log/modsecurity/audit
setfacl -R -m g:morrow-warden:rX -m m:rX /var/log/modsecurity/audit
setfacl -m d:g:morrow-warden:rX -m d:m:rX /var/log/modsecurity/audit
install -d -o www-data -g www-data -m0750 /var/cache/modsecurity/tmp /var/cache/modsecurity/data
: >/var/log/modsecurity/audit-index.log; chown www-data:adm /var/log/modsecurity/audit-index.log; chmod 0640 /var/log/modsecurity/audit-index.log
python3 - /etc/nginx/nginx.conf "$MODULE" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); line=f'load_module {sys.argv[2]};'; a=p.read_text().splitlines(); found=False
for i,v in enumerate(a):
 if 'ngx_http_modsecurity_module.so' in v: a[i]=line; found=True; break
if not found:a.insert(0,line)
p.write_text('\n'.join(a)+'\n')
PY
cat >"$WAF_CONF" <<EOF
# Managed by Morrow Warden
modsecurity on;
modsecurity_rules_file $MODSEC_DIR/main.conf;
EOF
install -d -o morrow-warden -g morrow-warden -m0750 /etc/morrow-warden
python3 - "$STATUS" "$MODSECURITY_VERSION" "$CRS_VERSION" <<'PY'
import json,sys
from datetime import datetime,timezone
sites=[line.strip() for line in open('/etc/nginx/modsec/morrow-enabled-hosts.data') if line.strip()]
json.dump({'installed':True,'engine':sys.argv[2],'crs':sys.argv[3],'enabled':True,'mode':'blocking','scope':'php','sites':sites,'paranoiaLevel':1,'inboundThreshold':5,'outboundThreshold':4,'requestBodyLimitMb':128,'responseInspection':False,'auditLogging':True,'trustedIps':[],'excludedRuleIds':[],'exclusions':[],'blockKnownScanner':True,'blockUploadProgress':True,'detectPhpLeaks':True,'updatedAt':datetime.now(timezone.utc).isoformat()},open(sys.argv[1],'w'),indent=2); open(sys.argv[1],'a').write('\n')
PY
chown root:morrow-warden "$STATUS"; chmod 0640 "$STATUS"
install_block_page
nginx -t; systemctl reload nginx; trap - ERR
log "Prepared ModSecurity $MODSECURITY_VERSION and OWASP CRS $CRS_VERSION (disabled)."
log "Backup: $B"
