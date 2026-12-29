#!/usr/bin/env bash
# =============================================================================
#  peter_cni_guard.sh
#  Automated detection & containment tool for the Sizewell B hybrid CNO incident
#
#  Author : Peter Nnenyelike  (Senior Cyber Operations Analyst - coursework)
#  Module : Cyber Operations - Defensive automation deliverable
#  Version: 1.0
#
#  PURPOSE
#    1. Parse a packet capture (offline PCAP) or sniff a live interface.
#    2. Detect the seven behaviours reconstructed from the incident:
#         D1 Horizontal/vertical TCP port scanning          (MITRE T1595)
#         D2 Distributed SYN flood against DMZ services      (T1498.001)
#         D3 Inbound SMTP from untrusted external senders   (T1566)
#         D4 Executable/archive payload delivery            (T1105)
#         D5 Internal SMB host-discovery sweep              (T1018 / T1021.002)
#         D6 Periodic C2 beaconing + fake-TLS impersonation (T1071.001 / T1001.003 / T1041)
#         D7 Unauthorised Modbus/TCP master or write codes  (ICS T0846 / T0861 / T1692.001)
#    3. Export Indicators of Compromise (CSV) and a human-readable report.
#    4. Generate an nftables containment ruleset that
#         - blackholes every external adversary IOC (both directions),
#         - quarantines compromised internal hosts (SOC/forensics access only),
#         - enforces a Modbus/TCP allow-list (only the authorised SCADA master
#           may talk to port 502, and write function codes are dropped).
#    5. Optionally APPLY the ruleset (--apply), with automatic backup and an
#       optional dead-man rollback timer (--rollback N) so that a bad rule can
#       never permanently lock out operators of a safety-critical plant.
#
#  SAFETY DESIGN (OT context)
#    Default mode is DRY-RUN: nothing is changed on the host. Containment in a
#    nuclear environment must be authorised by the Shift Manager / Incident
#    Commander, so --apply requires root AND an explicit confirmation unless
#    --yes is given. The authorised SCADA polling path is always whitelisted
#    first so that containment cannot interrupt legitimate process monitoring.
#
#  USAGE
#    ./peter_cni_guard.sh -r capture.pcap [-o outdir]            (dry run)
#    sudo ./peter_cni_guard.sh -r capture.pcap --apply --rollback 300
#    sudo ./peter_cni_guard.sh -i eth0 -d 600 --apply             (live)
#
#  REQUIREMENTS : bash 4+, tshark (Wireshark CLI), awk, sort; nft for --apply
# =============================================================================

set -o errexit -o nounset -o pipefail
IFS=$'\n\t'

# ----------------------------- configuration --------------------------------
VERSION="1.0"
# Environment overrides allow tuning without editing the script.
SCAN_PORT_THRESHOLD="${SCAN_PORT_THRESHOLD:-100}"     # distinct ports / src->dst
FLOOD_SYN_THRESHOLD="${FLOOD_SYN_THRESHOLD:-500}"     # SYNs to one dst:port
FLOOD_SRC_THRESHOLD="${FLOOD_SRC_THRESHOLD:-50}"      # distinct sources in flood
SWEEP_HOST_THRESHOLD="${SWEEP_HOST_THRESHOLD:-20}"    # distinct internal hosts
BEACON_MIN_EVENTS="${BEACON_MIN_EVENTS:-20}"          # outbound sessions needed
BEACON_MAX_CV="${BEACON_MAX_CV:-0.25}"                # interval coeff. of variation
# Authorised Modbus master->slave pairs (comma separated "master>slave")
MODBUS_ALLOW="${MODBUS_ALLOW:-10.50.0.10>10.50.0.40}"
# Address that keeps access to quarantined hosts (SOC / forensic jump box)
SOC_IP="${SOC_IP:-10.50.0.250}"
# Trusted internal mail relay; any other SMTP sender from outside is flagged
TRUSTED_MX="${TRUSTED_MX:-}"

PCAP=""; IFACE=""; DURATION=300; OUTDIR=""; APPLY=0; ASSUME_YES=0; ROLLBACK=0
NFT_TABLE="cni_containment"

# ----------------------------- presentation ---------------------------------
if [[ -t 1 ]]; then
  RED=$'\e[1;31m'; YEL=$'\e[1;33m'; GRN=$'\e[1;32m'; CYA=$'\e[1;36m'; BLD=$'\e[1m'; RST=$'\e[0m'
else
  RED=""; YEL=""; GRN=""; CYA=""; BLD=""; RST=""
fi
ts()    { date -u +"%Y-%m-%dT%H:%M:%SZ"; }
log()   { printf '%s [%s] %s\n' "$(ts)" "$1" "$2" | tee -a "$ACTION_LOG" >/dev/null; }
info()  { printf '%s[*]%s %s\n' "$CYA" "$RST" "$1"; log INFO "$1"; }
ok()    { printf '%s[+]%s %s\n' "$GRN" "$RST" "$1"; log OK "$1"; }
warn()  { printf '%s[!]%s %s\n' "$YEL" "$RST" "$1"; log WARN "$1"; }
alert() { printf '%s[ALERT]%s %s\n' "$RED" "$RST" "$1"; log ALERT "$1"
          command -v logger >/dev/null 2>&1 && logger -t cni_defender -p auth.alert "$1" || true; }
die()   { printf '%s[x]%s %s\n' "$RED" "$RST" "$1" >&2; exit 1; }

usage() {
  sed -n '/^#  USAGE/,/^#  REQUIREMENTS/p' "$0" | sed 's/^#//'
  exit 0
}

banner() {
  cat <<EOF
${BLD}===============================================================
  PETER CNI GUARD v${VERSION}  -  detection & containment
  Mode : $([[ $APPLY -eq 1 ]] && echo "${RED}ENFORCE${RST}${BLD}" || echo "DRY-RUN (no changes)")
  Input: ${PCAP:-live:$IFACE (${DURATION}s)}
===============================================================${RST}
EOF
}

# ----------------------------- argument parsing -----------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -r|--read)      PCAP="$2"; shift 2 ;;
    -i|--interface) IFACE="$2"; shift 2 ;;
    -d|--duration)  DURATION="$2"; shift 2 ;;
    -o|--outdir)    OUTDIR="$2"; shift 2 ;;
    --apply)        APPLY=1; shift ;;
    --yes)          ASSUME_YES=1; shift ;;
    --rollback)     ROLLBACK="$2"; shift 2 ;;
    -h|--help)      usage ;;
    *) die "Unknown option: $1 (use -h)" ;;
  esac
done

[[ -n "$PCAP" || -n "$IFACE" ]] || die "Provide -r <pcap> or -i <interface> (see -h)"
[[ -z "$PCAP" || -r "$PCAP" ]]  || die "Cannot read PCAP: $PCAP"
[[ "$DURATION" =~ ^[0-9]+$ && "$ROLLBACK" =~ ^[0-9]+$ ]] || die "Duration/rollback must be integers"
command -v tshark >/dev/null || die "tshark not found (apt install tshark)"

OUTDIR="${OUTDIR:-./cni_defender_$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUTDIR"
chmod 700 "$OUTDIR"                       # evidence is sensitive
ACTION_LOG="$OUTDIR/actions.log"; : > "$ACTION_LOG"
FIELDS="$OUTDIR/.fields.tsv"
IOC_CSV="$OUTDIR/iocs.csv"
REPORT="$OUTDIR/incident_report.txt"
RULES="$OUTDIR/containment.nft"
EXT_BLOCK="$OUTDIR/.ext_block"; INT_QUAR="$OUTDIR/.int_quarantine"
: > "$EXT_BLOCK"; : > "$INT_QUAR"
echo "type,indicator,detail,first_seen_utc,last_seen_utc,count,mitre" > "$IOC_CSV"

banner

# ----------------------------- acquisition ----------------------------------
if [[ -n "$IFACE" ]]; then
  [[ $EUID -eq 0 ]] || die "Live capture requires root"
  PCAP="$OUTDIR/live_capture.pcap"
  info "Capturing on $IFACE for ${DURATION}s -> $PCAP"
  tshark -q -i "$IFACE" -a "duration:$DURATION" -w "$PCAP" 2>/dev/null
fi

if command -v sha256sum >/dev/null; then
  HASH=$(sha256sum "$PCAP" | awk '{print $1}')
  info "Evidence SHA-256: $HASH  (chain of custody)"
fi

info "Extracting packet fields with tshark (single pass)..."
# One tshark pass; every detector below works on this TSV with awk.
tshark -r "$PCAP" -n -T fields -E separator=/t -E occurrence=f \
  -e frame.time_epoch -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport \
  -e tcp.flags.syn -e tcp.flags.ack -e tcp.flags.reset -e tcp.len -e tcp.payload \
  -Y "ip && tcp" 2>/dev/null > "$FIELDS" || die "tshark failed to parse $PCAP"
# Normalise boolean flag columns: tshark >= 4.x prints True/False, older prints 1/0
awk -F'\t' 'BEGIN{OFS="\t"} {for(i=6;i<=8;i++){if($i=="True")$i="1"; else if($i=="False")$i="0"}; print}' \
  "$FIELDS" > "$FIELDS.n" && mv "$FIELDS.n" "$FIELDS"
PKTS=$(wc -l < "$FIELDS")
ok "Parsed $PKTS TCP/IP packets"

# Shared awk helpers: RFC1918 test and UTC formatting
AWK_LIB='
function internal(ip) { return (ip ~ /^10\./ || ip ~ /^192\.168\./ || ip ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) }
function utc(t,   c) { c = "date -u -d @" int(t) " +%Y-%m-%dT%H:%M:%SZ"; c | getline r; close(c); return r }
'
add_ioc() { echo "$1" >> "$IOC_CSV"; }

# ----------------------------- D1: port scan --------------------------------
detect_portscan() {
  info "D1  Port-scan detection (>= $SCAN_PORT_THRESHOLD distinct ports, SYN-only)"
  local hits
  hits=$(awk -F'\t' -v T="$SCAN_PORT_THRESHOLD" "$AWK_LIB"'
    $6=="1" && $7=="0" {k=$2 SUBSEP $3; if(!((k,$5) in seen)){seen[k,$5]=1; n[k]++}
                        if(!(k in f)) f[k]=$1; l[k]=$1; syn[k]++}
    {resp[$2 SUBSEP $3]++}                   # any packet target -> scanner = a reply
    END {for(k in n) if(n[k]>=T){split(k,a,SUBSEP)
         printf "%s\t%s\t%d\t%d\t%s\t%s\t%.1f\n",a[1],a[2],n[k],resp[a[2] SUBSEP a[1]]+0,utc(f[k]),utc(l[k]),l[k]-f[k]}}' "$FIELDS")
  [[ -z "$hits" ]] && { ok "No port scans"; return; }
  while IFS=$'\t' read -r src dst ports replies first last dur; do
    alert "PORT SCAN  $src -> $dst : $ports ports in ${dur}s, replies=$replies ($([[ $replies -eq 0 ]] && echo 'BLOCKED at perimeter' || echo 'TARGET RESPONDED'))"
    add_ioc "scanner,$src,$ports ports scanned on $dst (replies $replies),$first,$last,$ports,T1595"
    awk "$AWK_LIB"'BEGIN{exit !internal("'"$src"'")}' && echo "$src" >> "$INT_QUAR" || echo "$src" >> "$EXT_BLOCK"
  done <<< "$hits"
}

# ----------------------------- D2: SYN flood --------------------------------
detect_synflood() {
  info "D2  Distributed SYN-flood detection (>= $FLOOD_SYN_THRESHOLD SYNs from >= $FLOOD_SRC_THRESHOLD sources)"
  local hits
  hits=$(awk -F'\t' -v T="$FLOOD_SYN_THRESHOLD" -v S="$FLOOD_SRC_THRESHOLD" "$AWK_LIB"'
    # aggregate per target service AND per attacking /24, so unrelated hosts are not merged
    $6=="1" && $7=="0" {split($2,o,"."); n24=o[1]"."o[2]"."o[3]".0/24"; t=$3":"$5; k=t SUBSEP n24
                        c[k]++; if(!((k,$2) in s)){s[k,$2]=1; ns[k]++}; if(!(k in f))f[k]=$1; l[k]=$1}
    $8=="1" {rst[$2":"$4]++}
    END{for(k in c) if(c[k]>=T && ns[k]>=S){split(k,a,SUBSEP); d=l[k]-f[k]; if(d<1)d=1
        printf "%s\t%d\t%d\t%s\t%d\t%s\t%s\t%.0f\n",a[1],c[k],ns[k],a[2],rst[a[1]]+0,utc(f[k]),utc(l[k]),c[k]/d}}' "$FIELDS")
  [[ -z "$hits" ]] && { ok "No SYN floods"; return; }
  while IFS=$'\t' read -r tgt syns srcs net rsts first last pps; do
    alert "SYN FLOOD  $syns SYNs from $srcs sources ($net) -> $tgt at ${pps} pps; target RSTs=$rsts"
    add_ioc "ddos_botnet,$net,$srcs sources flooding $tgt ($syns SYN),$first,$last,$syns,T1498.001"
    echo "$net" >> "$EXT_BLOCK"
  done <<< "$hits"
}

# ----------------------------- D3: SMTP phishing ----------------------------
detect_smtp() {
  info "D3  Inbound SMTP from untrusted external senders"
  local hits
  hits=$(tshark -r "$PCAP" -n -Y "smtp.req.command == \"MAIL\" || smtp.req.command == \"RCPT\"" \
         -T fields -E separator=/t -e frame.time_epoch -e ip.src -e ip.dst -e smtp.req.parameter 2>/dev/null |
         awk -F'\t' -v MX="$TRUSTED_MX" "$AWK_LIB"'!internal($2) && $2!=MX {print $1"\t"$2"\t"$3"\t"$4}')
  [[ -z "$hits" ]] && { ok "No suspicious inbound SMTP"; return; }
  while IFS=$'\t' read -r t src dst params; do
    params=${params//,/ | }
    alert "PHISHING   external MTA $src -> mail host $dst : $params"
    add_ioc "phishing_sender,$src,$params,$(date -u -d @"${t%.*}" +%FT%TZ),$(date -u -d @"${t%.*}" +%FT%TZ),1,T1566"
    echo "$src" >> "$EXT_BLOCK"
  done <<< "$hits"
}

# ----------------------------- D4: payload delivery -------------------------
detect_payload() {
  info "D4  Archive/executable payload delivery from external hosts"
  # hex for: application/zip | application/x-msdownload | application/octet-stream | 'MZ' header | 'PK\x03\x04'
  local hits
  hits=$(awk -F'\t' "$AWK_LIB"'
    !internal($2) && internal($3) && $10!="" {p=tolower($10)
      if (p ~ /6170706c69636174696f6e2f7a6970/ || p ~ /782d6d73646f776e6c6f6164/ || p ~ /6f637465742d73747265616d/ || p ~ /^4d5a/ || p ~ /504b0304/) {
        enc = (p ~ /^485454502f/ && $4=="443") ? "CLEARTEXT-HTTP-ON-443" : "-"
        printf "%s\t%s\t%s\t%s\t%s\n", utc($1), $2, $4, $3, enc }}' "$FIELDS")
  [[ -z "$hits" ]] && { ok "No payload deliveries"; return; }
  while IFS=$'\t' read -r t src sport dst enc; do
    alert "PAYLOAD    $src:$sport delivered archive/executable to $dst at $t [$enc]"
    add_ioc "malware_host,$src,payload delivered to $dst via port $sport ($enc),$t,$t,1,T1105/T1204.002"
    echo "$src" >> "$EXT_BLOCK"; echo "$dst" >> "$INT_QUAR"
  done <<< "$hits"
}

# ----------------------------- D5: internal sweep ---------------------------
detect_sweep() {
  info "D5  Internal lateral-movement sweep (>= $SWEEP_HOST_THRESHOLD hosts on one port)"
  local hits
  hits=$(awk -F'\t' -v T="$SWEEP_HOST_THRESHOLD" "$AWK_LIB"'
    $6=="1" && $7=="0" && internal($2) && internal($3) {k=$2 SUBSEP $5
      if(!((k,$3) in s)){s[k,$3]=1; n[k]++}; if(!(k in f))f[k]=$1; l[k]=$1}
    END{for(k in n) if(n[k]>=T){split(k,a,SUBSEP)
        printf "%s\t%s\t%d\t%s\t%s\t%.1f\n",a[1],a[2],n[k],utc(f[k]),utc(l[k]),l[k]-f[k]}}' "$FIELDS")
  [[ -z "$hits" ]] && { ok "No internal sweeps"; return; }
  while IFS=$'\t' read -r src port n first last dur; do
    alert "LATERAL    $src swept $n internal hosts on TCP/$port in ${dur}s"
    add_ioc "compromised_host,$src,SMB/$port discovery sweep of $n hosts,$first,$last,$n,T1018/T1021.002"
    echo "$src" >> "$INT_QUAR"
  done <<< "$hits"
}

# ----------------------------- D6: C2 beaconing -----------------------------
detect_beacon() {
  info "D6  C2 beacon analysis (>= $BEACON_MIN_EVENTS sessions, interval CV <= $BEACON_MAX_CV)"
  local hits
  # Count each outbound data-bearing push as a beacon event; measure periodicity
  # with Welford mean/variance of inter-arrival times. Also flag fake TLS: a record
  # header 16 03 0x whose handshake-type byte is not a valid TLS handshake type.
  hits=$(awk -F'\t' -v M="$BEACON_MIN_EVENTS" -v CV="$BEACON_MAX_CV" "$AWK_LIB"'
    internal($2) && !internal($3) && $9+0>0 {k=$2 SUBSEP $3 SUBSEP $5; n[k]++; by[k]+=$9
      if(k in last){d=$1-last[k]; m=n[k]-1; delta=d-mu[k]; mu[k]+=delta/m; m2[k]+=delta*(d-mu[k])}
      else f[k]=$1
      last[k]=$1
      p=tolower($10); if(p ~ /^16030[0-4]/){ht=substr(p,11,2)
        if(ht!~/^(01|02|04|08|0b|0c|0d|0e|0f|10|14)$/) fake[k]++}}
    END{for(k in n) if(n[k]>=M){sd=sqrt(m2[k]/(n[k]-1)); cv=(mu[k]>0)?sd/mu[k]:9
        if(cv<=CV){split(k,a,SUBSEP)
        printf "%s\t%s\t%s\t%d\t%.1f\t%.1f\t%.3f\t%d\t%d\t%s\t%s\n",a[1],a[2],a[3],n[k],mu[k],sd,cv,by[k],fake[k]+0,utc(f[k]),utc(last[k])}}}' "$FIELDS")
  [[ -z "$hits" ]] && { ok "No periodic beaconing"; return; }
  while IFS=$'\t' read -r src dst port n mean sd cv bytes fake first last; do
    alert "C2 BEACON  $src -> $dst:$port  n=$n  interval=${mean}s +/- ${sd}s (CV=$cv)  ${bytes} bytes out  fake-TLS records=$fake"
    add_ioc "c2_server,$dst,beacon from $src every ${mean}s (CV $cv; ${bytes}B out; fakeTLS $fake),$first,$last,$n,T1071.001/T1001.003/T1041"
    echo "$dst" >> "$EXT_BLOCK"; echo "$src" >> "$INT_QUAR"
  done <<< "$hits"
}

# ----------------------------- D7: Modbus allow-list ------------------------
detect_modbus() {
  info "D7  Modbus/TCP master allow-list & function-code audit (allowed: $MODBUS_ALLOW)"
  local hits
  # Parse MBAP header directly from the payload (robust even when Wireshark
  # does not dissect a segment): unit id = byte 7, function code = byte 8.
  hits=$(awk -F'\t' -v AL="$MODBUS_ALLOW" "$AWK_LIB"'
    BEGIN{n=split(AL,x,","); for(i=1;i<=n;i++) ok[x[i]]=1
          fn["01"]="Read Coils";fn["02"]="Read Discrete Inputs";fn["03"]="Read Holding Registers"
          fn["04"]="Read Input Registers";fn["05"]="WRITE Single Coil";fn["06"]="WRITE Single Register"
          fn["0f"]="WRITE Multiple Coils";fn["10"]="WRITE Multiple Registers";fn["2b"]="Device Identification"}
    $5=="502" && $10!="" {fc=tolower(substr($10,15,2)); u=substr($10,13,2); pair=$2">"$3
      k=pair SUBSEP fc; c[k]++; if(!(k in f))f[k]=$1; l[k]=$1
      auth[k]=(pair in ok)?"AUTHORISED":"UNAUTHORISED"; wr[k]=(fc ~ /^(05|06|0f|10|15|16|17)$/)}
    END{for(k in c){split(k,a,SUBSEP); name=(a[2] in fn)?fn[a[2]]:"FC 0x" a[2]
        printf "%s\t%s\t%s\t%d\t%s\t%d\t%s\t%s\n",a[1],a[2],name,c[k],auth[k],wr[k],utc(f[k]),utc(l[k])}}' "$FIELDS" | sort)
  [[ -z "$hits" ]] && { ok "No Modbus traffic"; return; }
  while IFS=$'\t' read -r pair fc name cnt auth write first last; do
    local m="${pair%%>*}" s="${pair##*>}"
    if [[ "$auth" == "AUTHORISED" && "$write" -eq 0 ]]; then
      ok "MODBUS     $m -> $s  FC$fc ($name) x$cnt  [baseline - authorised SCADA polling]"
    else
      alert "MODBUS     $m -> $s  FC$fc ($name) x$cnt  [$auth$([[ $write -eq 1 ]] && echo ' + WRITE - POSSIBLE SABOTAGE')]"
      add_ioc "rogue_modbus_master,$m,FC$fc $name x$cnt to $s ($auth),$first,$last,$cnt,T0846/T0861$([[ $write -eq 1 ]] && echo '/T1692.001')"
      awk "$AWK_LIB"'BEGIN{exit !internal("'"$m"'")}' && echo "$m" >> "$INT_QUAR" || echo "$m" >> "$EXT_BLOCK"
    fi
  done <<< "$hits"
}

# ----------------------------- containment ----------------------------------
build_ruleset() {
  sort -u -o "$EXT_BLOCK" "$EXT_BLOCK"; sort -u -o "$INT_QUAR" "$INT_QUAR"
  local ext int allow_rules="" pair
  ext=$(paste -sd, "$EXT_BLOCK"); int=$(paste -sd, "$INT_QUAR")
  IFS=',' read -ra pairs <<< "$MODBUS_ALLOW"
  for pair in "${pairs[@]}"; do
    allow_rules+="        ip saddr ${pair%%>*} ip daddr ${pair##*>} tcp dport 502 @ih,56,8 { 0x01, 0x02, 0x03, 0x04 } accept comment \"authorised SCADA read polling\""$'\n'
  done
  cat > "$RULES" <<EOF
#!/usr/sbin/nft -f
# Generated by peter_cni_guard.sh v${VERSION} at $(ts)
# Evidence: ${PCAP}  SHA-256: ${HASH:-n/a}
table inet ${NFT_TABLE}
delete table inet ${NFT_TABLE}
table inet ${NFT_TABLE} {
    set adversary_ext {            # external IOCs: scanners, botnet, MTA, payload host, C2
        type ipv4_addr; flags interval
        elements = { ${ext:-127.0.0.254} }
    }
    set quarantined_int {          # compromised internal hosts
        type ipv4_addr
        elements = { ${int:-127.0.0.254} }
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        ct state invalid drop
        # 1. Never break the authorised OT control loop (safety first)
${allow_rules}        # 2. Modbus allow-list: anything else to TCP/502 is dropped and logged
        tcp dport 502 log prefix "CNI-MODBUS-DENY " level alert drop
        # 3. Blackhole adversary infrastructure in both directions
        ip saddr @adversary_ext log prefix "CNI-ADV-IN " drop
        ip daddr @adversary_ext log prefix "CNI-C2-OUT " drop
        # 4. Quarantine: compromised hosts may only talk to the SOC/forensics box
        ip saddr @quarantined_int ip daddr ${SOC_IP} accept
        ip daddr @quarantined_int ip saddr ${SOC_IP} accept
        ip saddr @quarantined_int log prefix "CNI-QUAR-OUT " drop
        ip daddr @quarantined_int drop
        # 5. SYN-flood guard for DMZ web services
        tcp flags & (syn|ack) == syn tcp dport { 80, 443 } limit rate over 50/second burst 100 packets drop
    }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @adversary_ext drop
    }
    chain output {
        type filter hook output priority -10; policy accept;
        ip daddr @adversary_ext drop
    }
}
EOF
  ok "Containment ruleset written: $RULES"
  info "External IOCs to blackhole : ${ext:-none}"
  info "Internal hosts to quarantine: ${int:-none}"
}

apply_ruleset() {
  [[ $APPLY -eq 1 ]] || { warn "DRY-RUN: ruleset NOT applied. Review $RULES then re-run with --apply"; return; }
  [[ $EUID -eq 0 ]] || die "--apply requires root"
  command -v nft >/dev/null || die "nft (nftables) not installed"
  nft -c -f "$RULES" || die "Ruleset failed syntax check - nothing applied"
  if [[ $ASSUME_YES -ne 1 ]]; then
    read -r -p "Incident Commander authorisation required. Apply containment now? [type YES]: " ans
    [[ "$ans" == "YES" ]] || { warn "Aborted by operator"; return; }
  fi
  nft list ruleset > "$OUTDIR/ruleset_backup.nft"
  nft -f "$RULES"
  ok "Containment ACTIVE (table inet $NFT_TABLE). Backup: $OUTDIR/ruleset_backup.nft"
  log APPLY "nftables table $NFT_TABLE loaded"
  if [[ $ROLLBACK -gt 0 ]]; then
    warn "Dead-man rollback armed: table removed in ${ROLLBACK}s unless you run: kill \$(cat $OUTDIR/rollback.pid)"
    ( sleep "$ROLLBACK"; nft delete table inet "$NFT_TABLE" 2>/dev/null && logger -t cni_defender "rollback executed" ) >/dev/null 2>&1 &
    echo $! > "$OUTDIR/rollback.pid"
  fi
}

write_report() {
  local n_ioc=$(( $(wc -l < "$IOC_CSV") - 1 ))
  {
    echo "PETER CNI GUARD - INCIDENT SUMMARY"
    echo "Generated : $(ts)"
    echo "Evidence  : $PCAP"
    echo "SHA-256   : ${HASH:-n/a}"
    echo "Packets   : $PKTS TCP/IP"
    echo "IOCs      : $n_ioc"
    echo
    echo "== Alerts =="
    grep ' \[ALERT\] ' "$ACTION_LOG" | cut -d' ' -f3-
    echo
    echo "== Indicators of Compromise =="
    column -s, -t < "$IOC_CSV" 2>/dev/null || cat "$IOC_CSV"
    echo
    echo "== Containment =="
    echo "Ruleset   : $RULES  (mode: $([[ $APPLY -eq 1 ]] && echo ENFORCE || echo DRY-RUN))"
    echo "Blackhole : $(paste -sd' ' "$EXT_BLOCK")"
    echo "Quarantine: $(paste -sd' ' "$INT_QUAR")"
  } > "$REPORT"
  ok "Report: $REPORT   IOCs: $IOC_CSV ($n_ioc)"
}

# ----------------------------- main -----------------------------------------
detect_portscan
detect_synflood
detect_smtp
detect_payload
detect_sweep
detect_beacon
detect_modbus
echo
build_ruleset
apply_ruleset
write_report
rm -f "$FIELDS"
printf '%s\n' "${BLD}Done. Evidence directory: $OUTDIR${RST}"
