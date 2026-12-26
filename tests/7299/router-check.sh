#!/bin/sh
# Read-only local checks. Do not load mwan3 shell helpers (mwan3_init writes state).
# Exit 0: no mandatory failure; 1: at least one failure; 2: wrong board or usage.
set -u
root=''
failures=0
warnings=0
ok() { printf '[ OK ] %s\n' "$*"; }
warn() { warnings=$((warnings+1)); printf '[WARN] %s\n' "$*"; }
fail() { failures=$((failures+1)); printf '[FAIL] %s\n' "$*"; }
usage() {
    echo 'sh router-check.sh base' >&2
    echo 'sh router-check.sh ports LAN_PORT WAN_PORT WAN_PORT WAN_PORT WAN_PORT' >&2
    echo 'sh router-check.sh quad LAN_PORT PORT:V4:V6 PORT:V4:V6 PORT:V4:V6 PORT:V4:V6' >&2
    exit 2
}
mode=base
if [ "$#" -gt 0 ]; then mode=$1; shift; fi
case "$mode" in
    base) [ "$#" = 0 ] || usage ;;
    ports|quad) [ "$#" = 5 ] || usage ;;
    *) usage ;;
esac
board=$(cat "$root/tmp/sysinfo/board_name" 2>/dev/null)
if [ "$board" != tplink,tl-7dr7299-v1 ]; then
    echo '[STOP] 仅检查 TL-7DR7299 V1 已启动系统。' >&2
    exit 2
fi
ok 'TL-7DR7299 V1'
case "$(uname -r)" in
    6.12.118|6.12.118-*) ok 'Linux 6.12.118' ;;
    *) fail '内核与本配方不符' ;;
esac
if grep -Eiq '^mtd[0-9]+: 07780000 [0-9a-f]+ "ubi"$' "$root/proc/mtd" 2>/dev/null; then
    ok 'UBI 119.5 MiB'
else
    fail '没有确认预期 UBI 分区，先核对闪存与引导'
fi
if [ -r "$root/proc/mounts" ] && grep -q ' /overlay ' "$root/proc/mounts"; then
    avail=$(df -k "$root/overlay" 2>/dev/null | awk 'END {print $(NF-2)}')
    case "$avail" in
        ''|*[!0-9]*) warn '无法读取 overlay 空间' ;;
        *) ok "overlay 可用 $avail KiB"
           if [ "$avail" -lt 81920 ] && [ ! -s "$root/etc/openclash/core/clash_meta" ]; then
               warn '可用空间不足 80 MiB，建议把核心和数据库放到独立持久存储'
           elif [ "$avail" -lt 16384 ]; then
               warn 'overlay 余量不足 16 MiB'
           fi ;;
    esac
else
    warn '未确认持久 overlay，RAM 恢复环境不能替代冷启动验收'
fi
for cmd in apk uci ip iw mwctl dnsmasq ubus jsonfilter iptables ip6tables ipset nft \
        mwan3 wg lua ruby jq iperf3 ethtool; do
    command -v "$cmd" >/dev/null 2>&1 || fail "找不到 $cmd"
done
for p in kmod-dsa-rtl837x kmod-mt_wifi7 kmod-mt7992 mtwifi-cfg-ucode \
        iptables-nft ip6tables-nft kmod-ipt-ipset kmod-nft-compat dnsmasq-full \
        luci-app-mwan3 luci-app-openclash kmod-tun kmod-wireguard ruby-yaml; do
    [ -f "$root/lib/apk/packages/$p.list" ] || fail "缺少 $p 的安装记录"
done
for cmd in iptables ip6tables; do
    if "$cmd" -V 2>/dev/null | grep -q nf_tables; then ok "$cmd 使用 nft 后端"
    else fail "$cmd 后端异常"; fi
done
if dnsmasq --version 2>/dev/null | grep 'ipset' | grep 'nftset' | grep -Evq 'no-ipset|no-nftset'; then
    ok 'dnsmasq 支持 ipset 与 nftset'
else
    fail 'dnsmasq 未确认双集合功能'
fi
[ -d "$root/sys/module/mt_wifi" ] || fail 'mt_wifi 未加载'
[ ! -d "$root/sys/module/mt7996e" ] || fail '出现 mt7996e'
[ -c "$root/dev/net/tun" ] || warn '暂未看到 TUN 字符设备'
if [ -d "$root/sys/module/mtkhnat" ] && [ "$(uci -q get 'firewall.@defaults[0].flow_offloading_hw')" = 1 ]; then
    warn '发现 mtkhnat 和硬件流量分载开关同时存在，请核对实际加速路径'
fi
for port in eth1 lan1 lan2 lan3 lan4 lan5 lan6 sfp; do
    dir=$root/sys/class/net/$port
    if [ ! -d "$dir" ]; then fail "缺少 $port"; continue; fi
    if [ "$(cat "$dir/carrier" 2>/dev/null)" = 1 ]; then
        speed=$(cat "$dir/speed" 2>/dev/null)
        printf '       %-5s link up  %s Mbps\n' "$port" "$speed"
    else printf '       %-5s 无载波\n' "$port"; fi
done
# Print only the channel/frequency and channel width of APs, never their SSID or peers.
radios=$(iw dev 2>/dev/null | awk '
    $1=="Interface" { ap=0 }
    $1=="type" { ap=($2=="AP") }
    ap && $1=="channel" && $2~/^[0-9]+$/ {
        gsub(/[^0-9]/,"",$3); width="?";
        for(i=4;i<NF;i++) if($i=="width:" && $(i+1)~/^[0-9]+$/) width=$(i+1)
        if($3>=2400 && $3<2500) print "2.4GHz","ch",$2,width,"MHz"
        if($3>=4900 && $3<5925) print "5GHz","ch",$2,width,"MHz"
    }')
if [ -n "$radios" ]; then printf '%s\n' "$radios"; else warn 'iw 未报告 AP 频率，请看无线管理页'; fi
if [ -x "$root/etc/openclash/core/clash_meta" ]; then ok '检测到可执行的本地 Meta 核心'
else warn '未见默认位置的可执行 Meta 核心，若用外置存储请另核对'; fi

check_if() {
    # $1 = logical name; $2 = expected netdev; $3 = IPv4 or IPv6
    state=$(ubus call "network.interface.$1" status 2>/dev/null) || {
        fail "$2 $3 逻辑接口不存在"; return
    }
    up=$(printf '%s' "$state" | jsonfilter -e '@.up' 2>/dev/null)
    dev=$(printf '%s' "$state" | jsonfilter -e '@.l3_device' 2>/dev/null)
    if [ "$up" != true ] || [ "$dev" != "$2" ]; then
        fail "$2 $3 未上线或绑定错误"
    else
        if [ "$3" = IPv4 ]; then
            expr='@["ipv4-address"][0].address'
        else
            expr='@["ipv6-address"][0].address'
        fi
        if printf '%s' "$state" | jsonfilter -e "$expr" 2>/dev/null | grep -q .; then
            ok "$2 $3 绑定并获址"
        elif [ "$3" = IPv6 ] && printf '%s' "$state" | jsonfilter -e '@["ipv6-prefix"][0].address' 2>/dev/null | grep -q .; then
            ok "$2 IPv6 已获委派前缀"
        else fail "$2 $3 未确认地址或前缀"; fi
    fi
    if [ -r "$root/var/run/mwan3track/$1/STATUS" ]; then
        if grep -qx online "$root/var/run/mwan3track/$1/STATUS"; then ok "$2 $3 跟踪在线"
        else fail "$2 $3 跟踪未在线"; fi
    else
        warn "$2 $3 未见独立 mwan3track 状态，核对自定义健康探测"
    fi
}

if [ "$mode" != base ]; then
    lan=$1; shift
    case "$lan" in lan[3456]) ;; *) usage ;; esac
    net=$root/sys/class/net
    [ -d "$net/br-lan/brif/$lan" ] || fail '主 LAN 未加入 br-lan'
    [ ! -e "$net/br-lan/brif/eth2" ] || fail '不应把 DSA 上联 eth2 加入 br-lan'
    if [ "$mode" = quad ]; then
        [ "$(cat "$net/$lan/speed" 2>/dev/null)" = 2500 ] || fail '主 LAN 未达 2500 Mbps'
    fi
    ports=" $lan "
    names=" "
    for pair in "$@"; do
        case "$pair" in *[!a-zA-Z0-9_:]*) usage ;; esac
        if [ "$mode" = ports ]; then
            case "$pair" in eth1|lan[1-6]) ;; *) usage ;; esac
        else
            printf '%s\n' "$pair" | grep -Eq '^(eth1|lan[1-6]):[a-zA-Z0-9_]+:[a-zA-Z0-9_]+$' || usage
        fi
        port=$(printf '%s' "$pair" | cut -d: -f1)
        case "$ports" in *" $port "*) usage ;; esac
        ports="$ports$port "
        if [ -e "$net/br-lan/brif/$port" ] || [ -d "$net/$port/brport" ]; then
            fail "$port 仍在桥中，停止接入外线"
        elif [ -d "$net/$port" ]; then
            ok "$port 不在 Linux 网桥内"
        fi
        [ "$mode" = ports ] && continue
        v4=$(printf '%s' "$pair" | cut -d: -f2)
        v6=$(printf '%s' "$pair" | cut -d: -f3)
        for logical in "$v4" "$v6"; do
            case "$names" in *" $logical "*) usage ;; esac
            names="$names$logical "
        done
        [ "$(cat "$net/$port/carrier" 2>/dev/null)" = 1 ] || fail "$port 无载波"
        case "$(cat "$net/$port/speed" 2>/dev/null)" in
            1000|2500|5000|10000) ;; *) fail "$port 低于 1 Gbps 或无法确定速率" ;;
        esac
        check_if "$v4" "$port" IPv4
        check_if "$v6" "$port" IPv6
    done
fi
if [ "$mode" = quad ]; then
    pidof dnsmasq >/dev/null 2>&1 || fail '未发现 dnsmasq 进程'
    if wg show interfaces 2>/dev/null | grep -q .; then ok '存在 WireGuard 接口'
    else warn '未发现活动的 WireGuard 接口'; fi
    if ip -o link show type tun 2>/dev/null | grep -q .; then ok '存在 TUN 接口'
    else warn '未检测到 TUN 网络接口'; fi
    pidof clash_meta >/dev/null 2>&1 || warn '未检测到 clash_meta 进程'
fi
printf 'FAIL=%s WARN=%s\n' "$failures" "$warnings"
[ "$failures" -eq 0 ]
