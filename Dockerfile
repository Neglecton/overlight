FROM eclipse-temurin:27-jre@sha256:e75a6c838b4ae25e225bd1c3d9cec1e705a2f451ab766b14315b93882623267d

LABEL org.opencontainers.image.source="https://github.com/Neglecton/overlight"

RUN install -d -o 0 -g 0 -m 0755 /opt/overlight \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/overlight

COPY --chown=0:0 --chmod=0444 target/overlight.jar /opt/overlight/overlight.jar

COPY --chmod=0555 <<'EOF' /usr/local/bin/overlight-entrypoint
#!/bin/sh
set -eu
umask 077
data=/var/lib/overlight
fail() { printf 'Overlight：%s\n' "$1" >&2; exit 78; }
denied() { fail "请将 $data 挂载为可读写，允许容器初始化权限和切换用户，或预设属主 10001:10001、目录 700、文件 600 后用 --user 10001:10001 启动。"; }
unsafe() { fail "请将空目录或含原 master.key（32 字节）和 overlight.mv.db 的 Overlight 专用目录挂载到 $data。两个文件必须是普通文件，不能使用符号链接或硬链接。"; }

[ ! -L "$data" ] || unsafe
cd "$data" 2>/dev/null || denied
identity=$(id -u):$(id -g)

# 先校验全部目标。stat 不跟随链接，%f 首位 8 表示普通文件，%h 为链接数。
metadata() {
    [ ! -L "$1" ] || unsafe
    [ -e "$1" ] || return 0
    info=$(stat -c '%f:%h:%s:%u:%g:%a' "$1" 2>/dev/null) || denied
    case "$1:$info" in
        .:4???:*|master.key:8???:1:32:*|overlight.mv.db:8???:1:*) printf '%s\n' "${info#*:*:*:}" ;;
        *) unsafe ;;
    esac
}
dir=$(metadata .)
key=$(metadata master.key)
db=$(metadata overlight.mv.db)
if [ -z "$key" ]; then
    [ -z "$db" ] || fail '已有数据库缺少 master.key，请从同一份备份恢复原密钥。'
    entry=$(find . -mindepth 1 -maxdepth 1 -printf x -quit 2>/dev/null) || denied
    [ -z "$entry" ] || unsafe
elif [ -z "$db" ]; then
    # 首次启动可能在写完密钥后中断，仅凭密钥不能接管其他目录。
    [ "$dir" = 10001:10001:700 ] && [ "$key" = 10001:10001:600 ] || unsafe
fi

repair() {
    case "$2" in ''|10001:10001:"$3") return 0 ;; esac
    [ "${identity%:*}" = 0 ] || denied
    [ "$(metadata "$1")" = "$2" ] || unsafe
    [ "${2##*:}" = "$3" ] || chmod -h "00$3" "$1" 2>/dev/null || denied
    [ "${2%:*}" = 10001:10001 ] || chown -h 10001:10001 "$1" 2>/dev/null || denied
    [ "$(metadata "$1")" = "10001:10001:$3" ] || denied
}

as_app() {
    case "$identity" in
        0:*) exec setpriv --reuid=10001 --regid=10001 --clear-groups --no-new-privs -- "$@" ;;
        10001:10001) exec setpriv --no-new-privs -- "$@" ;;
        *) denied ;;
    esac
}
# 若容器禁止切换身份，在改动挂载前退出。
(as_app true) 2>/dev/null || denied
repair . "$dir" 700
repair master.key "$key" 600
repair overlight.mv.db "$db" 600

# 用实际运行身份检查只读挂载，无需创建探测文件。
(as_app sh -c '
    [ -r . ] && [ -w . ] && [ -x . ] || exit 1
    [ -z "$1" ] || [ -r master.key ] || exit 1
    [ -z "$2" ] || { [ -r overlight.mv.db ] && [ -w overlight.mv.db ]; }
' sh "$key" "$db") 2>/dev/null || denied
as_app "$@"
EOF

WORKDIR /opt/overlight
VOLUME ["/var/lib/overlight"]
USER 0:0

EXPOSE 8088 80 443

ENTRYPOINT ["/usr/local/bin/overlight-entrypoint", "java", "-XX:+ExitOnOutOfMemoryError", "-jar", "/opt/overlight/overlight.jar", "--no-watch", "--host", "0.0.0.0", "--port", "8088", "--data", "/var/lib/overlight"]
