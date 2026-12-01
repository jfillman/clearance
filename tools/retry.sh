# shellcheck shell=bash
# Sourced by the CI scripts: retry CMD [ARGS...] runs CMD up to RETRY_TRIES times (default 5), sleeping 2, 4, 8, 16
# seconds between tries, and returns the last try's status. For downloads of release assets, which fail now and then
# with a transient error; it never changes what is downloaded, so a checksum check after it still decides.
retry() {
  local tries="${RETRY_TRIES:-5}" delay=2 n=1
  while :; do
    "$@" && return 0
    local rc=$?
    if [ "$n" -ge "$tries" ]; then
      echo "retry: giving up after $n tries: $*" >&2
      return "$rc"
    fi
    echo "retry: try $n failed ($rc), again in ${delay}s: $*" >&2
    sleep "$delay"; delay=$((delay * 2)); n=$((n + 1))
  done
}
