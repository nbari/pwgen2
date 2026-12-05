#!/usr/bin/env bash
set -euo pipefail
image=${1:?Expected an image tag}
version=${2:?Expected a release version}
engine=${CONTAINER_ENGINE:-docker}
options=(--rm --read-only --network=none --cap-drop=ALL --security-opt=no-new-privileges)

user="$("$engine" image inspect --format '{{.Config.User}}' "$image")"
[[ "$user" == 65532:65532 ]] || { echo "Expected a non-root image, got user '$user'." >&2; exit 1; }

actual="$("$engine" run "${options[@]}" "$image" --version)"
[[ "$actual" == "pwgen2 $version" ]] || { echo "Unexpected image version: $actual" >&2; exit 1; }
"$engine" run "${options[@]}" "$image" --pin --json 6 2 |
    jq -e 'length == 2 and all(.[]; .hash == null and (.password | test("^[0-9]{6}$")))' >/dev/null
echo "$actual generated two PINs as $user."
