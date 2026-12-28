#!/bin/bash
# Tests for the image version manifest (salt/image_versions.yaml) and the
# shell code that reads it. Usage: tests/image-versions-test.sh
set -uo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failed=0

# check <name> <actual> <expected>
check() {
  if [[ "$2" == "$3" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: got '$2', want '$3'"
    failed=1
  fi
}

DEFAULT_SALT_DIR="$repo"
# shellcheck source=/dev/null
. "$repo/salt/common/tools/sbin/so-image-common"
check "the installed manifest is the default" "$IMAGE_VERSIONS_FILE" "$repo/salt/image_versions.yaml"

IMAGE_VERSIONS_FILE="$tmp/versions.yaml"
cat > "$IMAGE_VERSIONS_FILE" << 'END'
# so-old: 1
so-nginx: "1.31.10_cc11.6.0" # pinned
so-redis: 7.4.12
so-redis-extra: 9
so-soc: '$VERSION'
END
VERSION=4.0.0
check "a quoted version with a comment" "$(image_tag so-nginx)" "v1.31.10_cc11.6.0"
check "an image whose name starts another's" "$(image_tag so-redis)" "v7.4.12"
check "\$VERSION is the Security Onion version" "$(image_tag so-soc)" "v4.0.0"
check "an image with no version fails" "$(image_tag so-old 2>&1; echo $?)" "No version for so-old in $IMAGE_VERSIONS_FILE
1"

docker() { printf '%s\n' "ghcr.io/repo/so-nginx:v1.31.10_cc11.6.0" "mgr:5000/repo/so-redis:v7.4.11" "mgr:5000/repo/so-soc:v4.0.0" "mgr:5000/repo/so-kafka:4.4.0"; }
check "an image in the registry at its tag exists" "$(image_exists so-soc; echo $?)" "0"
check "an image at another tag doesn't" "$(image_exists so-redis; echo $?)" "1"
check "an image at its version without the v doesn't" "$(echo 'so-kafka: 4.4.0' >> "$IMAGE_VERSIONS_FILE"; image_exists so-kafka; echo $?)" "1"
check "an image only from upstream doesn't" "$(image_exists so-nginx; echo $?)" "1"

# Setup's check of the ISO's registry tar.
eval "$(sed -n '/^registry_tar_has_soversion() {/,/^}/p' "$repo/setup/so-functions")"
tags="$tmp/tar/docker/registry/v2/repositories/security-onion-solutions"
mkdir -p "$tags/so-soc/_manifests/tags/v4.0.0" "$tags/so-kafka/_manifests/tags/v4.4.0"
tar -cf "$tmp/registry.tar" -C "$tmp/tar" docker
check "the tar has this release's SOC image" "$(registry_tar_has_soversion "$tmp/registry.tar" "$(VERSION=4.0.0 image_tag so-soc)"; echo $?)" "0"
check "another image's tag doesn't count" "$(registry_tar_has_soversion "$tmp/registry.tar" v4.4.0; echo $?)" "1"

# Every image that is pulled, or used by a state or script, has a version.
IMAGE_VERSIONS_FILE="$repo/salt/image_versions.yaml"
used="$({
  for role in so-import so-manager so-helix; do
    container_list "$role"
    printf '%s\n' "${TRUSTED_CONTAINERS[@]}"
  done
  grep -rhoI "image_tags\['[^']*'\]" "$repo/salt" | sed -e "s/.*\['//" -e "s/'\]//"
  echo so-tcpreplay
} | sort -u)"
missing=""
for image in $used; do
  image_tag "$image" > /dev/null 2>&1 || missing+="$image "
done
check "every image in use has a version" "$missing" ""

exit "$failed"
