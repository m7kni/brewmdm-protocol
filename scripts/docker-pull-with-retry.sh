#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 <platform> <image>" >&2
  exit 2
fi

platform="$1"
image="$2"

max_attempts="${DOCKER_PULL_MAX_ATTEMPTS:-3}"
base_delay="${DOCKER_PULL_RETRY_DELAY_SECONDS:-5}"
timeout_seconds="${DOCKER_PULL_TIMEOUT_SECONDS:-120}"

case "$max_attempts" in
  '' | *[!0-9]*)
    echo "docker-pull-with-retry: DOCKER_PULL_MAX_ATTEMPTS must be a positive integer" >&2
    exit 2
    ;;
esac
if [ "$max_attempts" -lt 1 ]; then
  echo "docker-pull-with-retry: DOCKER_PULL_MAX_ATTEMPTS must be at least 1" >&2
  exit 2
fi

case "$base_delay" in
  '' | *[!0-9]*)
    echo "docker-pull-with-retry: DOCKER_PULL_RETRY_DELAY_SECONDS must be a non-negative integer" >&2
    exit 2
    ;;
esac

case "$timeout_seconds" in
  '' | *[!0-9]*)
    echo "docker-pull-with-retry: DOCKER_PULL_TIMEOUT_SECONDS must be a non-negative integer" >&2
    exit 2
    ;;
esac

timeout_bin=""
if [ "$timeout_seconds" -gt 0 ]; then
  if command -v timeout >/dev/null 2>&1; then
    timeout_bin="timeout"
  elif command -v gtimeout >/dev/null 2>&1; then
    timeout_bin="gtimeout"
  fi
fi

attempt=1
delay="$base_delay"
while true; do
  if [ -n "$timeout_bin" ]; then
    set +e
    "$timeout_bin" -k 5 "$timeout_seconds" docker pull --platform "$platform" "$image"
    status=$?
    set -e
  else
    set +e
    docker pull --platform "$platform" "$image"
    status=$?
    set -e
  fi

  if [ "$status" -eq 0 ]; then
    exit 0
  fi

  if [ "$attempt" -ge "$max_attempts" ]; then
    echo "docker-pull-with-retry: failed to pull $image for $platform after $attempt attempts (exit $status)" >&2
    exit "$status"
  fi

  echo "docker-pull-with-retry: attempt $attempt/$max_attempts failed for $image ($platform, exit $status); retrying in ${delay}s" >&2
  if [ "$delay" -gt 0 ]; then
    sleep "$delay"
  fi
  delay=$((delay * 2))
  attempt=$((attempt + 1))
done
