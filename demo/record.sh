#!/usr/bin/env bash
# Records the README screencast (assets/demo.gif) and, for directory
# listings, store/demo.mp4 and store/demo.png, from demo/sshca.tape.
#
#   demo/record.sh key-create    an Ed25519 AWS KMS key at alias/ssh-ca
#                                (about $1 a month, prorated, while it exists)
#   demo/record.sh               records against that key
#   demo/record.sh key-teardown  deletes the alias and schedules the key's
#                                deletion (7 days, the minimum)
#
# Needs go, vhs, docker, ssh-keygen and the aws CLI, with AWS credentials and
# a region in the environment. The recording runs in a throwaway HOME with a
# throwaway key for alice, and logs in to a local sshd container that trusts
# only the CA, so nothing of yours is on screen.
set -euo pipefail

cd "$(dirname "$0")/.."
alias_name=alias/ssh-ca
state=store/key-id
container=sshca-demo-sshd
mkdir -p store

case "${1:-record}" in
key-create)
  [ ! -e "$state" ] || { echo "a demo key already exists: $(cat "$state"); run key-teardown first" >&2; exit 1; }
  taken=$(aws kms list-aliases --query "Aliases[?AliasName=='$alias_name'].AliasName" --output text)
  [ -z "$taken" ] || { echo "$alias_name already exists in this account and region" >&2; exit 1; }
  id=$(aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY \
    --description "sshca screencast; scheduled for deletion after use" \
    --tags TagKey=purpose,TagValue=sshca-screencast \
    --query KeyMetadata.KeyId --output text)
  echo "$id" >"$state"
  aws kms create-alias --alias-name "$alias_name" --target-key-id "$id"
  echo "created key $id as $alias_name"
  ;;

key-teardown)
  [ -e "$state" ] || { echo "no demo key recorded in $state" >&2; exit 1; }
  id=$(cat "$state")
  # Delete the alias only if it still points at the demo key.
  ours=$(aws kms list-aliases --key-id "$id" --query "Aliases[?AliasName=='$alias_name'].AliasName" --output text)
  [ -z "$ours" ] || aws kms delete-alias --alias-name "$alias_name"
  aws kms schedule-key-deletion --key-id "$id" --pending-window-in-days 7 --query DeletionDate --output text
  rm "$state"
  echo "key $id is scheduled for deletion on the date above"
  ;;

record)
  home=$(mktemp -d)
  trap 'docker rm -f "$container" >/dev/null 2>&1 || true; rm -rf "$home"' EXIT
  go build -trimpath -o "$home/bin/sshca" .
  # Short-lived credentials in the environment: the throwaway HOME has no
  # AWS config of its own.
  eval "$(aws configure export-credentials --format env)"
  export AWS_REGION="${AWS_REGION:-$(aws configure get region)}"
  # A named profile would send the SDK looking for a config file that the
  # throwaway HOME does not have.
  unset AWS_PROFILE AWS_DEFAULT_PROFILE
  mkdir -p "$home/.ssh"
  ssh-keygen -q -t ed25519 -N '' -C alice@laptop -f "$home/.ssh/id_ed25519"
  "$home/bin/sshca" pubkey --ca "awskms:$alias_name" >"$home/ca.pub"
  # Built once and cached by docker, so a recording needs no network for sshd.
  docker build -q -t "$container" - >/dev/null <<'EOF'
FROM alpine:3
# The Alpine CDN sometimes stalls a download; retry rather than hang.
RUN for i in 1 2 3 4 5 6; do timeout 20 apk update -q && timeout 20 apk add -q openssh-server && exit 0; done; exit 1
RUN ssh-keygen -A && adduser -D alice && echo 'alice:*' | chpasswd -e
CMD ["/usr/sbin/sshd", "-D", "-e", "-o", "TrustedUserCAKeys=/etc/ssh/ca.pub", "-o", "AuthorizedKeysFile=none", "-o", "PasswordAuthentication=no"]
EOF
  docker run -d --rm --name "$container" --hostname server -p 127.0.0.1:2222:22 \
    -v "$home/ca.pub:/etc/ssh/ca.pub:ro" "$container" >/dev/null
  for _ in $(seq 30); do
    ssh-keyscan -p 2222 127.0.0.1 >"$home/.ssh/known_hosts" 2>/dev/null && [ -s "$home/.ssh/known_hosts" ] && break
    sleep 1
  done
  [ -s "$home/.ssh/known_hosts" ] || { echo "sshd in $container did not come up" >&2; exit 1; }
  printf 'Host server\n  HostName 127.0.0.1\n  Port 2222\n  IdentityFile %s/.ssh/id_ed25519\n  IdentitiesOnly yes\n  UserKnownHostsFile %s/.ssh/known_hosts\n' "$home" "$home" >"$home/.ssh/config"
  DEMO_HOME="$home" vhs demo/sshca.tape
  ;;

*)
  sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac
