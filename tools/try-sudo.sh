#!/usr/bin/env bash
# Start `cfn-review` with a real sudo, in a small Linux of its own. Needs Docker; for development only.
#
#     bash tools/try-sudo.sh
#
# A person there may not use Docker without sudo, as on a fresh Linux. The reports must still be theirs.
set -euo pipefail

tool=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
place=$(mktemp -d "$HOME/.cfn-try.XXXXXX")
trap 'rm -rf "$place"' EXIT
mkdir "$place/home" "$place/empty"
cp -R "$tool/examples/shop" "$place/shop"

docker build --quiet --tag cfn-review-sudo - >/dev/null <<'END'
FROM debian:stable-slim
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends sudo >/dev/null
END

cat >"$place/steps.sh" <<END
set -u
groupadd -o -g $(id -g) person && useradd -o -u $(id -u) -g $(id -g) -d "$place/home" person
echo 'person ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/person
as() { su person -c "cd '$place' && \$1"; }
check() { if [[ \$2 == *"\$3"* ]]; then echo "ok      \$1"; else echo "FAILED  \$1"; echo "\$2" | tail -5; bad=1; fi; }
bad=0
check 'without the right to use Docker' "\$(as "'$tool/cfn-review' shop -y" 2>&1)" 'sudo usermod -aG docker person'
said=\$(as "sudo '$tool/cfn-review' shop -y" 2>&1)
check 'with sudo' "\$said" "$place/home/cfn-reviews/shop/report.html"
check 'the command that it shows' "\$said" "sudo $tool/cfn-review --explain"
check 'compared with the last review' "\$(as "sudo '$tool/cfn-review' shop -y" 2>&1)" 'no change'
as "sudo '$tool/cfn-review' shop -y -o mine.html" >/dev/null 2>&1
check 'every file belongs to the person' "[\$(find "$place" -user 0)]" '[]'
check 'the exit code' "\$(as "sudo '$tool/cfn-review' shop -y" >/dev/null 2>&1; echo "code \$?")" 'code 1'
exit \$bad
END

docker run --rm --network none -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(readlink -f "$(command -v docker)"):/usr/bin/docker:ro" -v "$tool:$tool:ro" -v "$place:$place" \
  cfn-review-sudo bash "$place/steps.sh"
