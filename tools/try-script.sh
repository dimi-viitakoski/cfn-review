#!/usr/bin/env bash
# Try `cfn-review` in awkward places, and compare how it ends. Needs Docker; for development only.
#
#     bash tools/try-script.sh
#
# It runs on Linux and on a Mac, which has bash 3.2 and no `timeout`.
set -uo pipefail

script=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/cfn-review
# In the home folder, because on a Mac Docker may not see any other place.
place=$(mktemp -d "$HOME/.cfn-try.XXXXXX") || exit 2
trap 'chmod -R u+rwx "$place"; rm -rf "$place"' EXIT
cd "$place" || exit 2
# Reports go to a home folder of its own. Docker still needs its settings from the real one.
export DOCKER_CONFIG=${DOCKER_CONFIG:-$HOME/.docker} HOME=$place/home
mkdir "$HOME"
failed=0

echo 'This takes one or two minutes. Each line is one check.'

limited() { # ends the command after 30 seconds
  if command -v timeout >/dev/null; then timeout 30 "$@"; else perl -e 'alarm 30; exec @ARGV or exit 127' "$@"; fi
}

project() { # a small project in a folder with this name
  mkdir -p "$1"
  printf 'Resources:\n  Topic: {Type: AWS::SNS::Topic}\n' >"$1/main.yaml"
}

try() { # what it is about, the exit code, a text that must appear, and the command
  local what=$1 code=$2 text=$3 got=0
  shift 3
  limited "$@" >said 2>&1 </dev/null || got=$?
  if [[ $got == "$code" ]] && grep -qF -- "$text" said && ! grep -q 'Traceback\|: line [0-9]' said; then
    echo "ok      $what"
  else
    if [[ $got == "$code" ]]; then
      echo "FAILED  $what: the right exit code, but not the expected text"
    else
      echo "FAILED  $what: ended with $got instead of $code"
    fi
    sed 's/^/          /' said | head -5
    failed=1
  fi
}

project shop
try 'a normal project' 0 'cfn-reviews/shop/report.html' "$script" shop -y
try 'the same again, over the old report' 0 'cfn-reviews/shop/report.html' "$script" shop -y
try 'nothing changed since then' 0 'no change' "$script" shop -y
printf '  Address: {Type: AWS::EC2::EIP}\n' >>shop/main.yaml
try 'something new since then' 0 '1 new' "$script" shop -y
sed -i.old '/Address/d' shop/main.yaml && rm shop/main.yaml.old
try 'fixed since then' 0 '1 fixed' "$script" shop -y
echo broken >"$HOME/cfn-reviews/shop/last.json"
try 'a damaged memory of the last review' 0 "can't be compared" "$script" shop -y
rm "$HOME/cfn-reviews/shop/last.json" && mkdir "$HOME/cfn-reviews/shop/last.json"
try 'a folder in its place' 0 'shop/report.html' "$script" shop -y
rm -r "$HOME/cfn-reviews/shop/last.json"
project other/shop
project secret && printf 'Parameters:\n  DbPassword: {Type: String, Default: example-hunter2}\n' >>secret/main.yaml
try 'another project with the same name' 0 'cfn-reviews/shop-2/report.html' "$script" other/shop -y
try 'the first one still has its place' 0 'cfn-reviews/shop/report.html' "$script" shop -y
try 'the other one too' 0 'cfn-reviews/shop-2/report.html' "$script" other/shop -y
try 'one template of the project' 0 'cfn-reviews/main/report.html' "$script" shop/main.yaml
mkdir "$HOME/cfn-reviews/mine" && echo mine >"$HOME/cfn-reviews/mine/report.html"
project mine
try 'a folder there that is not from the tool' 0 'cfn-reviews/mine-2/report.html' "$script" mine -y
[[ $(cat "$HOME/cfn-reviews/mine/report.html") == mine ]] || { echo 'FAILED  a file was overwritten' && failed=1; }
project .hidden
try 'a project with a hidden name' 0 'cfn-reviews/project.hidden/report.html' "$script" .hidden -y
try 'a file of your own choice' 0 "$place/chosen.html" "$script" shop -y -o chosen.html
[[ -s chosen.html ]] || { echo 'FAILED  the chosen file is empty' && failed=1; }
# shellcheck disable=SC2016 # nothing in these names may run
for name in 'a b' 'a,b' 'a"b' "a'b" '$(touch hacked)' '`touch hacked`' 'a;touch hacked' $'line\nbreak' 'ä'; do
  project "$name"
  try "a folder called $(printf '%q' "$name")" 0 'Full report' "$script" "$name" -y
done
project ./-rf
try 'a folder that looks like an option' 0 'Full report' "$script" ./-rf -y
[[ ! -e hacked ]] || { echo 'FAILED  a folder name was run as a command' && failed=1; }

mkfifo shop/pipe.yaml
ln -s . shop/loop
ln -s /etc shop/etc
try 'a pipe and links in the folder' 0 'Full report' "$script" shop -y
mkdir shop/closed && chmod 000 shop/closed
try 'a folder that may not be opened' 0 'closed may not be opened' "$script" shop -y
chmod 700 shop/closed

mkdir empty readonly && chmod 555 readonly
echo mine >notes.txt
try 'an empty folder' 2 'no CloudFormation template' "$script" empty -y
try 'a project that is not there' 2 'there is no file' "$script" nowhere
try 'the command that it shows' 1 "$script --explain SEC-003" "$script" secret/main.yaml
mkdir bin && ln -s "$script" bin/cfn-review
try 'the same after linking it' 1 ' cfn-review --explain SEC-003' env PATH="$PWD/bin:$PATH" cfn-review secret/main.yaml
try 'no home folder' 2 'no home folder' env -u HOME "$script" shop -y
try 'a home folder that is closed' 2 "can't be saved" env HOME="$place/readonly" "$script" shop -y
try 'no place for the report' 2 "can't be saved" "$script" shop -y -o readonly/x.html
try 'a folder for the report that is not there' 2 "can't be saved" "$script" shop -y -o nowhere/x.html
try 'a folder as the report' 2 "isn't a file" "$script" shop -y -o empty
try 'a device as the report' 2 "isn't a file" "$script" shop -y -o /dev/null
try 'somebody else'"'"'s file as the report' 2 "isn't a report of this tool" "$script" shop -y -o notes.txt
[[ $(cat notes.txt) == mine ]] || { echo 'FAILED  a file was overwritten' && failed=1; }
try 'a reader that stops early' 0 'shop  ' bash -c '"$0" shop --check | head -1' "$script"
try 'a list of stacks' 2 'as stacks.yaml' "$script" --stacks shop/stacks.yaml
try 'a rule in one word' 0 'SEC-003' "$script" --explain=SEC-003
try 'a report in one word' 0 "$place/word.html" "$script" shop -y --output=word.html
try 'two places for the report' 2 'end the command with' "$script" shop -o x.html --format json
try 'an unknown option' 2 'no option --nonsense' "$script" shop --nonsense x
try 'an unknown value' 2 'error: argument --profile' "$script" shop -y --profile nonsense

# A Docker that fails, or that warns while it builds.
mkdir stub
cat >stub/docker <<'END'
#!/bin/sh
case $1 in
  image) [ "$STUB" = run ] ;;
  build) echo DEPRECATED >&2; [ "$STUB" != build ] ;;
  info)
    [ "$STUB" != denied ] || { echo 'permission denied while trying to connect' >&2; exit 1; }
    [ "$STUB" != off ] || { echo 'Cannot connect to the Docker daemon' >&2; exit 1; } ;;
  run) echo 'bind source path does not exist' >&2; exit 125 ;;
esac
END
chmod +x stub/docker
try 'a person who may not use Docker' 2 'sudo usermod -aG docker' env STUB=denied PATH="$PWD/stub:$PATH" "$script" shop -y
try 'a Docker that is not running' 2 "Docker doesn't answer" env STUB=off PATH="$PWD/stub:$PATH" "$script" shop -y
try 'a folder that Docker cannot see' 2 "can't see that folder" env STUB=run PATH="$PWD/stub:$PATH" "$script" shop -y
try 'one template there' 2 "can't see that folder" env STUB=run PATH="$PWD/stub:$PATH" "$script" shop/main.yaml
try 'an image that cannot be built' 2 'DEPRECATED' env STUB=build PATH="$PWD/stub:$PATH" "$script" shop -y
try 'a warning while it builds' 2 'Preparing' env STUB=warn PATH="$PWD/stub:$PATH" "$script" shop -y
! grep -q DEPRECATED said || { echo 'FAILED  the warning is shown' && failed=1; }
exit "$failed"
