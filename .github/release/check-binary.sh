#!/bin/bash
# check-binary.sh <binary> <version>: signs a message with DKIM and verifies it. The one script here
# that is not shared with the other repositories
set -euo pipefail

binary=$1
version=$2
fixtures=test/fixtures

fail() {
    echo "::error::$*"
    exit 1
}

"$binary" --version | tee version-output.txt
grep -qF "$version" version-output.txt || fail "--version does not say $version"

key=$(grep -v -- '-----' "$fixtures/public-rsa.pem" | tr -d '\r\n')
printf '{"test._domainkey.example.com":{"TXT":[["v=DKIM1; k=rsa; p=%s"]]}}' "$key" >dns.json
"$binary" sign "$fixtures/message1.eml" -k "$fixtures/private-rsa.pem" -d example.com -s test -t 1700000000 >signed.eml
"$binary" report signed.eml -n dns.json -i 127.0.0.1 -f a@example.com >report.json
grep -q '"dkim=pass' report.json || {
    cat report.json
    fail "the DKIM signature does not verify"
}
echo "signs and verifies"
