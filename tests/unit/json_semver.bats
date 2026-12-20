#!/usr/bin/env bats
# Linux CI unit tests for src/lib/json.sh & src/lib/semver.sh (run under mawk, gawk, BusyBox awk)

setup() {
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-bats.XXXXXX")
  # shellcheck disable=SC1091
  source "${BATS_TEST_DIRNAME}/../../src/lib/encode.sh"
  # shellcheck disable=SC1091
  source "${BATS_TEST_DIRNAME}/../../src/lib/json.sh"
  # shellcheck disable=SC1091
  source "${BATS_TEST_DIRNAME}/../../src/lib/semver.sh"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
}

@test "json: distinguishes empty string, null, and absent key" {
  cat > "${TEST_TMPDIR}/sample.json" <<'EOF'
{"empty":"","nothing":null,"zero":0,"flag":false}
EOF
  run agsbx_json_type "${TEST_TMPDIR}/sample.json" "/empty"
  [ "$status" -eq 0 ]
  [ "$output" = "string" ]

  run agsbx_json_get_str "${TEST_TMPDIR}/sample.json" "/empty"
  [ "$status" -eq 0 ]
  [ "$output" = "" ]

  run agsbx_json_type "${TEST_TMPDIR}/sample.json" "/nothing"
  [ "$status" -eq 0 ]
  [ "$output" = "null" ]

  run agsbx_json_get_str "${TEST_TMPDIR}/sample.json" "/nothing"
  [ "$status" -eq 3 ]

  run agsbx_json_get_str "${TEST_TMPDIR}/sample.json" "/missing"
  [ "$status" -eq 1 ]

  run agsbx_json_get_scalar "${TEST_TMPDIR}/sample.json" "/zero"
  [ "$status" -eq 0 ]
  [ "$output" = "0" ]

  run agsbx_json_get_scalar "${TEST_TMPDIR}/sample.json" "/flag"
  [ "$status" -eq 0 ]
  [ "$output" = "false" ]
}

@test "json: preserves tabs, newlines, quotes, backslashes, and pointer-special keys without TSV collision" {
  cat > "${TEST_TMPDIR}/tricky.json" <<'EOF'
{"a/b~c":"line1\nline2\t\"quoted\"\\end","a":{"b~c":"nested"}}
EOF
  run agsbx_json_get_str "${TEST_TMPDIR}/tricky.json" "/a~1b~0c"
  [ "$status" -eq 0 ]
  expected=$'line1\nline2\t"quoted"\\end'
  [ "$output" = "$expected" ]

  run agsbx_json_get_str "${TEST_TMPDIR}/tricky.json" "/a/b~0c"
  [ "$status" -eq 0 ]
  [ "$output" = "nested" ]
}

@test "json: decodes BMP Unicode and surrogate pairs identically across AWK engines" {
  cat > "${TEST_TMPDIR}/uni.json" <<'EOF'
{"ascii":"\u0041\u0020B","cjk":"\u4e2d\u6587","emoji":"\uD83D\uDE80"}
EOF
  run agsbx_json_get_str "${TEST_TMPDIR}/uni.json" "/ascii"
  [ "$status" -eq 0 ]
  [ "$output" = "A B" ]

  run agsbx_json_get_str "${TEST_TMPDIR}/uni.json" "/cjk"
  [ "$status" -eq 0 ]
  [ "$output" = "中文" ]

  run agsbx_json_get_str "${TEST_TMPDIR}/uni.json" "/emoji"
  [ "$status" -eq 0 ]
  [ "$output" = "🚀" ]
}

@test "json: rejects duplicate keys, trailing garbage, lone surrogates, \\u0000, and raw NUL" {
  printf '{"a":1,"a":2}\n' > "${TEST_TMPDIR}/dup.json"
  run agsbx_json_validate "${TEST_TMPDIR}/dup.json"
  [ "$status" -eq 2 ]

  printf '{"a":1} trailing\n' > "${TEST_TMPDIR}/trail.json"
  run agsbx_json_validate "${TEST_TMPDIR}/trail.json"
  [ "$status" -eq 2 ]

  printf '{"a":"\\uD800"}\n' > "${TEST_TMPDIR}/lone.json"
  run agsbx_json_validate "${TEST_TMPDIR}/lone.json"
  [ "$status" -eq 2 ]

  printf '{"a":"\\u0000"}\n' > "${TEST_TMPDIR}/nul_esc.json"
  run agsbx_json_validate "${TEST_TMPDIR}/nul_esc.json"
  [ "$status" -eq 2 ]

  printf '{"a":"x\000y"}\n' > "${TEST_TMPDIR}/nul_raw.json"
  run agsbx_json_validate "${TEST_TMPDIR}/nul_raw.json"
  [ "$status" -eq 2 ]
}

@test "json: enforces max depth and max byte size limits" {
  printf '[[[1]]]\n' > "${TEST_TMPDIR}/deep.json"
  AGSBX_JSON_MAX_DEPTH=2 run agsbx_json_validate "${TEST_TMPDIR}/deep.json"
  [ "$status" -eq 2 ]

  AGSBX_JSON_MAX_DEPTH=4 run agsbx_json_validate "${TEST_TMPDIR}/deep.json"
  [ "$status" -eq 0 ]

  AGSBX_JSON_MAX_BYTES=4 run agsbx_json_validate "${TEST_TMPDIR}/deep.json"
  [ "$status" -eq 2 ]
}

@test "json: canonical equality handles reordered keys, Unicode equivalence, and Mita arrays (R3-10)" {
  cat > "${TEST_TMPDIR}/mita_a.json" <<'EOF'
{"portBindings":[{"port":8443,"protocol":"TCP"},{"portRange":"2012-2022","protocol":"UDP"}],"egress":{"proxies":[{"name":"b1"}]}}
EOF
  cat > "${TEST_TMPDIR}/mita_b.json" <<'EOF'
{"egress":{"proxies":[{"name":"b\u0031"}]},"portBindings":[{"protocol":"TCP","port":8443},{"protocol":"UDP","portRange":"2012-2022"}]}
EOF
  cat > "${TEST_TMPDIR}/mita_diff.json" <<'EOF'
{"egress":{"proxies":[{"name":"b2"}]},"portBindings":[{"protocol":"TCP","port":8443},{"protocol":"UDP","portRange":"2012-2022"}]}
EOF
  run agsbx_json_equal_canonical "${TEST_TMPDIR}/mita_a.json" "${TEST_TMPDIR}/mita_b.json"
  [ "$status" -eq 0 ]

  run agsbx_json_equal_canonical "${TEST_TMPDIR}/mita_a.json" "${TEST_TMPDIR}/mita_diff.json"
  [ "$status" -eq 1 ]

  run agsbx_json_array_len "${TEST_TMPDIR}/mita_a.json" "/portBindings"
  [ "$status" -eq 0 ]
  [ "$output" = "2" ]
}

@test "semver: compares core versions, large numeric segments, prerelease suffixes, and build metadata" {
  run agsbx_semver_cmp "v1.2.9" "1.2.10"
  [ "$status" -eq 0 ]
  [ "$output" = "-1" ]

  run agsbx_semver_cmp "3.40.0-beta.2" "3.40.0-beta.10"
  [ "$status" -eq 0 ]
  [ "$output" = "-1" ]

  run agsbx_semver_cmp "3.40.0-rc.1" "3.40.0"
  [ "$status" -eq 0 ]
  [ "$output" = "-1" ]

  run agsbx_semver_cmp "v2.0.0+build.1" "2.0.0+build.99"
  [ "$status" -eq 0 ]
  [ "$output" = "0" ]

  run agsbx_semver_is_prerelease "v3.40.0-beta.1"
  [ "$status" -eq 0 ]

  run agsbx_semver_is_prerelease "v3.40.0"
  [ "$status" -eq 1 ]
}

@test "semver: enforces upgrade/downgrade direction (R3-12) and full 3-digit display versions (D-10)" {
  run agsbx_semver_check_direction upgrade "v1.12.0" "v1.12.1"
  [ "$status" -eq 0 ]

  run agsbx_semver_check_direction upgrade "v1.12.1" "v1.12.0"
  [ "$status" -eq 1 ]

  run agsbx_semver_check_direction upgrade "v1.12.0" "v1.12.0"
  [ "$status" -eq 3 ]

  run agsbx_semver_check_direction downgrade "v26.7.28" "v26.3.27"
  [ "$status" -eq 0 ]

  run agsbx_semver_check_direction downgrade "v26.3.27" "v26.7.28"
  [ "$status" -eq 1 ]

  run agsbx_semver_valid "v01.2.3"
  [ "$status" -eq 1 ]

  run agsbx_semver_valid "v1.2.3-01"
  [ "$status" -eq 1 ]

  run agsbx_version_display_valid "v2.0.0 (261219)"
  [ "$status" -eq 0 ]

  run agsbx_version_display_valid "v2.0.0 (261219.1)"
  [ "$status" -eq 0 ]

  run agsbx_version_display_valid "v2.0 (261219)"
  [ "$status" -eq 1 ]
}
