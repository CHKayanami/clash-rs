verify:
  cargo run -p clash-rs -- -t

run:
  cargo run -p clash-rs -- -c config.yaml

fmt:
  cargo +nightly fmt

test:
  cargo test --workspace -F plus

verge-win verge_path='C:\Apps\Clash Verge\verge-mihomo-alpha.exe':
  cargo build -p clash-rs --release --features=standard
  rm -f "{{verge_path}}"
  cp target/release/clash-rs.exe "{{verge_path}}"

test-api token='test_token' url='http://127.0.0.1:9093/proxies':
  curl -H "Authorization: Bearer {{token}}" {{url}}
