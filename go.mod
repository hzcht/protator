module github.com/hzcht/protator

go 1.26.1

toolchain go1.27.5

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/apernet/hysteria/core/v2 v2.14.0
	github.com/elazarl/goproxy v1.9.4
	github.com/metacubex/utls v1.8.7
	github.com/mxschmitt/playwright-go v0.6401.0
	github.com/oschwald/geoip2-golang v1.13.0
	github.com/sagernet/sing v0.9.0-beta.4
	github.com/sagernet/sing-quic v0.7.1
	github.com/sagernet/sing-vmess v0.2.9-0.20261130040717-f97239c0f17e
	github.com/zeebo/blake3 v0.2.4
	go.yaml.in/yaml/v3 v3.0.5
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.64.0
	h12.io/socks v1.0.3
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/apernet/quic-go v0.65.1-0.20261109005002-2895f039137a // indirect
	github.com/deckarep/golang-set/v2 v2.9.0 // indirect
	github.com/go-stack/stack v1.8.1 // indirect
	github.com/gofrs/uuid/v5 v5.5.1 // indirect
	github.com/klauspost/compress v1.20.4 // indirect
	github.com/klauspost/cpuid/v2 v2.0.12 // indirect
	github.com/oschwald/maxminddb-golang v1.13.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	github.com/sagernet/quic-go v0.61.0-sing-box-mod.6 // indirect
	github.com/stretchr/objx v0.5.3 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	go.mongodb.org/mongo-driver v1.17.10 // indirect
	golang.org/x/exp v0.0.0-20250911091902-df9299821621 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/apernet/hysteria/core/v2 => ./third_party/hysteria

replace github.com/elazarl/goproxy => ./third_party/goproxy
