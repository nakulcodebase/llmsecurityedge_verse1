.PHONY: init-secrets secret-scan test race lint fuzz bench build clean

init-secrets:
	@./scripts/init-secrets.sh

secret-scan:
	@./scripts/secret-scan.sh tracked

test:
	go test ./...

race:
	go test -race ./...

lint:
	go vet ./...
	@if [ -x ./scripts/lint-netguard.sh ]; then ./scripts/lint-netguard.sh; fi

fuzz:
	go test ./internal/controls/arginject -fuzz=FuzzJSONScanner -fuzztime=5s
	go test ./internal/controls/secretflow -fuzz=FuzzDecoderPeeler -fuzztime=5s
	go test ./internal/stream -fuzz=FuzzSSEStateMachine -fuzztime=5s
	go test ./internal/controls/exfil -fuzz=FuzzMarkdownStripper -fuzztime=5s

bench:
	go run ./cmd/bench --out benchmark/results/latest.json --md benchmark/results/latest.md

build:
	mkdir -p bin
	go build -o bin/firewall ./cmd/firewall
	go build -o bin/bench ./cmd/bench

clean:
	rm -rf bin coverage tmp
