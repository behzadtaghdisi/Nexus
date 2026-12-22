.PHONY: all edge core bench sni test clean tidy

all: edge core bench sni

tidy:
	go mod tidy

edge:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nexus-edge ./cmd/edge

core:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nexus-core ./cmd/core

bench:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nexus-bench ./cmd/nexus-bench

sni:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/nexus-sni ./cmd/nexus-sni

test:
	go vet ./...
	go test -race -count=1 ./...

clean:
	rm -rf bin/ cache/
