.PHONY: test vet build

test:
	go test -race ./...

vet:
	go vet ./...
	@unformatted=$$(gofmt -l .); if [ -n "$$unformatted" ]; then echo "gofmt needed: $$unformatted"; exit 1; fi

build:
	go build -o bin/swe-swe-url ./cmd/swe-swe-url
