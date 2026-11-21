.PHONY: test vet build

test:
	go test -race ./...

vet:
	go vet ./...

build:
	go build -o bin/swe-swe-url ./cmd/swe-swe-url
