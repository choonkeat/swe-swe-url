.PHONY: test vet build e2e docker

test:
	go test -race ./...

vet:
	go vet ./...
	@unformatted=$$(gofmt -l .); if [ -n "$$unformatted" ]; then echo "gofmt needed: $$unformatted"; exit 1; fi

build:
	go build -o bin/swe-swe-url ./cmd/swe-swe-url

e2e: build
	./scripts/e2e.sh

docker:
	docker build -t swe-swe-url .
