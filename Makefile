.PHONY: test vet build e2e docker deploy

COMMIT_TIME := $(shell git log -1 --format=%cI 2>/dev/null)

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
	docker build --build-arg COMMIT_TIME=$(COMMIT_TIME) -t swe-swe-url .

# Deploy to Fly, stamping the homepage with the last commit time.
# The image carries ./allowed_keys (git-ignored; see deploy/allowed_keys.example).
deploy:
	@test -s allowed_keys || { echo "allowed_keys missing: cp deploy/allowed_keys.example allowed_keys, then add client lines"; exit 1; }
	fly deploy --build-arg COMMIT_TIME=$(COMMIT_TIME)
