.PHONY: verify fmt vet test build

verify: fmt vet test build

fmt:
	test -z "$$(gofmt -l .)"

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

build:
	go build ./cmd/...
