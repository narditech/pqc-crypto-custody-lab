.PHONY: test bench demo vet

# Pure Go: no CGo, no liboqs. Only the race detector needs a C toolchain.
export CGO_ENABLED := 0

test: export CGO_ENABLED := 1
test:
	go test -race ./...

vet:
	go vet ./...

bench:
	go test -bench=. -benchmem -count=1 ./internal/schemes ./internal/custody
	go run ./cmd/bench -samples 1000

demo:
	go run ./cmd/demo
