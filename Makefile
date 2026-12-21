STATICCHECK = go run honnef.co/go/tools/cmd/staticcheck@latest
GOVULNCHECK = go run golang.org/x/vuln/cmd/govulncheck@latest

.PHONY: check fmt mod vet staticcheck vuln test

check: fmt mod vet staticcheck vuln

fmt:
	@files=$$(gofmt -l .); if [ -n "$$files" ]; then echo "Not formatted with gofmt:"; echo "$$files"; exit 1; fi

mod:
	go mod tidy -diff
	go mod verify

vet:
	go vet ./...

staticcheck:
	$(STATICCHECK) ./...

vuln:
	$(GOVULNCHECK) ./...

test:
	go test -count=1 ./...
