.PHONY: all build clean

all: build

generate:
	@echo "correlator: no code generation needed"

build:
	CGO_ENABLED=1 go build -o correlator .

clean:
	rm -f correlator audit.db
