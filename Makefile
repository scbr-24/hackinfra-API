.PHONY: build test run fmt clean

build:
	cargo build --release -p platform

test:
	cargo test -p platform

run:
	cargo run -p platform

fmt:
	cargo fmt --all

clean:
	rm -rf target
