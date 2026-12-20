export GOTOOLCHAIN := local
export GOWORK := off
.PHONY: verify build image
verify:
	go mod verify
	go vet -mod=readonly ./...
	go test -mod=readonly -count=1 ./...
build:
	mkdir -p dist
	CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o dist/caddy ./cmd/caddy
	CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o dist/accessctl ./cmd/accessctl
image:
	docker build --platform linux/amd64 --target gateway -t huisclos:local \
	  --build-arg GO_BUILDER_IMAGE="$$(python3 -Ic 'import json;print(json.load(open("versions.json"))["images"]["go_builder"])')" \
	  --build-arg PYTHON_TOOLING_IMAGE="$$(python3 -Ic 'import json;print(json.load(open("versions.json"))["images"]["python_tooling"])')" .
