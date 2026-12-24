export GOTOOLCHAIN := local
export GOWORK := off

.PHONY: verify-toolchain check-images smoke-scheduler demo-local test
verify-toolchain:
	bash scripts/verify-toolchain.sh --install
	node_modules/.bin/protoc-gen-es --version | grep -Fx 'protoc-gen-es v2.17.0'
	node_modules/.bin/octobus version | grep -Fx 'version: v0.11.0'

check-images:
	bash scripts/verify-toolchain.sh --require-images

smoke-scheduler:
	bash tests/upstream/agent-compose-command-smoke.sh

demo-local:
	GOPROXY=off GOSUMDB=off $(MAKE) smoke-scheduler
	GOPROXY=off GOSUMDB=off go run ./cmd/reprobe-demo

test: verify-toolchain smoke-scheduler
	go test ./...
	npm test
	bash scripts/test-verify-toolchain.sh
	bash scripts/verify-repo-boundary.sh
	bash scripts/test-verify-repo-boundary.sh
