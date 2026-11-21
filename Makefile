.PHONY: health qualify-operations preflight qualify-supervision qualify-scanner retention-tools qualify-audit-retention qualify-audit-adoption qualify-audit audit-tools qualify-fips images deploy serve start stop status diagnose logs events resources audit probe monitor qualify qualify-pqc qualify-p2-load foundation docs check test build cli external-probe reminders

images:
	./scripts/build-images.sh
deploy:
	./scripts/deploy-local.sh
serve:
	./scripts/serve-local.sh
start:
	./scripts/start-local.sh
stop:
	./scripts/stop-local.sh
status:
	./scripts/status-local.sh
diagnose:
	./scripts/diagnose-local.sh
logs:
	./scripts/logs-local.sh
events:
	./scripts/events-local.sh
resources:
	./scripts/resources-local.sh
audit:
	./scripts/audit-local.sh
probe:
	./scripts/probe-local.sh
reminders:
	./scripts/labctl reminders
monitor:
	./scripts/monitor-local.sh
qualify:
	./scripts/qualify-k8s.sh
qualify-pqc:
	./scripts/qualify-pqc-k8s.sh
qualify-p2-load:
	python3 tests/qualify_key_load.py --context "$$(cat .lab/kube-context)"
foundation:
	./scripts/qualify-k8s.sh --foundation
docs:
	python3 scripts/generate_openapi.py
	.lab/docs-venv/bin/python scripts/build_docs.py
test:
	python3 -m unittest discover -s tests -p 'test_*.py'
	go test -race ./...
	cd clients/hsm-probe && go test -race ./...
check:
	python3 -m unittest discover -s tests -p 'test_*.py'
	python3 scripts/generate_gateway.py --check
	python3 scripts/generate_openapi.py --check
	.lab/docs-venv/bin/python scripts/build_docs.py --check
	go test -race ./...
	cd clients/hsm-probe && go test -race ./...
	go vet ./...
	cd clients/hsm-probe && go vet ./...
	cd web && npm run build
cli:
	mkdir -p bin
	go build -trimpath -o bin/hsmctl ./cmd/hsmctl
build: cli
	go build -trimpath -o bin/hsm-server ./cmd/hsm-server

external-probe:
	mkdir -p bin
	cd clients/hsm-probe && CGO_ENABLED=0 go build -trimpath -o ../../bin/hsm-probe .

qualify-fips:
	python3 scripts/qualify_fips.py --context "$$(cat .lab/kube-context)"

# Explicit disposable audit qualification target.
qualify-audit:
	python3 tests/qualify_audit.py --context "$$(cat .lab/kube-context)"
audit-tools:
	mkdir -p bin
	go build -trimpath -o bin/hsm-witness ./cmd/hsm-witness
	CGO_ENABLED=0 go build -trimpath -o bin/hsm-audit ./cmd/hsm-audit

qualify-audit-adoption:
	python3 tests/qualify_audit.py --context "$$(cat .lab/kube-context)" --adoption-recovery --output outputs/audit-adoption-qualification.json

retention-tools:
	mkdir -p bin
	go build -trimpath -o bin/hsm-retain ./cmd/hsm-retain
qualify-audit-retention:
	python3 tests/qualify_audit.py --context "$$(cat .lab/kube-context)" --retention --output outputs/audit-retention-qualification.json

qualify-scanner:
	python3 tests/qualify_audit.py --context "$$(cat .lab/kube-context)" --scanner --output outputs/scanner-qualification.json

preflight:
	./scripts/labctl preflight --json
qualify-supervision:
	python3 tests/qualify_audit.py --context "$$(cat .lab/kube-context)" --supervision --output outputs/supervision-qualification.json

# Health is observational; notification attempts and fixture qualification are explicit.
health:
	./scripts/labctl health --json
qualify-operations:
	python3 tests/qualify_audit.py --context "$$(cat .lab/kube-context)" --operations --output outputs/operational-acceptance.json
