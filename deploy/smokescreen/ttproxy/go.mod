// This go.mod only marks the directory as a separate module, so the
// ThreatTracker module (go build ./..., go mod tidy, golangci-lint) leaves it
// alone. The proxy is built inside a Smokescreen checkout (see the Dockerfile),
// which supplies its dependencies; this file is not copied there.
module ttproxy

go 1.27
