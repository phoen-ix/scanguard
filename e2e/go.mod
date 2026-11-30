// Not Go code: a module of its own, so the plugin module's ./... (go vet, go test) skips e2e/ and with it the Go
// package that eslint's dependency flatted ships in node_modules. It replaces a postinstall script, which the
// fleet .npmrc (ignore-scripts=true) would not run.
module scanguard/e2e

go 1.22
