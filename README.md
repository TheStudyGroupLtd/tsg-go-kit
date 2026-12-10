# tsg-go-kit

Shared Go packages for The Study Group services.

| Package | What it does | Used by |
|---|---|---|
| `authkit` | Checks login tokens issued by TSG-ERP (Ed25519/EdDSA) with the public keys at the ERP's `/.well-known/jwks.json`. Holds no secrets. | TSG-Exam, TSG-Learn |

```go
import "github.com/TheStudyGroupLtd/tsg-go-kit/authkit"

v := authkit.NewVerifier(os.Getenv("AUTH_JWKS_URL"))
```

## Releasing

This repo is public so services and their Docker builds can fetch it without a
token. It must never contain secrets or business logic.

1. Change the code, run `go vet ./... && go test ./...`.
2. Tag a version: `git tag v0.x.y && git push origin v0.x.y`.
3. In each service: `go get github.com/TheStudyGroupLtd/tsg-go-kit@v0.x.y && go mod tidy`.
