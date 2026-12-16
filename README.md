# please-access-radius

FreeRadius (3.2.5) custom image — PoC for authenticating Mikrotik hotspot users
against onix API's Radius stub endpoint over RadSec (TCP+TLS / mTLS).

No local user lookup: every auth request is forwarded to onix API via the
`rest` module. See `onix-v2-api`'s `Controllers/Public/RadiusController.cs`.

## Env vars

| Var | Default | Meaning |
|---|---|---|
| `RADSEC_PORT` | `2083` | TCP+TLS listener port |
| `TLS_CERT_FILE` | `/etc/raddb/certs/please-access/server.pem` | FreeRadius server cert, signed by the Radius CA |
| `TLS_KEY_FILE` | `/etc/raddb/certs/please-access/server.key` | FreeRadius server private key |
| `TLS_CA_FILE` | `/etc/raddb/certs/please-access/nas-ca.pem` | CA used to verify incoming client certs (NAS CA — signs Mikrotik/client certs) |
| `REST_AUTH_URL` | `http://onix-api/public-api/Radius/action/Authenticate` | onix API endpoint the `rest` module POSTs the auth request to |
| `RADIUS_LOG_LEVEL` | `info` | `debug` runs `freeradius -X` (full trace, single-threaded — note TLS requires `info`/threaded mode to actually accept connections); anything else runs `freeradius -f -l stdout` |

Cert/key files are expected to already exist at the configured paths (k8s
Secret + ConfigMap volume mounts in `please-protect-center-data-plane`) — this
image does not generate certs itself.

## tools/radius-test-client

Small web app (Flask) that sends a RADIUS Access-Request over RadSec (mTLS)
to `please-access-radius` and shows Accept/Reject — so testing doesn't
require any RADIUS/RadSec tooling or cert handling on the tester's own
machine. Deployed alongside `please-access-radius` in the same namespace;
holds the throwaway test client cert itself (mounted via k8s Secret/ConfigMap,
same pattern as the server cert — see `generate-certs.sh` in
`please-protect-center-data-plane`).

| Var | Default | Meaning |
|---|---|---|
| `RADIUS_HOST` | `please-access-radius` | In-cluster Service name of the FreeRadius listener |
| `RADIUS_PORT` | `2083` | RadSec port |
| `RADIUS_TLS_SERVER_NAME` | `radius-dev.please-access.com` | Must match the server cert's CN (we connect by Service name, not that hostname) |
| `CLIENT_CERT_FILE` / `CLIENT_KEY_FILE` / `CA_CHAIN_FILE` | `/certs/client.pem` / `/certs/client.key` / `/certs/verify-chain.pem` | Test client cert/key + CA chain to verify the server |
