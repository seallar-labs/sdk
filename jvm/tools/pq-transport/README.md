# Seallar PQ mTLS transport

The JVM, Node.js and Rust clients use this companion executable for a tenant enrolled on the PQ mTLS gateway. Use Go 1.27.4 or a newer patched Go toolchain. Go 1.27 added native ML-DSA support for private TLS certificate chains. [Go 1.27 release notes](https://go.dev/doc/go1.27)

From this directory, test and build the executable.

```sh
go test ./...
go build -trimpath -o /your/approved/bin/seallar-pq-transport .
```

Install the executable and enrollment material in locations writable only by the application operator. On POSIX, give the enrollment directory mode `0700` and the three files mode `0600`.

| Enrollment file | Contents |
| --- | --- |
| `pq-roots.pem` | Tenant-approved ML-DSA-65 trust anchors for the Seallar gateway |
| `pq-client.pem` | Enrolled ML-DSA-65 client certificate and any intermediates |
| `pq-client-key.pem` | Private key belonging to the enrolled client certificate |

Configure the SDK with the executable path, enrollment directory, server leaf certificate SHA-256 and client leaf certificate SHA-256. Compute both fingerprints over the DER form of the leaf certificate and verify them through the operator’s trusted onboarding channel. The asset signing public key used to verify a signing receipt has its own onboarding trust record. See [the JVM SDK](../../README.md) and the [Spring Boot example](../../examples/spring-boot/README.md).

The executable resolves `api.seallar.com` through standard DNS and connects directly on TCP 443. It uses the canonical hostname for SNI and HTTP, verifies the pinned ML-DSA-65 server chain against the enrolled trust anchors, and requires the enrolled ML-DSA-65 client certificate. Each exchange uses TLS 1.3 with X25519MLKEM768 and HTTP/1.1. The helper caps an exchange at 14 seconds and returns a failure for a redirect. The SDK can impose a shorter deadline.

Each signing request selects `production` or `sandbox` with `X-Seallar-Environment`. The transport requires the gateway to echo the exact environment once in the response. Use the enrollment material issued for the selected environment.

The SDK invokes the executable once per request with the enrollment directory and the two leaf pins as arguments. It sends one JSON request through stdin and reads the result from stdout. OAuth credentials are carried in the request stream. Use the SDK’s status method with the same request ID and original data after an unresolved signing submission.

If your fixed NAT exit depends on the source interface, your operator can build with `-ldflags="-X main.sourceIPv4=${PRIVATE_IPV4}"` using the local private IPv4 of that interface. The customer still registers the public NAT address. Leaving this unset preserves system routing. The hostname, port and certificate checks remain unchanged.
