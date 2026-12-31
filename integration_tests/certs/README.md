# Integration Test Certificate Fixtures

> **WARNING:** All certificates and private keys in this directory are **non-production, self-signed test fixtures** generated solely for the local Docker Compose integration test suite. They do not protect any real service or secret.

| Files | Purpose |
| --- | --- |
| `root-ca.pem` | 2048-bit RSA test root CA (2025–2075) used as a custom trust store in `TestNginx130_DHEOnly_FragmentedMultiCertChain`. |
| `chain-bundle.pem`, `chain-leaf.key` | 4096-bit RSA 3-certificate chain (`leaf -> intermediate2 -> intermediate1`) sized to trigger multi-record TLS fragmentation over DHE. |
| `expired.pem`, `expired.key` | Expired 2048-bit RSA self-signed certificate (2020–2021) for expiration detection tests. |
| `private-aia.pem`, `private-aia.key` | 2048-bit RSA leaf certificate with AIA/OCSP/CRL URLs pointing to `http://127.0.0.1:8080/...` to verify SSRF blocking of non-public addresses. |
