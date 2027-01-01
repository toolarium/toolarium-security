# toolarium-security

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [ 1.2.4 ] - 2027-01-01

## [ 1.2.3 ] - 2027-01-01
### Fixed
- Self-signed certificates can sign other certificates again, if they are created with `CertificateUtilFactory.getGenerator(true)`; the default `getGenerator()` is unchanged.

## [ 1.2.2 ] - 2026-12-29
### Added
- `CryptionOutputStream.abort()` marks an encryption with incomplete content as invalid.
- `CryptoHashUtil.createHmac` returns the raw bytes of an HMAC.
- EC private keys in the SEC1 format of OpenSSL and RSA public keys in the PKCS#1 format can be read.
- `RSAPrivateKeyPKCS8` implements `RSAPrivateCrtKey`.
- `ToolariumTrustManager.getCertificateCheckResult()` returns the result of the last check as enum.

### Changed
- Updated toolarium-common to 1.3.0; projects no longer have to add this dependency on their own.
- `CryptionSymmetric` uses 600 000 PBKDF2 iterations for a passphrase (was 100 000) and accepts up to 1 200 000 when decrypting (was 200 000). Existing data can still be decrypted; to read new data with version 1.2.0, raise its `maxIterations` or write with `iterations(200_000)`.
- `KeyStoreUtil.createKeyStore` returns the existing key store with a warning if the file already exists (before, it was overwritten).
- `SecurityManagerProviderFactory.getSecurityManagerProvider` reuses an existing key with the given alias (before, it was replaced).
- The alias of a `KeyStoreConfiguration` selects the key to use (before, it was ignored).
- A key store file can only be written with a password, and a `CertificateStore` only with certificates.
- `HashId` rejects an alphabet with a space, and `JsonSignatureUtil.sign` rejects content which is not a single JSON object.
- `ToolariumTrustManager` rejects wildcards such as `*.co.uk` and no longer looks up host names in the DNS: connections by IP address need a certificate with this IP address.
- `KeyConverterFactory.getConverter()` returns `ICertificateConverter` (was `CertificateConverter`) and `DERValue.tag_UTF8String` is corrected to 12: recompile code which uses them.
- `CertificateStore` objects with the same certificates and keys are equal.
- `JavaSecurityTester` ends with the exit code 1 if a test fails.
- Weak keys, few PBKDF2 iterations and short challenges are logged as warning.

### Fixed
- TLS connections failed if the server did not send its root certificate, if its CA had changed the key or if cross-signed certificates were used.
- Certificates generated for an IP address were rejected by clients.
- Certificates could not be created with another key type than their CA, e.g. an EC key signed by an RSA CA.
- Reading a PKCS#12 file lost all certificates of the chain except the first one.
- A failed write destroyed an existing certificate or key file, and updating a key store file could fail on Windows.
- Certificates could not be read from PEM content with additional text or from PKCS#7 blocks.
- Internationalized host names were not supported.
- A client connection without its own key store failed.
- `EC` keys could not be generated without a key size; the default is now 256.
- Check digits: `validate` returns `false` for data without a number and accepts a lower case `x` for modulo 11.
- Missing files, incomplete configurations and invalid keys or certificates give a clear exception.

### Security
- Updated BouncyCastle to 1.87 (CVE-2026-103612).
- An empty certificate chain is rejected (before, it was accepted).
- The strict chain validation rejects weak algorithms and keys by the rules of the Java installation, and certificates of a CA whose name constraints are not marked as critical (old behaviour: `setStrictChainValidation(false)`).
- A revoked certificate was accepted if an issuer in its chain had no CRL or OCSP endpoint.
- `ToolariumTrustManager` rejects the connection if `trustServerCertificate` returns `false` (before, it was accepted); it is only called for the server certificate.
- If none of the given cipher suites is supported, the recommended ones are used with a warning (before, the JVM defaults).
- Restricted SSL contexts respect a TLS version which is disabled in the JVM.
- Encrypting with an empty passphrase is rejected; existing data can still be decrypted.
- `ChallengeResponseUtil.generateResponse` rejects readable text of at least 16 bytes: use random data as challenge.
- `HashId.decrypt` rejects a hash longer than 1024 characters, which could block the caller for minutes; set another limit with `decrypt(hash, maxLength)`.
- Decrypting small invalid data could reserve up to 16 MB of memory.

## [ 1.2.0 ] - 2026-10-27
### Added
- Encryption of content of any size: `CryptionAsymmetric` (RSA keys), `CryptionSymmetric` (AES key or passphrase) and the streams `CryptionOutputStream` / `CryptionInputStream`, configurable with a builder.
- CA certificates: `ICertificateGenerator.createCACertificate` (custom implementations must add it) and `CertificateUtilFactory.getGenerator(true)` for the old behaviour with a parent which is no CA.
- `CertificateVerifier`: optional trusted root certificates, switchable strict chain validation and strict revocation checking; `CertificateUtilFactory.createVerifier(boolean)`.
- `ToolariumTrustManager`: host name verification and revocation checking.
- `KeyStoreUtil.addCertificateToTrustKeystore(alias, certificateChain, global)` and `ReadOnlyKeyStore`.
- `SSLContextFactory.getRecommendedCipherSuites()`, `CryptionUtil.generateSalt()` and `RSAPrivateKeyPKCS8.destroy()`.
- System properties `toolarium.security.legacyPemHeaders` and `toolarium.security.trustManagerAlgorithm` to restore the behaviour of version 1.1.8.

### Changed
- Keys are written with the standard PEM headers (readable by OpenSSL); the old headers are still read.
- Certificate chains are validated strictly by default (old behaviour: `setStrictChainValidation(false)`).
- Generated certificates are end-entity certificates and only get `localhost` as host name if no host name is given; a parent must be a CA.
- `CertificateUtilFactory.getVerifier()` returns a new verifier on every call.
- `ToolariumTrustManager` and `ToolariumKeyManager` work with `SSLEngine` and check the host name of each connection.
- Restricted SSL contexts and `SSLUtil.getSSLServerSocket` use TLSv1.2 / TLSv1.3 only; the given cipher suites are enforced.
- The trust managers use the JVM default algorithm (PKIX).
- The shared default trust keystore is read only, keystores are written safely and only readable by the owner.
- Passphrase encrypted data is limited to 200 000 PBKDF2 iterations by default; `createSecretKeySpec` requires a salt of at least 16 bytes.
- Logs of routine operations are DEBUG instead of INFO.

### Fixed
- Runs on Java 8 again.
- Revocation checking works when it is enabled.
- Key material is no longer exposed in exception messages.
- Malformed input (PEM, DER, certificates, keys, signatures) gives a clear exception instead of a crash, hang or wrong result.
- `HashId` with very large numbers, `Modulo11` with long numbers and the deprecated `PKIUtil` public key header constants.
- Complete Javadoc.

## [ 1.1.8 ] - 2026-10-20
### Changed
- Updated dependencies: toolarium-common 1.2.0.

## [ 1.1.7 ] - 2026-09-20
### Changed
- Updated dependencies: toolarium-common 1.1.0, BouncyCastle 1.86.
- Migrated all password handling from `ISecuredValue<String>` / `String` to `ISecuredSecretValue` / `char[]` across KeyStoreUtil, SecurityManagerProviderFactory, SecurityManagerProviderImpl, CertificateStore, and CertificateGenerator to avoid plaintext password exposure in heap memory.
- Replaced deprecated `SecureSecret.toCharArray()` calls with `useChars(Function)` pattern via a private `withSecret()` helper to ensure temporary char arrays are zeroed automatically.
- CertificateGenerator main method reads keystore password into `char[]` and zeroes it after use.
- JsonSignatureUtil.verify() rewrote signature extraction to use exact structural matching against constants derived from sign() format, plus base64 validation, preventing JSON signature bypass via key-name injection.
- SecurityManagerProviderFactory: added `DEFAULT_ALIAS` and `DEFAULT_PASSWORD` constants for the no-arg convenience method defaults; added `WARNING: FOR DEVELOPMENT/TESTING ONLY` Javadoc on the zero-arg overload.
- CertificateVerifier: revocation check disabled by default; added prominent class-level and constructor-level WARNING Javadoc; `System.setProperty("com.sun.security.enableCRLDP", "true")` is now set lazily inside `verifyRevocation()` only when actually needed (guarded to avoid redundant sets); self-signed root verification site documented that it does not validate against a trust anchor.
- ToolariumTrustManager: documented that `getHostname()` returns null and hostname verification is skipped by default.
- SignatureUtil.sign(): added best-effort `PrivateKey.destroy()` call after signing to zero key material; DEBUG log site annotated with warning about key metadata exposure.
- SSLContextFactory: replaced class-level WARNING comment with usage documentation; added `createSslContext(ISecurityManagerProvider, String...)` overload to allow an explicit cipher suite allow-list, and `applyCipherSuites(SSLEngine, String...)` helper that validates suites against JVM-supported ones.
- CryptUtil: restored `ALGORITHM_AES` constant (was accidentally commented out).
- `volatile` added to `CertificateVerifier.revocationEnabled` for correct multi-threaded visibility.
- CertificateVerifier: replaced `System.setProperty("com.sun.security.enableCRLDP")` with scoped `PKIXRevocationChecker` (PREFER_CRLS + NO_FALLBACK + SOFT_FAIL) to avoid global JVM state and gracefully handle certs without CRL/OCSP endpoints.
- CertificateGenerator: fixed issuer DN to preserve exact DER bytes from parent cert; fixed AuthorityKeyIdentifier on leaf certs to reference the issuer's public key; use JDK-native X509Certificate for PKIX path validator compatibility.
- DERInputStream: added bounds check before `data[offset+1]` access to prevent ArrayIndexOutOfBoundsException on malformed DER input.
- SSLContextFactory: upgraded from `TLSv1.2` to `TLS` context so TLS 1.3 is negotiated when both peers support it; added `RECOMMENDED_CIPHER_SUITES` constant covering TLS 1.3 (AES-GCM, ChaCha20) and TLS 1.2 (ECDHE/DHE + AES-GCM) suites.

## [ 1.1.6 ] - 2026-05-11
### Changed
- Updated dependencies: toolarium-common 1.0.0, BouncyCastle 1.80.
- SSLContextFactory uses TLSv1.2 instead of generic TLS to prevent TLS 1.0/1.1 negotiation.
- SSLServerSocket restricted to TLSv1.2/TLSv1.3 protocols only.
- CertificateGenerator uses SecureRandom for certificate serial numbers instead of System.currentTimeMillis().
- CertificateGenerator sets BasicConstraints CA=true only for root certificates, end-entity certificates get CA=false.
- CertificateGenerator assigns appropriate KeyUsage per certificate type (CA vs end-entity).
- CertificateGenerator SAN extension merges user-provided DN and localhost into a single extension.
- CertificateGenerator EC signature algorithm corrected to SHA256withECDSA.
- CertificateGenerator main method now takes password and other parameters as arguments.
- CryptoHashUtil.createHashWithKey() replaced custom HMAC with javax.crypto.Mac (HmacSHA256).
- SecurityManagerProviderFactory methods now throw GeneralSecurityException instead of returning null.
- SecurityManagerProviderFactory trust keystore uses getPath() instead of getName() for consistent file resolution.
- CertificateVerifier verifies self-signed root certificates with their own public key.
- CertificateVerifier exception wrapping now preserves the original cause.
- KeyConverterFactory throws IllegalArgumentException for unsupported key algorithms instead of silent RSA fallback.
- ToolariumTrustManager uses ConcurrentHashMap and volatile fields for thread safety.
- ToolariumTrustManager rejects empty/null certificate chains with CertificateException.
- ToolariumKeyManager logs private key info at DEBUG level instead of INFO.
- Sensitive data (challenge nonces, signatures) no longer logged; only metadata (length/size).
- Javadoc algorithm examples updated from SHA1withRSA to SHA256withRSA/SHA256withECDSA.
- CertificateStore file permissions use POSIX owner-only on Unix, best-effort on Windows.
- DER parser: added recursion depth limits, bounds checks, and max length validation (32 MB).
- DER parser: replaced InputStream.available() with full stream read for indefinite-length encoding.
- DER parser: DERInputBuffer.toByteArray() returns empty array instead of null.
- DER parser: DERInputStream.init() propagates errors instead of swallowing silently.
- Cached SecureRandom and BouncyCastleProvider instances for performance.
- Cached default trust keystore to avoid rebuilding on every call.
- CryptUtil.isStrongEncryptionEnabled() no longer permanently caches transient failures.
- CryptUtil.createSecretKeySpec() zeroes key material after use.
- RSAPrivateKeyPKCS8 uses defensive copying in constructor and getEncoded().
- Resource leaks fixed: try-with-resources in KeyStoreUtil, CertificateStore, SSLUtil.
- HashId.encode() padding loop guards against infinite recursion.
- CertificateFilter null-safe for all filter methods.
- KeyStoreUtil.writePKCS12KeyStore() logs warning instead of silently overwriting corrupted keystores.
- All LOG.debug() calls guarded with LOG.isDebugEnabled() where string concatenation is involved.
- JsonSignatureUtil validation logic fixed (AND to OR) and verify uses quoted key matching.

### Added
- CertificateVerifier: opt-in certificate revocation checking (CRL/OCSP) via setRevocationEnabled().

### Deprecated
- CryptoHashUtil.md5(): MD5 is cryptographically broken, use sha256() or sha512().
- CryptoHashUtil.sha1(): SHA-1 is cryptographically weak, use sha256() or sha512().
- KeyStoreUtil.getTrustAllCertificateManager(): insecure, disables all certificate validation.

## [ 1.1.5 ] - 2025-01-03
### Added
- Added class com.github.toolarium.security.configuration.PKIConfigurationUtil.

### Changed
- Removed FileUtil and use FileUtil from toolarium-common.

## [ 1.1.4 ] - 2025-01-01
### Added
- Added class com.github.toolarium.security.test.JavaSecurityTester.

### Changed
- Updated library dependencies.

## [ 1.1.3 ] - 2024-08-03
### Changed
- Updated javadoc.
- Enhanced interface of ISecuritManagerProvider.

## [ 1.1.2 ] - 2024-06-28
### Changed
- Updated library dependencies.

## [ 1.1.1 ] - 2023-12-27
### Added
- Added CertificateTestUtil.

### Fixed
- KeyStoreUtil adding certificates.

## [ 1.1.0 ] - 2023-12-26
### Changed
- Refactoring APIs.

### Added
- Extended test cases.
- JSON signatire support.
- Added modulo 10 and 11 support.

## [ 1.0.4 ] - 2023-12-22
### Added
- Enhanced EC support.

## [ 1.0.3 ] - 2023-12-11
### Fixed
- Index issue bugfix.

## [ 1.0.2 ] - 2023-12-11
### Added
- Enhanced KeyStoreUtil.

### Fixed
- Stabilized tests.

## [ 1.0.1 ] - 2023-12-10
### Fixed
- Updated Bouncy Castle library.

## [ 1.0.0 ] - 2023-12-10
### Added
- Test several cases.
- Finalised implementation.

## [ 0.2.0 ] - 2023-08-03
### Added
- Added ISecurityManagerProvider, IKeyStoreConfiguration and KeyStoreUtil.
- Additional test cases.

## [ 0.1.0 ] - 2023-07-25
### Added
- Setup initial version.
- PKIUtuil class and tests from jpTools.
- Added RSAPrivateKeyPKCS8 classes and tests from jpTools.
- CertificateStore implemented.
- CertificateChainAnalyzeUtil added.
