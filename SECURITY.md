# Security and privacy / Sicurezza e privacy

Engineering preview, unsigned. Do not treat package checksums as publisher authentication. Obtain the ZIP and its external SHA-256 through a trusted channel. Run only known, verified bytes from a local trusted directory without untrusted writers. The WURA elevated launch is not a signed, authenticated staging boundary; do not run it on a machine where the source or its ancestors can be modified by untrusted users. Use a disposable VM and a verified snapshot for any privileged repair or lab experiment.

Do not bypass UAC, antivirus, firewall, journal locks, failed integrity checks, OS/architecture checks or repair gates. Do not alter Windows ACLs to force TCP/IP resets. A restore point is not a full backup. WURA and NRA must not run concurrently. NRA provides diagnostics and guided access to the Windows network reset settings. Automatic repair commands remain disabled.

Diagnostic reports may contain network configuration, IP addresses, local paths, machine identifiers and other potentially identifying information. Do not attach raw reports to public issues. Share only redacted excerpts after review. The optional Winsock collector produces private JSON. The repository excludes raw machine evidence. Do not commit generated outputs. For security defects, use a private reporting channel controlled by the maintainer; enable GitHub private vulnerability reporting before soliciting public reports. No private reporting channel is asserted as already configured.

Scope: no guarantee of universal Windows compatibility, complete rollback, authenticated elevation or fully validated repair. See RELEASE_STATUS.md.
