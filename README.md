# Docker metadata verification

A manually dispatched, metadata-only check on a fresh standard GitHub-hosted Ubuntu 24.04 runner.

The workflow verifies Ubuntu and Docker APT signatures, pins Docker's signing key,
reports exact candidates for docker-ce, docker-ce-cli, containerd.io,
docker-buildx-plugin and docker-compose-plugin, and runs apt-get -s only.
The complete dependency proposal uses an empty simulated package-status database;
it is not an installation plan for the runner's preinstalled package baseline.
No package installation, container pull or service-start command is executed.

Dispatch requires separate owner approval and verification of zero-cost eligibility.
Use approval ONE_METADATA_ONLY_NO_INSTALL and zero_cost_verified=true only after
those checks. Each authorization covers one dispatch; do not automatically rerun.
The job timeout is 15 minutes. Sanitized artifacts have one-day retention and a
5 MiB size ceiling. Package payloads are not downloaded or verified.

Artifacts contain signature evidence, five candidate versions, the simulated
transaction, repository package hashes, status and SHA256SUMS. A partial artifact
or failed run is not proof of success. No repository secrets or checkout are used.
Any package installation requires a new target-specific review and approval.

Release identities follow the authenticated publisher's schema. Ubuntu requires
Codename=noble. Docker requires Origin=Docker, Label=Docker CE and Suite=noble;
its Codename is optional, but must equal noble if present. Signing identity,
architecture and component checks remain mandatory. Failures produce sanitized
field-specific failure.json evidence; unexpected text is hashed and redacted.

Offline synthetic regression tests (no network or APT execution):
`python3 -B tests/test_release_identity.py`
