# Release preparation

Use semantic versioning; the current source is unreleased. Before any tag, ensure all implemented behavior is tested, required compatibility/quality jobs pass, documentation accurately records limitations, security review is complete and unresolved critical defects are fixed. The full master brief remains incomplete; see requirements.md. Do not label this production-ready.

Run Composer validation/audit, Pint, Larastan, full tests/coverage, all database and PHP/framework combinations, Redis concurrency/failure tests and fresh-host install/config/route cache checks. Perform live deployment and provider validation plus representative concurrent load tests. Review composer archive contents for secrets and development artifacts. Update CHANGELOG, delivery evidence and version policy.

The release-readiness workflow only validates and produces an archive for review. It does not tag, push, create a GitHub release or publish to Packagist. Publishing requires explicit maintainer approval and repository/Packagist setup. No remote repository or public release was created in this task.
