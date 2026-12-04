# Changelog

## Unreleased

Initial pre-release implementation of the detection/enforcement pipeline, privacy-preserving incident storage, firewall, rate counters, upload/outgoing controls, optional dashboard and operational commands. Includes automated regression tests, compatibility workflows and deployment documentation. Full master-brief acceptance remains incomplete; see docs/requirements.md. No version has been tagged or published.

### CI repair

Fixed six formatting violations without changing PHP tokens; pinned Pint and added a fresh-cache full lint command. Split CI into independent quality, compatibility, database, Redis, installation, coverage and benchmark checks with Node 24 actions, failure-time artifacts and a required-check aggregator. All six PHP 8.3/8.4/8.5 × Laravel 12/13 combinations pass in GitHub run 47382706218; measured coverage remains 91.63%. This does not establish production readiness.
