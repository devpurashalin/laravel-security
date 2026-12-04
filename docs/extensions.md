# Public interfaces and extension points

Bind contracts in a host service provider after SecurityServiceProvider. Custom implementations must not retain request data on singletons. The registry is application-lived and deduplicates detector instances by class; detectors must be stateless. Request context is immutable and new for each inspection.

| Contract/API | Purpose |
|---|---|
| Contracts\Detector | Return iterable structured Finding values for a RequestContext. |
| Engine\Registry::register / SecurityShield facade | Add a detector without changing package source. |
| Contracts\DecisionPolicy | Replace score/decision logic. Respect Monitor and emergency disable. |
| Contracts\RequestPolicyResolver | Resolve trusted per-request/tenant endpoint policies without global config mutation. |
| Contracts\TenantResolver | Resolve trusted tenant identity; default returns null. |
| Contracts\IncidentStore | Replace incident persistence; receives sanitized metadata. |
| Contracts\UploadScanner | Local or explicitly consented remote malware scanner verdict. |
| Contracts\DnsResolver | Supply DNS results for protected outgoing transport. |
| Contracts\ProcessRunner | Replace bounded Composer process execution for testing/operations. |
| Events\IncidentRecorded | Subscribe to sanitized persistence events and custom notification channels. |
| Services\ApplicationReporter::report | Report host authorization, OTP, token or workflow violations. |
| Firewall\Firewall | Manage IP/user/token restrictions and trusted IPs. |

Example custom detector:

```php
final class ResourceBudget implements \DevpuraShalin\Security\Contracts\Detector
{
    public function inspect(\DevpuraShalin\Security\Data\RequestContext $context): iterable
    {
        if ((int)$context->request->query('page_size', 0) > 500) {
            yield new \DevpuraShalin\Security\Data\Finding(
                rule: 'app.page_size', category: 'resource_usage', score: 80,
                confidence: 1, component: 'query', immediate: true,
            );
        }
    }
}
```

Register the class in `security.detectors`, or register a resolved instance in the registry during provider boot. Findings expose rule, category, score, confidence, component, recommended action, timestamp, version and evidence. Evidence is deliberately dropped by built-in persistence. Custom stores/listeners must preserve that privacy boundary. A custom detector must bound all work and avoid logging, executing or externally sending inputs.

For host integrations:

```php
app(\DevpuraShalin\Security\Services\ApplicationReporter::class)->report(
    $request,
    new \DevpuraShalin\Security\Data\Finding('app.bola', 'authorization', 90)
);
```

Reporting records a finding; it does not perform host authorization or reject an already completed action. Continue to use Gate/policies and native auth. User restriction lookup is available when authentication already resolves at global middleware time. Token restriction identities are RequestContext::identity values, not raw tokens. Do not log or store token plaintext.
