# Scoring and observed actions

`DecisionPolicy::decide` remains the extension contract. Implement `ContextualDecisionPolicy` to receive immutable request context and the constrained endpoint settings. The built-in scorer applies endpoint thresholds without mutating shared configuration.

Duplicate rule/component tuples retain the strongest eligible finding, independent of input order. Contributions are confidence multiplied by score and configured weight, capped at 100 for the final score. Rule modes and weights are keyed by the literal rule identifier in `security.scoring.rules`; dots in rule names do not imply nested arrays. Weights must be finite numbers from zero through ten. Modes must be disabled, monitor, protect or strict.

In Protect/Strict, monitor-only rule contributions remain in the explanation but do not increase the enforcement score. Mandatory immediate findings with confidence at least 0.9 still block regardless of their per-rule mode or weight. The immediate confidence threshold can be increased up to 1.0. An effective Monitor decision never blocks; Disabled bypasses middleware inspection. Authorized path policies or stricter tenant policies can select a different effective mode, while the emergency switch always forces Monitor. Observed and enforcement scores are distinct in the explanation.

Incident explanations contain rule identifiers, components, points, confidence, effective modes and thresholds. They omit raw request evidence. Post-response observations preserve the actual response status, record `enforced: false`, and distinguish a recommended action from an action actually taken. They cannot retroactively block the host response.

History decay, cross-request risk accumulation, authentication signal correlation and calibrated scoring profiles remain incomplete. These scoring changes do not establish those capabilities.
