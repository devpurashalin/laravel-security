<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Engine\Scorer;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class ScoringBoundaryTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/disclosure', fn () => response('SQLSTATE[example]', 200)->header('Content-Type', 'text/plain'));
        Route::get('/search', fn () => 'ok');
    }

    public function test_duplicate_order_cannot_downgrade_a_finding_and_tuple_keys_do_not_collide(): void
    {
        $strong = new Finding('sql', 'injection', 80);
        $weak = new Finding('sql', 'injection', 10, .5, 'request', true);
        $scorer = new Scorer;
        self::assertSame(80, $scorer->decide([$strong, $weak], 'protect')->score);
        self::assertSame(80, $scorer->decide([$weak, $strong], 'protect')->score);
        self::assertCount(2, $scorer->decide([new Finding('a|b', 'x', 10, 1, 'c'), new Finding('a', 'x', 10, 1, 'b|c')], 'monitor')->findings);
    }

    public function test_rule_monitor_mode_keeps_explanation_without_enforcement(): void
    {
        config(['security.scoring.rules' => ['sql' => ['mode' => 'monitor', 'weight' => 2]]]);
        $decision = (new Scorer)->decide([new Finding('sql', 'injection', 80)], 'protect');
        self::assertSame('monitor', $decision->action);
        self::assertSame(160, $decision->explanation['contributions'][0]['points']);
        self::assertSame(0, $decision->score);
    }

    public function test_global_monitor_and_disabled_modes_cannot_be_escalated_by_rule_policy(): void
    {
        config(['security.scoring.rules' => ['sql' => ['mode' => 'strict']]]);
        $scorer = new Scorer;
        self::assertSame('monitor', $scorer->decide([new Finding('sql', 'injection', 100, 1, 'body', true)], 'monitor')->action);
        self::assertSame('allow', $scorer->decide([new Finding('sql', 'injection', 100, 1, 'body', true)], 'disabled')->action);
    }

    public function test_mandatory_immediate_findings_cannot_be_disabled_by_per_rule_overrides(): void
    {
        config(['security.scoring.rules' => ['resource.sensitive' => ['mode' => 'disabled', 'weight' => 0]]]);
        self::assertSame('block', (new Scorer)->decide([new Finding('resource.sensitive', 'path', 100, 1, 'path', true)], 'protect')->action);
        self::assertNotSame('block', (new Scorer)->decide([new Finding('uncertain', 'path', 1, .2, 'path', true)], 'protect')->action);
    }

    public function test_contextual_thresholds_are_applied_without_mutating_configuration(): void
    {
        $request = Request::create('/search');
        $context = RequestContext::from($request, app(TenantResolver::class), app(Redactor::class));
        $decision = (new Scorer)->decideFor($context, [new Finding('signal', 'input', 30)], 'protect', ['thresholds' => ['limit' => 30]]);
        self::assertSame('limit', $decision->action);
        self::assertSame(50, config('security.thresholds.limit'));
        self::assertSame(30, $decision->explanation['thresholds']['limit']);
    }

    public function test_endpoint_thresholds_reach_middleware_decision(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/search' => ['thresholds' => ['limit' => 30]]]]);
        $this->get('/search?filter[%24ne]=x')->assertStatus(429);
    }

    public function test_post_response_observation_never_claims_to_have_blocked_the_host(): void
    {
        config(['security.mode' => 'protect', 'security.response.inspect' => true, 'security.incidents.driver' => 'database']);
        $this->get('/disclosure')->assertOk();
        $payload = json_decode(DB::table('security_incidents')->value('payload'), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('monitor', $payload['action']);
        self::assertSame('block', $payload['explanation']['recommended_action']);
        self::assertSame(200, $payload['explanation']['response_status']);
        self::assertFalse($payload['explanation']['enforced']);
    }

    public function test_invalid_weight_fails_explicitly(): void
    {
        config(['security.weights' => ['sql' => -1]]);
        $this->expectException(\InvalidArgumentException::class);
        (new Scorer)->decide([new Finding('sql', 'input', 40)], 'protect');
    }

    public function test_invalid_mode_fails_explicitly(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new Scorer)->decide([], 'unknown');
    }

    public function test_invalid_threshold_fails_explicitly(): void
    {
        config(['security.thresholds.block' => 101]);
        $this->expectException(\InvalidArgumentException::class);
        (new Scorer)->decide([], 'protect');
    }

    public function test_invalid_immediate_confidence_fails_explicitly(): void
    {
        config(['security.scoring.immediate_confidence' => .1]);
        $this->expectException(\InvalidArgumentException::class);
        (new Scorer)->decide([], 'protect');
    }

    public function test_invalid_rule_mode_fails_explicitly(): void
    {
        config(['security.scoring.rules' => ['sql' => ['mode' => 'unknown']]]);
        $this->expectException(\InvalidArgumentException::class);
        (new Scorer)->decide([new Finding('sql', 'input', 40)], 'protect');
    }

    public function test_registry_preserves_the_strongest_finding_before_custom_decision_policies_run(): void
    {
        $registry = new Registry;
        $registry->register(new class implements Detector
        {
            public function inspect(RequestContext $context): iterable
            {
                yield new Finding('same.rule', 'input', 80);
                yield new Finding('same.rule', 'input', 10);
                yield new Finding('a|b', 'input', 20, 1, 'c');
                yield new Finding('a', 'input', 30, 1, 'b|c');
            }
        });
        $context = RequestContext::from(Request::create('/search'), app(TenantResolver::class), app(Redactor::class));
        $findings = $registry->inspect($context);
        self::assertCount(3, $findings);
        self::assertSame(80, $findings[0]->score);
    }

    public function test_non_finite_confidence_is_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Finding('invalid', 'input', 10, NAN);
    }
}
