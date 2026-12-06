<?php

declare(strict_types=1);

namespace DevpuraShalin\Security;

use DevpuraShalin\Security\Commands\SecurityCommand;
use DevpuraShalin\Security\Contracts\Clock;
use DevpuraShalin\Security\Contracts\CspNonceResolver;
use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Contracts\FirewallStore;
use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Contracts\IncidentArchiveStore;
use DevpuraShalin\Security\Contracts\IncidentExportStore;
use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Contracts\OutgoingDestinationPolicy;
use DevpuraShalin\Security\Contracts\OutgoingTransport;
use DevpuraShalin\Security\Contracts\ProcessRunner;
use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\RateClock;
use DevpuraShalin\Security\Contracts\RateIdentityResolver;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use DevpuraShalin\Security\Contracts\UserIdentityResolver;
use DevpuraShalin\Security\Contracts\WebhookClock;
use DevpuraShalin\Security\Contracts\WebhookVerifier;
use DevpuraShalin\Security\Detectors\InputDetector;
use DevpuraShalin\Security\Detectors\ProtocolDetector;
use DevpuraShalin\Security\Detectors\ProtocolMetadataDetector;
use DevpuraShalin\Security\Detectors\SensitiveResourceDetector;
use DevpuraShalin\Security\Detectors\StructuredInputDetector;
use DevpuraShalin\Security\Detectors\UploadDetector;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Engine\Scorer;
use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Files\DatabaseQuarantineStore;
use DevpuraShalin\Security\Firewall\DatabaseFirewallStore;
use DevpuraShalin\Security\Http\LaravelHttpTransport;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Http\StrictDestinationPolicy;
use DevpuraShalin\Security\Idempotency\DatabaseIdempotencyStore;
use DevpuraShalin\Security\Middleware\EnforceIdentity;
use DevpuraShalin\Security\Middleware\InspectRequest;
use DevpuraShalin\Security\RateLimiting\AdaptiveRateLimiter;
use DevpuraShalin\Security\RateLimiting\DefaultRateIdentityResolver;
use DevpuraShalin\Security\RateLimiting\SystemRateClock;
use DevpuraShalin\Security\Services\AuthenticationListener;
use DevpuraShalin\Security\Services\ConfiguredIncidentStore;
use DevpuraShalin\Security\Services\DatabaseIncidentArchiveStore;
use DevpuraShalin\Security\Services\DatabaseIncidentExportStore;
use DevpuraShalin\Security\Services\DatabaseRuntimeModeStore;
use DevpuraShalin\Security\Services\DefaultCspNonceResolver;
use DevpuraShalin\Security\Services\DefaultRequestPolicyResolver;
use DevpuraShalin\Security\Services\DefaultTenantResolver;
use DevpuraShalin\Security\Services\IncidentSchedule;
use DevpuraShalin\Security\Services\LaravelUserIdentityResolver;
use DevpuraShalin\Security\Services\NotifyIncident;
use DevpuraShalin\Security\Services\OperationalReporter;
use DevpuraShalin\Security\Services\QuarantineSchedule;
use DevpuraShalin\Security\Services\ResponseLifecycle;
use DevpuraShalin\Security\Services\ResponseSecurity;
use DevpuraShalin\Security\Services\SymfonyProcessRunner;
use DevpuraShalin\Security\Services\SystemClock;
use DevpuraShalin\Security\Services\SystemDnsResolver;
use DevpuraShalin\Security\Webhooks\HmacWebhookVerifier;
use DevpuraShalin\Security\Webhooks\SystemWebhookClock;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Middleware\AuthenticateWithBasicAuth;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\ServiceProvider;

final class SecurityServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(QuarantineStore::class, DatabaseQuarantineStore::class);
        $this->app->bind(RuntimeModeStore::class, DatabaseRuntimeModeStore::class);
        $this->app->bind(Clock::class, SystemClock::class);
        $this->app->singleton(OperationalReporter::class);
        $this->app->bindIf(CspNonceResolver::class, DefaultCspNonceResolver::class);
        $this->app->singleton(ResponseSecurity::class);
        $this->app->bind(TimedProcessRunner::class, SymfonyProcessRunner::class);
        $this->app->bind(OutgoingDestinationPolicy::class, StrictDestinationPolicy::class);
        $this->app->bind(OutgoingTransport::class, fn () => new LaravelHttpTransport(config('security.outgoing.ca_bundle')));
        $this->app->bind(WebhookClock::class, SystemWebhookClock::class);
        $this->app->bind(WebhookVerifier::class, HmacWebhookVerifier::class);
        $this->app->bind(IdempotencyStore::class, DatabaseIdempotencyStore::class);
        $this->app->bind(UserIdentityResolver::class, LaravelUserIdentityResolver::class);
        $this->app->bind(RateClock::class, SystemRateClock::class);
        $this->app->bind(RateIdentityResolver::class, DefaultRateIdentityResolver::class);
        $this->app->bind(RateLimiter::class, AdaptiveRateLimiter::class);
        $this->app->bind(FirewallStore::class, DatabaseFirewallStore::class);
        $this->mergeConfigFrom(__DIR__.'/../config/security.php', 'security');
        $this->app->bind(DnsResolver::class, SystemDnsResolver::class);
        $this->app->bind(RequestPolicyResolver::class, DefaultRequestPolicyResolver::class);
        $this->app->bind(ProcessRunner::class, SymfonyProcessRunner::class);
        $this->app->bind(TenantResolver::class, DefaultTenantResolver::class);
        $this->app->bind(IncidentStore::class, ConfiguredIncidentStore::class);
        $this->app->bindIf(IncidentExportStore::class, DatabaseIncidentExportStore::class);
        $this->app->bindIf(IncidentArchiveStore::class, DatabaseIncidentArchiveStore::class);
        $this->app->bind(DecisionPolicy::class, Scorer::class);
        $this->app->singleton(Registry::class, function ($app) {
            $registry = new Registry;
            foreach ([SensitiveResourceDetector::class, InputDetector::class, ProtocolDetector::class, ProtocolMetadataDetector::class, StructuredInputDetector::class, UploadDetector::class] as $class) {
                $registry->register($app->make($class), true);
            }
            foreach (config('security.detectors', []) as $class) {
                $registry->register($app->make($class));
            }

            return $registry;
        });
    }

    public function boot(): void
    {
        $this->callAfterResolving(Schedule::class, fn (Schedule $schedule) => $this->app->make(QuarantineSchedule::class)->register($schedule));
        $this->callAfterResolving(Schedule::class, fn (Schedule $schedule) => $this->app->make(IncidentSchedule::class)->register($schedule));
        if (config('security.outgoing.enabled') && config('security.outgoing.laravel_macro')) {
            if (Http::hasMacro('securityShield')) {
                throw new \LogicException('The protected HTTP macro name is already registered.');
            }
            Http::macro('securityShield', self::httpMacro());
        }
        $this->publishes([__DIR__.'/../config/security.php' => config_path('security.php')], 'security-config');
        $this->publishes([__DIR__.'/../database/migrations' => database_path('migrations')], 'security-migrations');
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'security');
        $this->app['router']->aliasMiddleware('security.identity', EnforceIdentity::class);
        Event::listen(RouteMatched::class, static function (RouteMatched $event): void {
            if (config('security.middleware') && config('security.identity_middleware', true) && ! in_array(EnforceIdentity::class, $event->route->middleware(), true) && ! in_array('security.identity', $event->route->middleware(), true)) {
                $event->route->middleware(EnforceIdentity::class);
                $event->route->computedMiddleware = null;
            }
        });
        if (config('security.middleware')) {
            $this->callAfterResolving(Kernel::class, function ($kernel) {
                $kernel->pushMiddleware(InspectRequest::class);
                $kernel->addToMiddlewarePriorityAfter(AuthenticatesRequests::class, AuthenticateWithBasicAuth::class);
                $kernel->appendToMiddlewarePriority(EnforceIdentity::class);
            });
        }
        Event::listen(RequestHandled::class, static function ($event): void {
            app(ResponseLifecycle::class)->complete($event->request, $event->response);
        });
        Event::listen(Failed::class, [AuthenticationListener::class, 'handle']);
        Event::listen(IncidentRecorded::class, [NotifyIncident::class, 'handle']);
        if (config('security.dashboard.enabled')) {
            $this->loadRoutesFrom(__DIR__.'/../routes/dashboard.php');
        }
        if ($this->app->runningInConsole()) {
            $this->commands(SecurityCommand::commands());
        }
    }

    private static function httpMacro(): \Closure
    {
        // Bindable for Laravel's macro API, without capturing this provider/application.
        return function (): SafeHttpClient {
            return app(SafeHttpClient::class);
        };
    }
}
