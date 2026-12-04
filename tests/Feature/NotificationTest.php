<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Jobs\PersistIncident;
use DevpuraShalin\Security\Notifications\SecurityAlert;
use DevpuraShalin\Security\Services\ConfiguredIncidentStore;
use DevpuraShalin\Security\Services\NotifyIncident;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Route;

final class NotificationTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/.env', fn () => 'ok');
    }

    private function incident(): array
    {
        return ['application' => 'test', 'tenant' => null, 'score' => 90, 'rules' => [['rule' => 'resource.sensitive']], 'correlation' => 'abcdef'];
    }

    public function test_mail_notification_is_queued_and_deduplicated(): void
    {
        Notification::fake();
        config(['security.notifications.enabled' => true, 'security.notifications.mail' => ['security@example.test']]);
        $event = new IncidentRecorded($this->incident());
        $listener = app(NotifyIncident::class);
        $listener->handle($event);
        $listener->handle($event);
        Notification::assertCount(1);
        Notification::assertSentOnDemand(SecurityAlert::class);
        $alert = new SecurityAlert($event->incident);
        self::assertSame(['mail'], $alert->via(new \stdClass));
        self::assertSame('Security Shield incident', $alert->toMail(new \stdClass)->subject);
    }

    public function test_incident_job_dispatch_and_persistence(): void
    {
        Queue::fake();
        config(['security.incidents.queue' => true]);
        $this->get('/.env')->assertOk();
        Queue::assertPushed(PersistIncident::class, 1);
        Queue::assertPushed(PersistIncident::class, function ($job) {
            config(['security.incidents.driver' => 'database']);
            $job->handle(app(ConfiguredIncidentStore::class));
            self::assertSame([5, 30, 120], $job->backoff());

            return DB::table('security_incidents')->count() === 1;
        });
    }
}
