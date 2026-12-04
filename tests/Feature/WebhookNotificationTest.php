<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Notifications\WebhookAlert;
use DevpuraShalin\Security\Notifications\WebhookChannel;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

final class WebhookNotificationTest extends TestCase
{
    public static function providers(): array
    {
        return [['slack', 'text'], ['teams', 'text'], ['discord', 'content'], ['telegram', 'text'], ['generic', 'application']];
    }

    #[DataProvider('providers')]
    public function test_provider_payloads_are_minimal_and_use_protected_transport(string $provider, string $field): void
    {
        config(['security.outgoing.enabled' => true, 'security.outgoing.allow' => ['notify.example']]);
        Http::fake(['notify.example/*' => Http::response(['ok' => true])]);
        $http = new SafeHttpClient(new class implements DnsResolver
        {
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        });
        $n = (new AnonymousNotifiable)->route('securityWebhook', ['provider' => $provider, 'url' => 'https://notify.example/hook', 'chat_id' => '123', 'token' => 'secret']);
        $alert = new WebhookAlert(['application' => 'test', 'score' => 90, 'correlation' => 'abc', 'ip' => 'do-not-send']);
        (new WebhookChannel($http))->send($n, $alert);
        Http::assertSent(fn ($r) => isset($r[$field]) && ! isset($r['ip']));
        self::assertSame([WebhookChannel::class], $alert->via($n));
        self::assertSame([10, 60, 300], $alert->backoff());
    }
}
