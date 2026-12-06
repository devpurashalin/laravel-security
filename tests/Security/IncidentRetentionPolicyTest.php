<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Services\ConfigurationAuditor;
use DevpuraShalin\Security\Services\IncidentDatabase;
use DevpuraShalin\Security\Services\IncidentRetentionPolicy;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;

final class IncidentRetentionPolicyTest extends TestCase
{
    public function test_invalid_retention_configuration_is_reported_instead_of_enabling_destructive_maintenance(): void
    {
        $original = config('security.incidents');
        foreach ([['retention_days' => 0], ['retention_days' => '30'], ['retention_mode' => 'unknown'], ['retention_mode' => 'archive'], ['schedule_prune' => 'true'], ['retention_statuses' => []], ['retention_statuses' => ['foreign']], ['archive' => ['path' => '/private/../public']], ['archive' => ['max_records' => 0]], ['archive' => ['enabled' => 'true']], ['archive' => ['max_bytes' => 1]]] as $invalid) {
            config(['security.incidents' => array_replace($original, $invalid)]);
            try {
                IncidentRetentionPolicy::load();
                self::fail('Unsafe maintenance configuration accepted.');
            } catch (\InvalidArgumentException) {
                self::assertContains('security.incidents', array_column(app(ConfigurationAuditor::class)->audit(), 'configuration'));
            }
        }
    }

    public function test_database_connection_name_rejects_path_and_credential_material_without_echoing_it(): void
    {
        config(['security.incidents.database_connection' => 'password=controlled-private-value']);
        try {
            IncidentDatabase::connection();
            self::fail('Unsafe connection name accepted.');
        } catch (\InvalidArgumentException $error) {
            self::assertStringNotContainsString('controlled-private-value', $error->getMessage());
        }
    }

    public function test_authoritative_connection_reconnects_without_reusing_a_closed_pdo(): void
    {
        $first = IncidentDatabase::connection()->getPdo();
        try {
            DB::disconnect();
            $second = IncidentDatabase::connection()->getPdo();
            self::assertNotSame($first, $second);
            self::assertInstanceOf(\DateTimeImmutable::class, IncidentDatabase::now(IncidentDatabase::connection()));
        } finally {
            // Keep the migration fixture's original in-memory database for teardown.
            DB::connection()->setPdo($first);
        }
    }
}
