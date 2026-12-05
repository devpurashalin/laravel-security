<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Files\QuarantineManager;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Auth\GenericUser;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;

final class QuarantineManagementTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = realpath(sys_get_temp_dir()).'/shield-owned-quarantine-web-'.bin2hex(random_bytes(8));
        config(['security.quarantine.enabled' => true, 'security.quarantine.path' => $this->root, 'security.uploads.allowed' => ['txt' => ['text/plain']]]);
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                return 'tenant-one'; // Trusted host resolver; request headers are ignored.
            }
        });
    }

    protected function tearDown(): void
    {
        try {
            if (isset($this->root) && is_dir($this->root)) {
                self::assertTrue(app('files')->deleteDirectory($this->root));
            }
        } finally {
            parent::tearDown();
        }
    }

    protected function defineRoutes($router): void
    {
        config(['auth.guards.quarantine_fixture' => ['driver' => 'quarantine_fixture'], 'auth.defaults.guard' => 'quarantine_fixture']);
        Auth::viaRequest('quarantine_fixture', fn (Request $request) => $request->header('X-Test-Operator') === 'allowed' ? new GenericUser(['id' => 7]) : null);
        Route::middleware('auth:quarantine_fixture')->group(function (): void {
            Route::get('/q-files', fn (Request $request, QuarantineManager $manager) => $manager->listing($request));
            Route::post('/q-files', function (Request $request, QuarantineManager $manager) {
                $request->validate(['file' => ['required', 'file']]);

                return $manager->stage($request->file('file'), $request);
            });
            Route::get('/q-files/{id}', fn (string $id, Request $request, QuarantineManager $manager) => $manager->find($id, $request))->where('id', '[a-f0-9]{32}');
            Route::post('/q-files/{id}/inspect', fn (string $id, Request $request, QuarantineManager $manager) => $manager->inspect($id, $request))->where('id', '[a-f0-9]{32}');
            Route::post('/q-files/{id}/reject', fn (string $id, Request $request, QuarantineManager $manager) => $manager->review($id, 'reject', $request))->where('id', '[a-f0-9]{32}');
            Route::get('/q-files/{id}/release', fn (string $id, Request $request, QuarantineManager $manager) => $manager->release($id, $request))->where('id', '[a-f0-9]{32}');
        });
    }

    private function allowManagement(array $operations = ['list', 'view', 'inspect', 'reject', 'rescan', 'release']): void
    {
        Gate::define('manageSecurityQuarantine', fn (GenericUser $user, string $operation, ?string $tenant) => $user->getAuthIdentifier() === 7 && $tenant === 'tenant-one' && in_array($operation, $operations, true));
    }

    public function test_native_authentication_and_default_denied_gate_cannot_expose_files(): void
    {
        $file = app(QuarantineStore::class)->stage(UploadedFile::fake()->createWithContent('private.txt', 'controlled private bytes'), 'tenant-one', 'operator');
        $this->getJson('/q-files')->assertUnauthorized();
        $this->getJson('/q-files', ['X-Test-Operator' => 'allowed'])->assertForbidden();
        $this->getJson('/q-files/'.$file['id'].'/release', ['X-Test-Operator' => 'allowed'])->assertForbidden();
        self::assertSame(0, DB::table('security_audit_logs')->where('action', 'quarantine.released')->count());
        self::assertSame([], glob($this->root.'/*/*.working'));
    }

    public function test_trusted_tenant_scope_ignores_forged_headers_and_foreign_record_ids(): void
    {
        $store = app(QuarantineStore::class);
        $own = $store->stage(UploadedFile::fake()->createWithContent('one.txt', 'controlled own bytes'), 'tenant-one', 'operator');
        $foreign = $store->stage(UploadedFile::fake()->createWithContent('two.txt', 'controlled foreign bytes'), 'tenant-two', 'operator');
        $this->allowManagement();
        $headers = ['X-Test-Operator' => 'allowed', 'X-Tenant-ID' => 'tenant-two'];
        $this->getJson('/q-files', $headers)->assertOk()->assertJsonCount(1)->assertJsonPath('0.id', $own['id']);
        $this->getJson('/q-files/'.$foreign['id'], $headers)->assertNotFound();
        $this->getJson('/q-files/'.$foreign['id'].'/release', $headers)->assertNotFound();
        $this->postJson('/q-files/'.$foreign['id'].'/inspect', [], $headers)->assertNotFound();
        $this->postJson('/q-files/'.$foreign['id'].'/reject', [], $headers)->assertNotFound();
        self::assertSame('pending', $store->find($foreign['id'], 'tenant-two')['status']);
    }

    public function test_actual_authorized_upload_inspection_and_private_streamed_release(): void
    {
        $this->allowManagement();
        Gate::define('submitSecurityQuarantine', fn (GenericUser $user, ?string $tenant) => $user->getAuthIdentifier() === 7 && $tenant === 'tenant-one');
        $headers = ['X-Test-Operator' => 'allowed', 'Accept' => 'application/json'];
        $response = $this->post('/q-files', ['file' => UploadedFile::fake()->createWithContent('never-expose-name.txt', 'controlled approved private file')], $headers)->assertOk()->assertJsonPath('status', 'pending');
        $id = $response->json('id');
        $this->postJson('/q-files/'.$id.'/inspect', [], $headers)->assertOk()->assertJsonPath('status', 'approved')->assertJsonPath('releasable', true);
        $download = $this->get('/q-files/'.$id.'/release', $headers)->assertOk()->assertHeader('Content-Type', 'application/octet-stream')->assertHeader('X-Content-Type-Options', 'nosniff')->assertHeader('Content-Security-Policy', "sandbox; default-src 'none'");
        self::assertStringContainsString('no-store', $download->headers->get('Cache-Control'));
        self::assertStringNotContainsString('never-expose-name', $download->headers->get('Content-Disposition'));
        self::assertSame('controlled approved private file', $download->streamedContent());
        self::assertSame([], glob($this->root.'/*/*.working'));
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.released')->count());
    }

    public function test_view_permission_does_not_imply_release_or_mutation_permission(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage(UploadedFile::fake()->createWithContent('private.txt', 'controlled bytes'), 'tenant-one', 'operator');
        $store->inspect($file['id'], 'tenant-one', 'worker');
        $this->allowManagement(['list', 'view']);
        $headers = ['X-Test-Operator' => 'allowed'];
        $this->getJson('/q-files/'.$file['id'], $headers)->assertOk();
        $this->getJson('/q-files/'.$file['id'].'/release', $headers)->assertForbidden();
        $this->postJson('/q-files/'.$file['id'].'/reject', [], $headers)->assertForbidden();
        self::assertSame('approved', $store->find($file['id'], 'tenant-one')['status']);
    }
}
