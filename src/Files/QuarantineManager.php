<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\TenantResolver;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\StreamedResponse;

/** Authorized web/application boundary; no tenant comes from an input field/header. */
final class QuarantineManager
{
    public function __construct(private QuarantineStore $store, private TenantResolver $tenants) {}

    public function stage(#[\SensitiveParameter] UploadedFile $file, Request $request): array
    {
        $tenant = $this->tenants->resolve($request);
        Gate::forUser($request->user())->authorize('submitSecurityQuarantine', [$tenant]);

        return $this->store->stage($file, $tenant, $this->actor($request));
    }

    public function listing(Request $request, int $limit = 50, ?string $before = null): array
    {
        $tenant = $this->authorize($request, 'list');

        return $this->store->listing($tenant, $limit, $before);
    }

    public function find(string $id, Request $request): array
    {
        $tenant = $this->authorize($request, 'view');

        return $this->store->find($id, $tenant) ?? abort(404);
    }

    public function inspect(string $id, Request $request): array
    {
        $tenant = $this->authorize($request, 'inspect');
        if ($this->store->find($id, $tenant) === null) {
            abort(404);
        }

        return $this->store->inspect($id, $tenant, $this->actor($request));
    }

    public function review(string $id, string $action, Request $request): array
    {
        $tenant = $this->authorize($request, $action);
        if ($this->store->find($id, $tenant) === null) {
            abort(404);
        }

        return $this->store->review($id, $tenant, $action, $this->actor($request));
    }

    public function release(string $id, Request $request): StreamedResponse
    {
        $tenant = $this->authorize($request, 'release');
        $record = $this->store->find($id, $tenant) ?? abort(404);
        $file = $this->store->openApproved($id, $tenant, $this->actor($request));

        return new StreamedResponse(static function () use ($file, $record): void {
            $remaining = $record['bytes'];
            $deadline = hrtime(true) / 1e9 + 60;
            try {
                $stream = $file->stream();
                while ($remaining > 0) {
                    if (hrtime(true) / 1e9 >= $deadline) {
                        throw new \RuntimeException('Private file response deadline expired.');
                    }
                    $chunk = fread($stream, min(65536, $remaining));
                    if ($chunk === false || $chunk === '') {
                        throw new \RuntimeException('Private file response ended unexpectedly.');
                    }
                    $remaining -= strlen($chunk);
                    echo $chunk;
                }
            } finally {
                $file->close();
            }
        }, 200, ['Content-Type' => 'application/octet-stream', 'Content-Disposition' => 'attachment; filename="quarantine-'.$id.'.bin"', 'Content-Length' => (string) $record['bytes'], 'Cache-Control' => 'no-store, private', 'Pragma' => 'no-cache', 'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => "sandbox; default-src 'none'"]);
    }

    private function authorize(Request $request, string $operation): ?string
    {
        $tenant = $this->tenants->resolve($request);
        Gate::forUser($request->user())->authorize('manageSecurityQuarantine', [$operation, $tenant]);

        return $tenant;
    }

    private function actor(Request $request): string
    {
        $user = $request->user();

        return $user === null ? 'guest' : 'user:'.$user->getAuthIdentifier();
    }
}
