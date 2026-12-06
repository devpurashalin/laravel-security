<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

final class IncidentScope
{
    public static function application(mixed $application = null): string
    {
        $application ??= config('security.application');
        if (! is_string($application) || $application === '' || strlen($application) > 255 || preg_match('//u', $application) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $application)) {
            throw new \InvalidArgumentException('Invalid incident application scope.');
        }

        return hash('sha256', json_encode(['security-incidents-v1', $application], JSON_THROW_ON_ERROR));
    }
}
