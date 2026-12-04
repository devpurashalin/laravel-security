<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use Symfony\Component\HttpFoundation\File\UploadedFile;

interface UploadScanner
{
    /** Return a malware verdict; null means clean. Implementations must not execute files. */
    public function scan(UploadedFile $file): ?string;
}
