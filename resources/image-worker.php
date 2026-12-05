<?php

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

// Fixed decoder worker: no Laravel bootstrap, application metadata or image execution.
set_error_handler(static function (): never {
    throw new RuntimeException('Image decoder emitted a warning.');
});
try {
    $path = $argv[1] ?? '';
    $maximumBytes = filter_var($argv[2] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 104857600]]);
    $maximumPixels = filter_var($argv[3] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 16000000]]);
    if (strlen($path) > 4096 || ! is_file($path) || is_link($path) || $maximumBytes === false || $maximumPixels === false) {
        throw new RuntimeException('Invalid bounded decoder input.');
    }
    if (! function_exists('imagecreatefromstring')) {
        fwrite(STDERR, "Image decoder extension unavailable.\n");
        exit(3);
    }
    $bytes = file_get_contents($path, false, null, 0, $maximumBytes + 1);
    if ($bytes === false || $bytes === '' || strlen($bytes) > $maximumBytes) {
        throw new RuntimeException('Image bytes exceed decoder policy.');
    }
    $size = getimagesizefromstring($bytes);
    if ($size === false || $size[0] < 1 || $size[1] < 1 || $size[0] > 16384 || $size[1] > 16384 || $maximumPixels < $size[0] * $size[1] || ! in_array($size[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_GIF, IMAGETYPE_WEBP], true)) {
        throw new RuntimeException('Image dimensions exceed decoder policy.');
    }
    $image = imagecreatefromstring($bytes);
    if ($image === false || imagesx($image) !== $size[0] || imagesy($image) !== $size[1]) {
        throw new RuntimeException('Image decoder rejected its structure.');
    }
    echo json_encode(['width' => $size[0], 'height' => $size[1], 'type' => $size[2]], JSON_THROW_ON_ERROR);
} catch (Throwable) {
    fwrite(STDERR, "Image structural inspection failed.\n");
    exit(2);
}
